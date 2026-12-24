//! The device: one command buffer in, one response buffer out.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (decision D2), recorded in `docs/sources.md`:
//!
//! - Part 3 5.2, command header validation: the tag, then `commandSize`, then the command code, in that order.
//! - Part 3 5.3 (nothing but `TPM2_Startup` before startup), 5.5 (sessions tag), 5.8 (unmarshaling errors).
//! - Part 3 6.1: a failed command is answered with the no-sessions tag; an unrecognised command tag is answered with
//!   `TPM_ST_RSP_COMMAND` and `TPM_RC_BAD_TAG`. Part 2 6.6.1 words the second case differently; this follows Part 3.
//! - Part 3 9.3 (`TPM2_Startup`), 30.2 (`TPM2_GetCapability`) and 22 (PCRs, in `pcr.rs`).
//! - Part 2 Tables 23, 101, 113 and 119 for layouts; values are in `codes.rs`.
//!
//! Gaps against those clauses, all deliberate for now:
//!
//! - No sessions but the password one on `TPM2_PCR_Extend`: elsewhere a sessions tag is refused with
//!   `TPM_RC_AUTH_CONTEXT`, although `TPM2_GetCapability` and `TPM2_PCR_Read` allow an audit session.
//! - One PCR bank, SHA-256, although PTP 1.05 also requires SHA-384.
//! - `TPM2_Shutdown` is not implemented, so `Startup(STATE)` never has a saved state and is always refused.
//! - `TPM2_GetCapability` answers `TPM_CAP_TPM_PROPERTIES` only, with a few properties; other categories are refused
//!   with `TPM_RC_VALUE`.
//! - No Failure mode, localities or self test.

use crate::codes::{
    CAP_TPM_PROPERTIES, CC_GET_CAPABILITY, CC_PCR_EXTEND, CC_PCR_READ, CC_STARTUP, HT_SESSIONS,
    RC_ATTRIBUTES, RC_AUTH_CONTEXT, RC_AUTH_MISSING, RC_AUTHSIZE, RC_BAD_AUTH, RC_BAD_TAG,
    RC_COMMAND_CODE, RC_COMMAND_SIZE, RC_HANDLE, RC_INITIALIZE, RC_INSUFFICIENT, RC_NONCE,
    RC_REFERENCE_S0, RC_SUCCESS, RC_VALUE, RH_NULL, RS_PW, ST_NO_SESSIONS, ST_RSP_COMMAND,
    ST_SESSIONS, SU_CLEAR, in_handle, in_parameter, in_session,
};
use crate::pcr::{self, Pcrs};
use crate::wire::{end, length, take, take_slice};

/// Octets in a command or response header: tag, size and code.
const HEADER_LEN: usize = 10;

/// The properties of the first fixed group this device reports, in tag order (`PT_FIXED + n`, Part 2 Table 23).
///
/// The revision values are those of the baseline it is written against (Part 2 Table 6 with errata 1.8), which is not a
/// claim of conformance. The manufacturer is zero, which is nobody's vendor identifier as far as this project knows: the
/// TCG registry is not among its sources. The vendor strings spell out that the device is virtual.
const PROPERTIES: [(u32, u32); 10] = [
    (0x100, 0x322E_3000),                   // FAMILY_INDICATOR, "2.0"
    (0x101, 0),                             // LEVEL
    (0x102, 159),                           // REVISION
    (0x103, 32),                            // DAY_OF_YEAR
    (0x104, 2026),                          // YEAR
    (0x105, 0),                             // MANUFACTURER
    (0x106, u32::from_be_bytes(*b"vtpm")),  // VENDOR_STRING_1
    (0x107, u32::from_be_bytes(*b"kit ")),  // VENDOR_STRING_2
    (0x108, u32::from_be_bytes(*b"virt")),  // VENDOR_STRING_3
    (0x109, u32::from_be_bytes(*b"ual\0")), // VENDOR_STRING_4
];

/// A software TPM. It is not hardware and must never be presented as hardware.
///
/// A new device is as after `_TPM_Init`: it takes nothing but `TPM2_Startup`. All state is in memory.
#[derive(Debug, Default)]
pub struct Device {
    started: bool,
    pcrs: Pcrs,
}

impl Device {
    /// A new device, not yet started.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes one whole command buffer and returns one whole response buffer.
    ///
    /// Any input gets an answer: a buffer that is not a command the device implements gets an error response.
    pub fn execute(&mut self, command: &[u8]) -> Vec<u8> {
        let Some(tag @ (ST_NO_SESSIONS | ST_SESSIONS)) =
            command.first_chunk().map(|t| u16::from_be_bytes(*t))
        else {
            return response(ST_RSP_COMMAND, RC_BAD_TAG, &[]);
        };
        match self.dispatch(tag, command) {
            Ok(Reply::Plain(parameters)) => response(ST_NO_SESSIONS, RC_SUCCESS, &parameters),
            Ok(Reply::Authorized) => response(ST_SESSIONS, RC_SUCCESS, &PASSWORD_REPLY),
            Err(code) => response(ST_NO_SESSIONS, code, &[]),
        }
    }

    /// The checks after the tag, then the command. A failure changes no state (Part 3 6.2).
    fn dispatch(&mut self, tag: u16, command: &[u8]) -> Result<Reply, u32> {
        let mut rest = command.get(2..).unwrap_or_default();
        let size = take(&mut rest).map(u32::from_be_bytes);
        if size.and_then(|n| usize::try_from(n).ok()) != Some(command.len()) {
            return Err(RC_COMMAND_SIZE);
        }
        // A command code that cannot be read and one that is not implemented are answered alike.
        let code = take(&mut rest).map(u32::from_be_bytes);
        let Some(code @ (CC_STARTUP | CC_GET_CAPABILITY | CC_PCR_READ | CC_PCR_EXTEND)) = code
        else {
            return Err(RC_COMMAND_CODE);
        };
        if !self.started && code != CC_STARTUP {
            return Err(RC_INITIALIZE);
        }
        if code == CC_PCR_EXTEND {
            return self.pcr_extend(tag, rest);
        }
        if tag == ST_SESSIONS {
            return Err(RC_AUTH_CONTEXT);
        }
        match code {
            CC_STARTUP => self.startup(rest),
            CC_PCR_READ => self.pcrs.read(rest),
            _ => get_capability(rest),
        }
        .map(Reply::Plain)
    }

    /// `TPM2_PCR_Extend`: one handle, which needs authorization, then the digests.
    fn pcr_extend(&mut self, tag: u16, mut rest: &[u8]) -> Result<Reply, u32> {
        let handle = take(&mut rest)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        let index = match handle {
            RH_NULL => None,
            index if index < pcr::COUNT => Some(index),
            _ => return Err(in_handle(RC_VALUE, 1)),
        };
        if tag != ST_SESSIONS {
            return Err(RC_AUTH_MISSING);
        }
        password(&mut rest)?;
        self.pcrs.extend(index, rest)?;
        Ok(Reply::Authorized)
    }

    fn startup(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        if self.started {
            return Err(RC_INITIALIZE);
        }
        let kind = take(&mut parameters)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        // Anything but CLEAR: an unknown type, or STATE with nothing saved.
        if kind != SU_CLEAR {
            return Err(in_parameter(RC_VALUE, 1));
        }
        self.started = true;
        self.pcrs = Pcrs::default();
        Ok(Vec::new())
    }
}

/// What a successful command sends back.
enum Reply {
    /// Response parameters, with no sessions.
    Plain(Vec<u8>),
    /// No parameters, after a password authorization.
    Authorized,
}

/// `parameterSize` of zero, then the password session's answer: no nonce, `continueSession`, no HMAC.
const PASSWORD_REPLY: [u8; 9] = [0, 0, 0, 0, 0, 0, 0x01, 0, 0];

/// The authorization area of a command with one handle to authorize, holding a password session for an empty
/// `authValue`, which every PCR has (PTP 1.05 4.6). Other sessions are not implemented.
fn password(from: &mut &[u8]) -> Result<(), u32> {
    let size = take(from).map(u32::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    // At least a handle, an empty nonce, the attributes and an empty value (Part 3 5.5).
    let mut area = usize::try_from(size)
        .ok()
        .filter(|n| *n >= 9)
        .and_then(|n| take_slice(from, n))
        .ok_or(RC_AUTHSIZE)?;
    let session = u32::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?);
    if session != RS_PW {
        // No HMAC or policy session can be loaded yet.
        return Err(if HT_SESSIONS.contains(&session.to_be_bytes()[0]) {
            RC_REFERENCE_S0
        } else {
            in_session(RC_HANDLE, 1)
        });
    }
    if !sized(&mut area)?.is_empty() {
        return Err(in_session(RC_NONCE, 1));
    }
    let [attributes] = take(&mut area).ok_or(RC_AUTHSIZE)?;
    // continueSession is allowed either way; nothing else is for a password.
    if attributes & !0x01 != 0 {
        return Err(in_session(RC_ATTRIBUTES, 1));
    }
    // Trailing zeros are not part of an authValue.
    if sized(&mut area)?.iter().any(|b| *b != 0) {
        return Err(in_session(RC_BAD_AUTH, 1));
    }
    if area.is_empty() {
        Ok(())
    } else {
        Err(RC_AUTHSIZE)
    }
}

/// A `TPM2B` inside the authorization area.
fn sized<'a>(from: &mut &'a [u8]) -> Result<&'a [u8], u32> {
    let size = take(from).map(u16::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    take_slice(from, usize::from(size)).ok_or(RC_AUTHSIZE)
}

/// `TPM2_GetCapability`: the capability, the first property wanted and how many.
fn get_capability(mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
    let mut word = |n| {
        take(&mut parameters)
            .map(u32::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, n))
    };
    let (capability, first, count) = (word(1)?, word(2)?, word(3)?);
    end(parameters)?;
    if capability != CAP_TPM_PROPERTIES {
        return Err(in_parameter(RC_VALUE, 1));
    }

    // Only the group of `first` is returned: groups are 256 tags wide (Part 3 30.2).
    let mut found = PROPERTIES
        .iter()
        .filter(|(tag, _)| *tag >= first && *tag >> 8 == first >> 8);
    let limit = usize::try_from(count).unwrap_or(usize::MAX);
    let chosen: Vec<_> = found.by_ref().take(limit).collect();
    let more = found.next().is_some();

    let mut out = vec![u8::from(more)];
    out.extend_from_slice(&CAP_TPM_PROPERTIES.to_be_bytes());
    out.extend_from_slice(&length(chosen.len()).to_be_bytes());
    for (tag, value) in chosen {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
    Ok(out)
}

/// A header and, on success, parameters. An error response is the header alone (Part 2 6.6.1).
fn response(tag: u16, code: u32, parameters: &[u8]) -> Vec<u8> {
    let size = HEADER_LEN + parameters.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&length(size).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(parameters);
    out
}
