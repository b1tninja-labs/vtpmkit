//! The device: one command buffer in, one response buffer out.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (decision D2), recorded in `docs/sources.md`:
//!
//! - Part 3 5.2, command header validation: the tag, then `commandSize`, then the command code, in that order.
//! - Part 3 5.3 (nothing but `TPM2_Startup` before startup), 5.5 (sessions tag), 5.8 (unmarshaling errors).
//! - Part 3 6.1: a failed command is answered with the no-sessions tag; an unrecognised command tag is answered with
//!   `TPM_ST_RSP_COMMAND` and `TPM_RC_BAD_TAG`. Part 2 6.6.1 words the second case differently; this follows Part 3.
//! - Part 3 9.3 (`TPM2_Startup`) and 30.2 (`TPM2_GetCapability`).
//! - Part 2 Tables 12, 16, 19, 20, 22, 23, 101, 113 and 119 for values and layouts.
//!
//! Gaps against those clauses, all deliberate for now:
//!
//! - No sessions: a sessions tag is refused with `TPM_RC_AUTH_CONTEXT`, although `TPM2_GetCapability` allows an audit
//!   session.
//! - `TPM2_Shutdown` is not implemented, so `Startup(STATE)` never has a saved state and is always refused.
//! - `TPM2_GetCapability` answers `TPM_CAP_TPM_PROPERTIES` only, with a few properties; other categories are refused
//!   with `TPM_RC_VALUE`.
//! - No Failure mode, localities or self test.

/// Octets in a command or response header: tag, size and code.
const HEADER_LEN: usize = 10;

/// `TPM_ST_RSP_COMMAND`, Part 2 Table 19.
const ST_RSP_COMMAND: u16 = 0x00C4;
/// `TPM_ST_NO_SESSIONS`, Part 2 Table 19.
const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`, Part 2 Table 19.
const ST_SESSIONS: u16 = 0x8002;

/// `TPM_CC_Startup`, Part 2 Table 12.
const CC_STARTUP: u32 = 0x0000_0144;
/// `TPM_CC_GetCapability`, Part 2 Table 12.
const CC_GET_CAPABILITY: u32 = 0x0000_017A;

/// `TPM_RC_SUCCESS`, Part 2 Table 16.
const RC_SUCCESS: u32 = 0x000;
/// `TPM_RC_BAD_TAG`, Part 2 Table 16.
const RC_BAD_TAG: u32 = 0x01E;
/// `TPM_RC_INITIALIZE`, Part 2 Table 16 (`RC_VER1 + 0x000`).
const RC_INITIALIZE: u32 = 0x100;
/// `TPM_RC_COMMAND_SIZE`, Part 2 Table 16 (`RC_VER1 + 0x042`).
const RC_COMMAND_SIZE: u32 = 0x142;
/// `TPM_RC_COMMAND_CODE`, Part 2 Table 16 (`RC_VER1 + 0x043`).
const RC_COMMAND_CODE: u32 = 0x143;
/// `TPM_RC_AUTH_CONTEXT`, Part 2 Table 16 (`RC_VER1 + 0x045`).
const RC_AUTH_CONTEXT: u32 = 0x145;
/// `TPM_RC_VALUE`, Part 2 Table 16 (`RC_FMT1 + 0x004`).
const RC_VALUE: u32 = 0x084;
/// `TPM_RC_SIZE`, Part 2 Table 16 (`RC_FMT1 + 0x015`).
const RC_SIZE: u32 = 0x095;
/// `TPM_RC_INSUFFICIENT`, Part 2 Table 16 (`RC_FMT1 + 0x01A`).
const RC_INSUFFICIENT: u32 = 0x09A;
/// `TPM_RC_P`, Part 2 Table 16: the error is in a parameter.
const RC_P: u32 = 0x040;
/// `TPM_RC_1`, Part 2 Table 16: one step of the parameter number.
const RC_1: u32 = 0x100;

/// `TPM_SU_CLEAR`, Part 2 Table 20.
const SU_CLEAR: u16 = 0x0000;

/// `TPM_CAP_TPM_PROPERTIES`, Part 2 Table 22.
const CAP_TPM_PROPERTIES: u32 = 0x0000_0006;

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
}

impl Device {
    /// A new device, not yet started.
    #[must_use]
    pub const fn new() -> Self {
        Self { started: false }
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
            Ok(parameters) => response(ST_NO_SESSIONS, RC_SUCCESS, &parameters),
            Err(code) => response(ST_NO_SESSIONS, code, &[]),
        }
    }

    /// The checks after the tag, then the command. A failure changes no state (Part 3 6.2).
    fn dispatch(&mut self, tag: u16, command: &[u8]) -> Result<Vec<u8>, u32> {
        let mut rest = command.get(2..).unwrap_or_default();
        let size = take(&mut rest).map(u32::from_be_bytes);
        if size.and_then(|n| usize::try_from(n).ok()) != Some(command.len()) {
            return Err(RC_COMMAND_SIZE);
        }
        // A command code that cannot be read and one that is not implemented are answered alike.
        let code = take(&mut rest).map(u32::from_be_bytes);
        let Some(code @ (CC_STARTUP | CC_GET_CAPABILITY)) = code else {
            return Err(RC_COMMAND_CODE);
        };
        if !self.started && code != CC_STARTUP {
            return Err(RC_INITIALIZE);
        }
        if tag == ST_SESSIONS {
            return Err(RC_AUTH_CONTEXT);
        }
        if code == CC_STARTUP {
            self.startup(rest)
        } else {
            get_capability(rest)
        }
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
        Ok(Vec::new())
    }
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

/// The next `N` octets, if there are that many.
fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = from.split_first_chunk()?;
    *from = tail;
    Some(*head)
}

/// Octets left after the last parameter. Table 3 of Part 3 5.8 does not name this case; `TPM_RC_SIZE` is inferred.
const fn end(rest: &[u8]) -> Result<(), u32> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(RC_SIZE)
    }
}

/// A format-one code saying which parameter was wrong, which Part 3 5.8 makes optional.
const fn in_parameter(code: u32, number: u32) -> u32 {
    code + RC_P + number * RC_1
}

/// A length the device built itself, far below `u32::MAX`.
fn length(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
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
