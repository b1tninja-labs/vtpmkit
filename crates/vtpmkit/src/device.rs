//! The device: one command buffer in, one response buffer out.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (decision D2), recorded in `docs/sources.md`:
//!
//! - Part 3 5.2, command header validation: the tag, then `commandSize`, then the command code, in that order.
//! - Part 3 5.3 (nothing but `TPM2_Startup` before startup), 5.5 (sessions tag), 5.8 (unmarshaling errors).
//! - Part 3 6.1: a failed command is answered with the no-sessions tag; an unrecognised command tag is answered with
//!   `TPM_ST_RSP_COMMAND` and `TPM_RC_BAD_TAG`. Part 2 6.6.1 words the second case differently; this follows Part 3.
//! - Part 3 9.3 (`TPM2_Startup`), 9.4 (`TPM2_Shutdown`), 22 (PCRs, in `pcr.rs`), 30.2 (`TPM2_GetCapability`), and
//!   sessions, in `session.rs`.
//! - Part 3 12.4 (`TPM2_ReadPublic`, in `keys.rs`) and 16.1 (`TPM2_GetRandom`).
//! - Part 2 Tables 23, 101, 113 and 119 for layouts; values are in `codes.rs`.
//!
//! Gaps against those clauses, all deliberate for now:
//!
//! - A session only authorizes (`TPM2_PCR_Extend`, the key commands of `keys.rs` and the NV commands of `nv.rs`): elsewhere a sessions tag is
//!   refused with `TPM_RC_AUTH_CONTEXT`,
//!   although several of those commands allow an audit or encryption session. HMAC sessions are unbound, unsalted and
//!   SHA-256 only, as are policy and trial sessions; there is no parameter encryption (see `session.rs`).
//! - The only policy assertion is `TPM2_PolicyAuthValue` (no `PolicyPassword`, `PolicyPCR`, `PolicyRestart` or any
//!   other), and only a signing key can have an `authPolicy`: storage parents, NV indexes, PCRs and the owner hierarchy
//!   take no policy. `PolicyAuthValue` and `PolicyGetDigest` take no audit or encryption session.
//! - PCR banks cannot be reallocated, and `TPM2_PCR_Event` is not implemented.
//! - What `TPM2_Shutdown` saves is held in the `Device` and is lost with it; [`Device::tpm_init`] is the only power cycle.
//! - `TPM2_GetCapability` answers `TPM_CAP_TPM_PROPERTIES` only, with a few properties; other categories are refused
//!   with `TPM_RC_VALUE`.
//! - No Failure mode, localities or self test.

use crate::codes::{
    CAP_TPM_PROPERTIES, CC_CREATE, CC_CREATE_PRIMARY, CC_FLUSH_CONTEXT, CC_GET_CAPABILITY, CC_HASH,
    CC_LOAD, CC_NV_DEFINE_SPACE, CC_NV_EXTEND, CC_NV_INCREMENT, CC_NV_READ, CC_NV_READ_PUBLIC,
    CC_NV_SET_BITS, CC_NV_UNDEFINE_SPACE, CC_NV_WRITE, CC_PCR_EXTEND, CC_PCR_READ, CC_PCR_RESET,
    CC_POLICY_AUTH_VALUE, CC_POLICY_GET_DIGEST, CC_SHUTDOWN, CC_SIGN, CC_START_AUTH_SESSION,
    CC_STARTUP, HT_SESSIONS, HT_TRANSIENT, RC_AUTH_CONTEXT, RC_AUTH_MISSING, RC_BAD_TAG,
    RC_COMMAND_CODE, RC_COMMAND_SIZE, RC_INITIALIZE, RC_INSUFFICIENT, RC_SUCCESS, RC_VALUE,
    RH_NULL, ST_NO_SESSIONS, ST_RSP_COMMAND, ST_SESSIONS, SU_CLEAR, SU_STATE, in_handle,
    in_parameter,
};
use crate::codes::{CC_GET_RANDOM, CC_READ_PUBLIC};
use crate::crypto::random;
use crate::hash;
use crate::keys::{Entity, Keys, Output};
use crate::nv::{Access, Nv};
use crate::pcr::{self, Pcrs};
use crate::session::Sessions;
use crate::wire::{end, length, push_buffer, take};

/// Octets in a command or response header: tag, size and code.
const HEADER_LEN: usize = 10;

/// The properties of the first fixed group this device reports, in tag order (`PT_FIXED + n`, Part 2 Table 23).
///
/// The revision values are those of the baseline it is written against (Part 2 Table 6 with errata 1.8), which is not a
/// claim of conformance. The manufacturer is `SIM0`, which the TCG TPM Vendor ID Registry 1.08 4.2 sets aside for
/// simulators, with no protections implied. The vendor strings spell out that the device is virtual.
const PROPERTIES: [(u32, u32); 10] = [
    (0x100, 0x322E_3000),                   // FAMILY_INDICATOR, "2.0"
    (0x101, 0),                             // LEVEL
    (0x102, 159),                           // REVISION
    (0x103, 32),                            // DAY_OF_YEAR
    (0x104, 2026),                          // YEAR
    (0x105, u32::from_be_bytes(*b"SIM0")),  // MANUFACTURER
    (0x106, u32::from_be_bytes(*b"vtpm")),  // VENDOR_STRING_1
    (0x107, u32::from_be_bytes(*b"kit ")),  // VENDOR_STRING_2
    (0x108, u32::from_be_bytes(*b"virt")),  // VENDOR_STRING_3
    (0x109, u32::from_be_bytes(*b"ual\0")), // VENDOR_STRING_4
];

/// A software TPM. It is not hardware and must never be presented as hardware.
///
/// A new device is as after `_TPM_Init`: it takes nothing but `TPM2_Startup`. All state is in memory.
///
/// [`Device::tpm_init`] stands in for a power cycle.
#[derive(Debug, Default)]
pub struct Device {
    started: bool,
    pcrs: Pcrs,
    sessions: Sessions,
    keys: Keys,
    nv: Nv,
    /// The PCRs as `TPM2_Shutdown(STATE)` saved them, until a change or a `TPM2_Startup` voids that.
    saved: Option<Pcrs>,
}

impl Device {
    /// A new device, not yet started.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `_TPM_Init`, which a power cycle signals: the device again takes nothing but `TPM2_Startup`.
    ///
    /// Part 1 12.2.2 allows a software TPM to do this with a procedure call. What survives is decided by the
    /// `TPM2_Startup` that follows, from any `TPM2_Shutdown` before this call: after `Shutdown(STATE)`,
    /// `Startup(STATE)` restores PCR 0 to 15 and the update counter (TPM Resume) and `Startup(CLEAR)` restores only
    /// the counter (TPM Restart); otherwise only `Startup(CLEAR)` is accepted (TPM Reset). Loaded objects and sessions
    /// never survive. NV indexes and the owner hierarchy's seed and proof always do. Nothing is written to disk.
    pub fn tpm_init(&mut self) {
        self.started = false;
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
        let answer = self.dispatch(tag, command);
        // A command that changes what Shutdown(STATE) saved nullifies it (Part 3 9.4).
        if self
            .saved
            .as_ref()
            .is_some_and(|saved| !self.pcrs.unchanged_since(saved))
        {
            self.saved = None;
        }
        match answer {
            Ok(Reply::Plain(parameters)) => response(ST_NO_SESSIONS, RC_SUCCESS, &parameters),
            Ok(Reply::Authorized(parameters)) => response(ST_SESSIONS, RC_SUCCESS, &parameters),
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
        let Some(
            code @ (CC_STARTUP
            | CC_GET_CAPABILITY
            | CC_PCR_READ
            | CC_PCR_EXTEND
            | CC_PCR_RESET
            | CC_SHUTDOWN
            | CC_START_AUTH_SESSION
            | CC_FLUSH_CONTEXT
            | CC_CREATE_PRIMARY
            | CC_CREATE
            | CC_LOAD
            | CC_SIGN
            | CC_NV_DEFINE_SPACE
            | CC_NV_UNDEFINE_SPACE
            | CC_NV_READ_PUBLIC
            | CC_NV_WRITE
            | CC_NV_INCREMENT
            | CC_NV_SET_BITS
            | CC_NV_EXTEND
            | CC_NV_READ
            | CC_READ_PUBLIC
            | CC_GET_RANDOM
            | CC_HASH
            | CC_POLICY_AUTH_VALUE
            | CC_POLICY_GET_DIGEST),
        ) = code
        else {
            return Err(RC_COMMAND_CODE);
        };
        if !self.started && code != CC_STARTUP {
            return Err(RC_INITIALIZE);
        }
        if !matches!(
            code,
            CC_STARTUP
                | CC_SHUTDOWN
                | CC_GET_CAPABILITY
                | CC_PCR_READ
                | CC_START_AUTH_SESSION
                | CC_FLUSH_CONTEXT
                | CC_NV_READ_PUBLIC
                | CC_READ_PUBLIC
                | CC_GET_RANDOM
                | CC_HASH
                | CC_POLICY_AUTH_VALUE
                | CC_POLICY_GET_DIGEST
        ) {
            return self.authorized(tag, code, rest);
        }
        if tag == ST_SESSIONS {
            return Err(RC_AUTH_CONTEXT);
        }
        match code {
            CC_STARTUP => self.startup(rest),
            CC_SHUTDOWN => self.shutdown(rest),
            CC_PCR_READ => self.pcrs.read(rest),
            CC_START_AUTH_SESSION => self.sessions.start(rest),
            CC_FLUSH_CONTEXT => self.flush(rest),
            CC_NV_READ_PUBLIC => self.nv.read_public(rest),
            CC_READ_PUBLIC => self.keys.read_public(rest),
            CC_GET_RANDOM => get_random(rest),
            CC_HASH => hash::command(&mut self.keys, rest),
            CC_POLICY_AUTH_VALUE => self.sessions.policy_auth_value(rest),
            CC_POLICY_GET_DIGEST => self.sessions.policy_get_digest(rest),
            _ => get_capability(rest),
        }
        .map(Reply::Plain)
    }

    /// A command whose first handle needs authorization. The NV commands on an index have a second handle, which does not.
    fn authorized(&mut self, tag: u16, code: u32, mut rest: &[u8]) -> Result<Reply, u32> {
        let handle = take(&mut rest)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        let access = match code {
            CC_NV_UNDEFINE_SPACE => Some(Access::Undefine),
            CC_NV_WRITE | CC_NV_INCREMENT | CC_NV_SET_BITS | CC_NV_EXTEND => Some(Access::Write),
            CC_NV_READ => Some(Access::Read),
            _ => None,
        };
        let mut index = 0;
        let entity = match (code, access) {
            (_, Some(access)) => {
                index = take(&mut rest)
                    .map(u32::from_be_bytes)
                    .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                self.nv.check_handles(handle, index, access)?;
                // A missing session is said before what the index would allow one (Part 3 5.5, then 5.6).
                if tag != ST_SESSIONS {
                    return Err(RC_AUTH_MISSING);
                }
                self.nv.entity(handle, index, access)?
            }
            // The Name of a PCR is its handle, and its authValue is empty (PTP 1.05 4.6).
            (CC_PCR_EXTEND, _) if handle == RH_NULL || handle < pcr::COUNT => Entity {
                name: handle.to_be_bytes().to_vec(),
                auth: Vec::new(),
                policy: None,
                user_with_auth: true,
            },
            // TPM2_PCR_Reset takes no null handle.
            (CC_PCR_RESET, _) if handle < pcr::COUNT => Entity {
                name: handle.to_be_bytes().to_vec(),
                auth: Vec::new(),
                policy: None,
                user_with_auth: true,
            },
            (CC_PCR_EXTEND | CC_PCR_RESET, _) => return Err(in_handle(RC_VALUE, 1)),
            _ => self.keys.entity(
                handle,
                matches!(code, CC_CREATE_PRIMARY | CC_NV_DEFINE_SPACE),
            )?,
        };
        if tag != ST_SESSIONS {
            return Err(RC_AUTH_MISSING);
        }
        let authorization = self.sessions.authorize(&mut rest, code, &entity)?;
        let output = match code {
            CC_CREATE_PRIMARY => self.keys.create_primary(rest)?,
            CC_CREATE => self.keys.create(handle, rest)?,
            CC_LOAD => self.keys.load(handle, rest)?,
            CC_SIGN => self.keys.sign(handle, rest)?,
            CC_NV_DEFINE_SPACE => {
                self.nv.define(rest)?;
                Output::default()
            }
            CC_NV_UNDEFINE_SPACE => {
                self.nv.undefine(index, rest)?;
                Output::default()
            }
            CC_NV_WRITE => {
                self.nv.write(index, rest)?;
                Output::default()
            }
            CC_NV_INCREMENT => {
                self.nv.increment(index, rest)?;
                Output::default()
            }
            CC_NV_SET_BITS => {
                self.nv.set_bits(index, rest)?;
                Output::default()
            }
            CC_NV_EXTEND => {
                self.nv.extend(index, rest)?;
                Output::default()
            }
            CC_NV_READ => Output {
                handle: None,
                parameters: self.nv.read(index, rest)?,
            },
            CC_PCR_RESET => {
                self.pcrs.reset(handle, rest)?;
                Output::default()
            }
            _ => {
                let pcr = (handle != RH_NULL).then_some(handle);
                self.pcrs.extend(pcr, rest)?;
                Output::default()
            }
        };
        let session = self
            .sessions
            .acknowledge(authorization, code, &output.parameters)?;
        // The response handle, parameterSize, the parameters and the session.
        let mut reply = output
            .handle
            .map_or_else(Vec::new, |h| h.to_be_bytes().to_vec());
        reply.extend_from_slice(&length(output.parameters.len()).to_be_bytes());
        reply.extend_from_slice(&output.parameters);
        reply.extend_from_slice(&session);
        Ok(Reply::Authorized(reply))
    }

    /// `TPM2_FlushContext`: a session or a loaded object, named by a parameter.
    fn flush(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut parameters).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        match handle.to_be_bytes()[0] {
            HT_TRANSIENT => self.keys.flush(handle)?,
            kind if HT_SESSIONS.contains(&kind) => self.sessions.flush(handle)?,
            // Not a context handle at all (Part 2 `TPMI_DH_CONTEXT`).
            _ => return Err(in_parameter(RC_VALUE, 1)),
        }
        Ok(Vec::new())
    }

    fn startup(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        if self.started {
            return Err(RC_INITIALIZE);
        }
        let kind = take(&mut parameters)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        // An unknown type, or STATE with nothing saved.
        let resume = match kind {
            SU_CLEAR => false,
            SU_STATE if self.saved.is_some() => true,
            _ => return Err(in_parameter(RC_VALUE, 1)),
        };
        // TPM Reset with nothing saved, else Restart or Resume (Part 3 9.3). The saved state is used up.
        self.pcrs = self
            .saved
            .take()
            .map_or_else(Pcrs::default, |saved| saved.started_from(resume));
        self.sessions = Sessions::default();
        self.keys.flush_all();
        self.started = true;
        Ok(Vec::new())
    }

    /// `TPM2_Shutdown`: `STATE` keeps a copy of the PCRs, `CLEAR` drops any there is.
    fn shutdown(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let kind = take(&mut parameters)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        self.saved = match kind {
            SU_CLEAR => None,
            SU_STATE => Some(self.pcrs.clone()),
            _ => return Err(in_parameter(RC_VALUE, 1)),
        };
        Ok(Vec::new())
    }
}

/// What a successful command sends back.
enum Reply {
    /// Response parameters, with no sessions.
    Plain(Vec<u8>),
    /// Any response handle, `parameterSize`, parameters and the session's answer.
    Authorized(Vec<u8>),
}

/// The most `TPM2_GetRandom` returns: what a `TPM2B_DIGEST` holds here, a SHA-384 digest.
const MAX_RANDOM: usize = 48;

/// `TPM2_GetRandom`: asking for more than fits is not an error (Part 3 16.1).
fn get_random(mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
    let wanted = take(&mut parameters)
        .map(u16::from_be_bytes)
        .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
    end(parameters)?;
    let octets = random::<MAX_RANDOM>()?;
    let mut out = Vec::new();
    push_buffer(&mut out, &octets[..usize::from(wanted).min(MAX_RANDOM)]);
    Ok(out)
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

    // A tag below the fixed group starts at it (Part 4, `TPMCapGetProperties`).
    let first = first.max(PROPERTIES[0].0);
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
