//! The device: one command buffer in, one response buffer out.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (decision D2), recorded in `docs/sources.md`:
//!
//! - Part 3 5.2, command header validation: the tag, then `commandSize`, then the command code, in that order.
//! - Part 3 6.1: a failed command is answered with the no-sessions tag; an unrecognised command tag is answered with
//!   `TPM_ST_RSP_COMMAND` and `TPM_RC_BAD_TAG`. Part 2 6.6.1 words the second case differently; this follows Part 3.
//! - Part 2 Table 16 (response codes) and Table 19 (structure tags) for the values.
//!
//! No command is implemented yet, so every buffer with a sound header is answered `TPM_RC_COMMAND_CODE`. The mode checks
//! of Part 3 5.3, including "not started", arrive with `TPM2_Startup`.

/// Octets in a command or response header: tag, size and code.
const HEADER_LEN: usize = 10;

/// `TPM_ST_RSP_COMMAND`, Part 2 Table 19.
const ST_RSP_COMMAND: u16 = 0x00C4;
/// `TPM_ST_NO_SESSIONS`, Part 2 Table 19.
const ST_NO_SESSIONS: u16 = 0x8001;
/// `TPM_ST_SESSIONS`, Part 2 Table 19.
const ST_SESSIONS: u16 = 0x8002;

/// `TPM_RC_BAD_TAG`, Part 2 Table 16.
const RC_BAD_TAG: u32 = 0x01E;
/// `TPM_RC_COMMAND_SIZE`, Part 2 Table 16 (`RC_VER1 + 0x042`).
const RC_COMMAND_SIZE: u32 = 0x142;
/// `TPM_RC_COMMAND_CODE`, Part 2 Table 16 (`RC_VER1 + 0x043`).
const RC_COMMAND_CODE: u32 = 0x143;

/// A software TPM. It is not hardware and must never be presented as hardware.
///
/// It holds no state yet, and nothing is written to disk.
#[derive(Debug, Default)]
pub struct Device {}

impl Device {
    /// A new device that lives in memory.
    #[must_use]
    pub const fn new() -> Self {
        Self {}
    }

    /// Takes one whole command buffer and returns one whole response buffer.
    ///
    /// Any input gets an answer: a buffer that is not a command the device implements gets an error response.
    pub fn execute(&mut self, command: &[u8]) -> Vec<u8> {
        match command.first_chunk().map(|t| u16::from_be_bytes(*t)) {
            Some(ST_NO_SESSIONS | ST_SESSIONS) => {}
            _ => return error(ST_RSP_COMMAND, RC_BAD_TAG),
        }
        let declared = command
            .get(2..)
            .and_then(<[u8]>::first_chunk)
            .map(|s| u32::from_be_bytes(*s));
        if declared.and_then(|n| usize::try_from(n).ok()) != Some(command.len()) {
            return error(ST_NO_SESSIONS, RC_COMMAND_SIZE);
        }
        // A command code that cannot be read and one that is not implemented are answered alike.
        error(ST_NO_SESSIONS, RC_COMMAND_CODE)
    }
}

/// An error response is a header and nothing else (Part 2 6.6.1).
fn error(tag: u16, code: u32) -> Vec<u8> {
    let mut response = Vec::with_capacity(HEADER_LEN);
    response.extend_from_slice(&tag.to_be_bytes());
    response.extend_from_slice(&10u32.to_be_bytes());
    response.extend_from_slice(&code.to_be_bytes());
    response
}
