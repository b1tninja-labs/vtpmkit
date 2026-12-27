//! The one table of the commands this device implements.
//!
//! `device.rs` takes no command code that is not here, and `TPM_CAP_COMMANDS` reports every row. A row is the command
//! code, its `TPMA_CC` bits above `commandIndex` and whether its first handle needs authorization.
//!
//! Basis: Library Rev 01.59 Part 2 Table 37 (`TPMA_CC`); the bits of each row are those of the Part 4 code's `s_ccAttr`.
//! `nv` is the attribute of the command: this device writes nothing anywhere.

use crate::codes::{
    CC_CLEAR, CC_CLEAR_CONTROL, CC_CREATE, CC_CREATE_PRIMARY, CC_DICTIONARY_ATTACK_LOCK_RESET,
    CC_DICTIONARY_ATTACK_PARAMETERS, CC_ECDH_KEY_GEN, CC_ECDH_Z_GEN, CC_EVENT_SEQUENCE_COMPLETE,
    CC_EVICT_CONTROL, CC_FLUSH_CONTEXT, CC_GET_CAPABILITY, CC_GET_RANDOM, CC_GET_TEST_RESULT,
    CC_HASH, CC_HASH_SEQUENCE_START, CC_HIERARCHY_CHANGE_AUTH, CC_HMAC, CC_HMAC_START,
    CC_INCREMENTAL_SELF_TEST, CC_LOAD, CC_LOAD_EXTERNAL, CC_NV_DEFINE_SPACE, CC_NV_EXTEND,
    CC_NV_GLOBAL_WRITE_LOCK, CC_NV_INCREMENT, CC_NV_READ, CC_NV_READ_LOCK, CC_NV_READ_PUBLIC,
    CC_NV_SET_BITS, CC_NV_UNDEFINE_SPACE, CC_NV_WRITE, CC_NV_WRITE_LOCK, CC_OBJECT_CHANGE_AUTH,
    CC_PCR_EVENT, CC_PCR_EXTEND, CC_PCR_READ, CC_PCR_RESET, CC_POLICY_AUTH_VALUE,
    CC_POLICY_AUTHORIZE, CC_POLICY_COMMAND_CODE, CC_POLICY_GET_DIGEST, CC_POLICY_OR,
    CC_POLICY_PASSWORD, CC_POLICY_PCR, CC_POLICY_RESTART, CC_POLICY_SECRET, CC_READ_PUBLIC,
    CC_SELF_TEST, CC_SEQUENCE_COMPLETE, CC_SEQUENCE_UPDATE, CC_SHUTDOWN, CC_SIGN,
    CC_START_AUTH_SESSION, CC_STARTUP, CC_STIR_RANDOM, CC_TEST_PARMS, CC_UNSEAL,
    CC_VERIFY_SIGNATURE,
};

/// `TPMA_CC.nv`: the command may write to NV.
const NV: u32 = 1 << 22;
/// `TPMA_CC.extensive`: the command may flush many contexts.
const EXTENSIVE: u32 = 1 << 23;
/// `TPMA_CC.flushed`: a successful command flushes the transient object in its handle area.
const FLUSHED: u32 = 1 << 24;
/// `TPMA_CC.rHandle`: the response has a handle.
const R_HANDLE: u32 = 1 << 28;

/// `TPMA_CC.cHandles`: the handles in the command's handle area.
const fn handles(n: u32) -> u32 {
    n << 25
}

pub(crate) struct Command {
    pub(crate) code: u32,
    attributes: u32,
    pub(crate) authorized: bool,
}

impl Command {
    /// The `TPMA_CC` that names this command.
    pub(crate) const fn cca(&self) -> u32 {
        self.code | self.attributes
    }

    /// The handles in the command's handle area.
    pub(crate) const fn handle_count(&self) -> u32 {
        self.attributes >> 25 & 7
    }

    /// Whether the response has a handle.
    pub(crate) const fn has_response_handle(&self) -> bool {
        self.attributes & R_HANDLE != 0
    }
}

const fn open(code: u32, attributes: u32) -> Command {
    Command {
        code,
        attributes,
        authorized: false,
    }
}

const fn authorized(code: u32, attributes: u32) -> Command {
    Command {
        code,
        attributes,
        authorized: true,
    }
}

/// In ascending order of command code, which is the order they are reported in.
pub(crate) const COMMANDS: &[Command] = &[
    authorized(CC_EVICT_CONTROL, NV | handles(2)),
    authorized(CC_NV_UNDEFINE_SPACE, NV | handles(2)),
    authorized(CC_CLEAR, NV | EXTENSIVE | handles(1)),
    authorized(CC_CLEAR_CONTROL, NV | handles(1)),
    authorized(CC_HIERARCHY_CHANGE_AUTH, NV | handles(1)),
    authorized(CC_NV_DEFINE_SPACE, NV | handles(1)),
    authorized(CC_CREATE_PRIMARY, handles(1) | R_HANDLE),
    authorized(CC_NV_GLOBAL_WRITE_LOCK, NV | handles(1)),
    authorized(CC_NV_INCREMENT, NV | handles(2)),
    authorized(CC_NV_SET_BITS, NV | handles(2)),
    authorized(CC_NV_EXTEND, NV | handles(2)),
    authorized(CC_NV_WRITE, NV | handles(2)),
    authorized(CC_NV_WRITE_LOCK, NV | handles(2)),
    authorized(CC_DICTIONARY_ATTACK_LOCK_RESET, NV | handles(1)),
    authorized(CC_DICTIONARY_ATTACK_PARAMETERS, NV | handles(1)),
    authorized(CC_PCR_EVENT, NV | handles(1)),
    authorized(CC_PCR_RESET, NV | handles(1)),
    authorized(CC_SEQUENCE_COMPLETE, FLUSHED | handles(1)),
    open(CC_INCREMENTAL_SELF_TEST, NV),
    open(CC_SELF_TEST, NV),
    open(CC_STARTUP, NV),
    open(CC_SHUTDOWN, NV),
    open(CC_STIR_RANDOM, NV),
    authorized(CC_NV_READ, handles(2)),
    authorized(CC_NV_READ_LOCK, NV | handles(2)),
    authorized(CC_OBJECT_CHANGE_AUTH, handles(2)),
    authorized(CC_POLICY_SECRET, handles(2)),
    authorized(CC_CREATE, handles(1)),
    authorized(CC_ECDH_Z_GEN, handles(1)),
    authorized(CC_HMAC, handles(1)),
    authorized(CC_LOAD, handles(1) | R_HANDLE),
    authorized(CC_HMAC_START, handles(1) | R_HANDLE),
    authorized(CC_SEQUENCE_UPDATE, handles(1)),
    authorized(CC_SIGN, handles(1)),
    authorized(CC_UNSEAL, handles(1)),
    open(CC_ECDH_KEY_GEN, handles(1)),
    open(CC_FLUSH_CONTEXT, 0),
    open(CC_LOAD_EXTERNAL, R_HANDLE),
    open(CC_NV_READ_PUBLIC, handles(1)),
    open(CC_POLICY_AUTHORIZE, handles(1)),
    open(CC_POLICY_AUTH_VALUE, handles(1)),
    open(CC_POLICY_COMMAND_CODE, handles(1)),
    open(CC_POLICY_OR, handles(1)),
    open(CC_READ_PUBLIC, handles(1)),
    open(CC_START_AUTH_SESSION, handles(2) | R_HANDLE),
    open(CC_VERIFY_SIGNATURE, handles(1)),
    open(CC_GET_CAPABILITY, 0),
    open(CC_GET_RANDOM, 0),
    open(CC_GET_TEST_RESULT, 0),
    open(CC_HASH, 0),
    open(CC_PCR_READ, 0),
    open(CC_POLICY_PCR, handles(1)),
    open(CC_POLICY_RESTART, handles(1)),
    authorized(CC_PCR_EXTEND, NV | handles(1)),
    authorized(CC_EVENT_SEQUENCE_COMPLETE, NV | FLUSHED | handles(2)),
    open(CC_HASH_SEQUENCE_START, R_HANDLE),
    open(CC_POLICY_GET_DIGEST, handles(1)),
    open(CC_TEST_PARMS, 0),
    open(CC_POLICY_PASSWORD, handles(1)),
];

/// The row of a command code, if the device implements it.
pub(crate) fn find(code: u32) -> Option<&'static Command> {
    COMMANDS.iter().find(|command| command.code == code)
}

#[cfg(test)]
mod tests {
    /// `TPM_CAP_COMMANDS` pages through the table from a command code, so the order matters.
    #[test]
    fn the_table_is_in_ascending_order_with_no_code_twice() {
        assert!(super::COMMANDS.windows(2).all(|w| w[0].code < w[1].code));
    }
}
