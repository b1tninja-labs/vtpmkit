//! Values from TCG TPM 2.0 Library Rev 01.59 Part 2: command codes (Table 12), response codes (Table 16), structure tags
//! (Table 19), startup types (Table 20), capabilities (Table 22), algorithms (Table 9), permanent handles (Table 28) and session types.

pub(crate) const ST_RSP_COMMAND: u16 = 0x00C4;
pub(crate) const ST_NO_SESSIONS: u16 = 0x8001;
pub(crate) const ST_SESSIONS: u16 = 0x8002;

pub(crate) const CC_EVICT_CONTROL: u32 = 0x0000_0120;
pub(crate) const CC_NV_UNDEFINE_SPACE: u32 = 0x0000_0122;
pub(crate) const CC_CLEAR: u32 = 0x0000_0126;
pub(crate) const CC_CLEAR_CONTROL: u32 = 0x0000_0127;
pub(crate) const CC_HIERARCHY_CHANGE_AUTH: u32 = 0x0000_0129;
pub(crate) const CC_NV_DEFINE_SPACE: u32 = 0x0000_012A;
pub(crate) const CC_DICTIONARY_ATTACK_LOCK_RESET: u32 = 0x0000_0139;
pub(crate) const CC_DICTIONARY_ATTACK_PARAMETERS: u32 = 0x0000_013A;
pub(crate) const CC_NV_WRITE: u32 = 0x0000_0137;
pub(crate) const CC_NV_GLOBAL_WRITE_LOCK: u32 = 0x0000_0132;
pub(crate) const CC_NV_WRITE_LOCK: u32 = 0x0000_0138;
pub(crate) const CC_NV_READ_LOCK: u32 = 0x0000_014F;
pub(crate) const CC_NV_INCREMENT: u32 = 0x0000_0134;
pub(crate) const CC_NV_SET_BITS: u32 = 0x0000_0135;
pub(crate) const CC_NV_EXTEND: u32 = 0x0000_0136;
pub(crate) const CC_NV_READ: u32 = 0x0000_014E;
pub(crate) const CC_POLICY_SECRET: u32 = 0x0000_0151;
pub(crate) const CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
pub(crate) const CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub(crate) const CC_CREATE_PRIMARY: u32 = 0x0000_0131;
pub(crate) const CC_CREATE: u32 = 0x0000_0153;
pub(crate) const CC_OBJECT_CHANGE_AUTH: u32 = 0x0000_0150;
pub(crate) const CC_UNSEAL: u32 = 0x0000_015E;
pub(crate) const CC_LOAD: u32 = 0x0000_0157;
pub(crate) const CC_SIGN: u32 = 0x0000_015D;
pub(crate) const CC_ECDH_Z_GEN: u32 = 0x0000_0154;
pub(crate) const CC_ECDH_KEY_GEN: u32 = 0x0000_0163;
pub(crate) const CC_HMAC: u32 = 0x0000_0155;
pub(crate) const CC_HMAC_START: u32 = 0x0000_015B;
pub(crate) const CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
pub(crate) const CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
pub(crate) const CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub(crate) const CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub(crate) const CC_STARTUP: u32 = 0x0000_0144;
pub(crate) const CC_GET_CAPABILITY: u32 = 0x0000_017A;
pub(crate) const CC_PCR_READ: u32 = 0x0000_017E;
pub(crate) const CC_PCR_EXTEND: u32 = 0x0000_0182;
pub(crate) const CC_READ_PUBLIC: u32 = 0x0000_0173;
pub(crate) const CC_GET_RANDOM: u32 = 0x0000_017B;
pub(crate) const CC_HASH: u32 = 0x0000_017D;
pub(crate) const CC_POLICY_AUTH_VALUE: u32 = 0x0000_016B;
pub(crate) const CC_POLICY_COMMAND_CODE: u32 = 0x0000_016C;
pub(crate) const CC_POLICY_OR: u32 = 0x0000_0171;
pub(crate) const CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;
pub(crate) const CC_POLICY_PCR: u32 = 0x0000_017F;
pub(crate) const CC_POLICY_RESTART: u32 = 0x0000_0180;
pub(crate) const CC_POLICY_PASSWORD: u32 = 0x0000_018C;

pub(crate) const CC_PCR_EVENT: u32 = 0x0000_013C;
pub(crate) const CC_PCR_RESET: u32 = 0x0000_013D;
pub(crate) const CC_SHUTDOWN: u32 = 0x0000_0145;

pub(crate) const CC_SEQUENCE_COMPLETE: u32 = 0x0000_013E;
pub(crate) const CC_SEQUENCE_UPDATE: u32 = 0x0000_015C;
pub(crate) const CC_EVENT_SEQUENCE_COMPLETE: u32 = 0x0000_0185;
pub(crate) const CC_HASH_SEQUENCE_START: u32 = 0x0000_0186;

pub(crate) const CC_INCREMENTAL_SELF_TEST: u32 = 0x0000_0142;
pub(crate) const CC_SELF_TEST: u32 = 0x0000_0143;
pub(crate) const CC_STIR_RANDOM: u32 = 0x0000_0146;
pub(crate) const CC_GET_TEST_RESULT: u32 = 0x0000_017C;
pub(crate) const CC_TEST_PARMS: u32 = 0x0000_018A;

pub(crate) const RC_SUCCESS: u32 = 0x000;
pub(crate) const RC_NEEDS_TEST: u32 = 0x153;
pub(crate) const RC_BAD_TAG: u32 = 0x01E;
// Format zero: `RC_VER1 + n`, and `RC_WARN + n` for the warnings.
pub(crate) const RC_INITIALIZE: u32 = 0x100;
pub(crate) const RC_FAILURE: u32 = 0x101;
pub(crate) const RC_DISABLED: u32 = 0x120;
pub(crate) const RC_SEQUENCE: u32 = 0x103;
pub(crate) const RC_AUTH_TYPE: u32 = 0x124;
pub(crate) const RC_PCR_CHANGED: u32 = 0x128;
pub(crate) const RC_AUTH_MISSING: u32 = 0x125;
pub(crate) const RC_COMMAND_SIZE: u32 = 0x142;
pub(crate) const RC_COMMAND_CODE: u32 = 0x143;
pub(crate) const RC_AUTHSIZE: u32 = 0x144;
pub(crate) const RC_AUTH_CONTEXT: u32 = 0x145;
pub(crate) const RC_OBJECT_MEMORY: u32 = 0x902;
pub(crate) const RC_REFERENCE_H0: u32 = 0x910;
pub(crate) const RC_SESSION_HANDLES: u32 = 0x905;
pub(crate) const RC_AUTH_UNAVAILABLE: u32 = 0x12F;
pub(crate) const RC_NV_RANGE: u32 = 0x146;
pub(crate) const RC_NV_LOCKED: u32 = 0x148;
pub(crate) const RC_NV_AUTHORIZATION: u32 = 0x149;
pub(crate) const RC_NV_UNINITIALIZED: u32 = 0x14A;
pub(crate) const RC_NV_SPACE: u32 = 0x14B;
pub(crate) const RC_NV_DEFINED: u32 = 0x14C;
pub(crate) const RC_LOCALITY: u32 = 0x907;
pub(crate) const RC_REFERENCE_S0: u32 = 0x918;
pub(crate) const RC_LOCKOUT: u32 = 0x921;
pub(crate) const RC_NV_UNAVAILABLE: u32 = 0x923;
pub(crate) const RC_CPHASH: u32 = 0x151;
// Format one: `RC_FMT1 + n`, which takes the modifiers below.
pub(crate) const RC_ATTRIBUTES: u32 = 0x082;
pub(crate) const RC_POLICY_FAIL: u32 = 0x09D;
pub(crate) const RC_POLICY_CC: u32 = 0x0A4;
pub(crate) const RC_RESERVED_BITS: u32 = 0xA1;
pub(crate) const RC_HASH: u32 = 0x083;
pub(crate) const RC_HIERARCHY: u32 = 0x085;
pub(crate) const RC_RANGE: u32 = 0x08D;
pub(crate) const RC_SIGNATURE: u32 = 0x09B;
pub(crate) const RC_TAG: u32 = 0x097;
pub(crate) const RC_ECC_POINT: u32 = 0x0A7;
pub(crate) const RC_VALUE: u32 = 0x084;
pub(crate) const RC_HANDLE: u32 = 0x08B;
pub(crate) const RC_MODE: u32 = 0x089;
pub(crate) const RC_KDF: u32 = 0x08C;
pub(crate) const RC_NONCE: u32 = 0x08F;
pub(crate) const RC_SIZE: u32 = 0x095;
pub(crate) const RC_SYMMETRIC: u32 = 0x096;
pub(crate) const RC_INSUFFICIENT: u32 = 0x09A;
pub(crate) const RC_SCHEME: u32 = 0x092;
pub(crate) const RC_TYPE: u32 = 0x08A;
pub(crate) const RC_KEY: u32 = 0x09C;
pub(crate) const RC_INTEGRITY: u32 = 0x09F;
pub(crate) const RC_TICKET: u32 = 0x0A0;
pub(crate) const RC_AUTH_FAIL: u32 = 0x08E;
pub(crate) const RC_BAD_AUTH: u32 = 0x0A2;
pub(crate) const RC_BINDING: u32 = 0x0A5;
pub(crate) const RC_CURVE: u32 = 0x0A6;

const RC_P: u32 = 0x040;
const RC_S: u32 = 0x800;
const RC_1: u32 = 0x100;

pub(crate) const SU_CLEAR: u16 = 0x0000;
pub(crate) const SU_STATE: u16 = 0x0001;
pub(crate) const CAP_ALGS: u32 = 0x0000_0000;
pub(crate) const CAP_HANDLES: u32 = 0x0000_0001;
pub(crate) const CAP_COMMANDS: u32 = 0x0000_0002;
pub(crate) const CAP_PCRS: u32 = 0x0000_0005;
pub(crate) const CAP_TPM_PROPERTIES: u32 = 0x0000_0006;
pub(crate) const CAP_PCR_PROPERTIES: u32 = 0x0000_0007;
pub(crate) const CAP_ECC_CURVES: u32 = 0x0000_0008;
pub(crate) const ALG_SHA256: u16 = 0x000B;
pub(crate) const ALG_SHA384: u16 = 0x000C;
pub(crate) const ALG_HMAC: u16 = 0x0005;
pub(crate) const ALG_AES: u16 = 0x0006;
pub(crate) const ALG_KEYEDHASH: u16 = 0x0008;
pub(crate) const ALG_XOR: u16 = 0x000A;
pub(crate) const ALG_NULL: u16 = 0x0010;
pub(crate) const ALG_ECDSA: u16 = 0x0018;
pub(crate) const ALG_ECDH: u16 = 0x0019;
pub(crate) const ALG_ECC: u16 = 0x0023;
pub(crate) const ALG_CFB: u16 = 0x0043;
pub(crate) const ECC_NIST_P256: u16 = 0x0003;
pub(crate) const ST_CREATION: u16 = 0x8021;
pub(crate) const ST_VERIFIED: u16 = 0x8022;
pub(crate) const ST_AUTH_SECRET: u16 = 0x8023;
pub(crate) const ST_HASHCHECK: u16 = 0x8024;
pub(crate) const RH_PLATFORM: u32 = 0x4000_000C;
pub(crate) const RH_OWNER: u32 = 0x4000_0001;
pub(crate) const RH_LOCKOUT: u32 = 0x4000_000A;
pub(crate) const RH_ENDORSEMENT: u32 = 0x4000_000B;
/// The first octets of every structure the TPM makes itself (`TPM_GENERATED`).
pub(crate) const TPM_GENERATED_VALUE: u32 = 0xFF54_4347;
pub(crate) const HT_PCR: u8 = 0x00;
pub(crate) const HT_NV_INDEX: u8 = 0x01;
/// `TPM_HT_LOADED_SESSION` and `TPM_HT_SAVED_SESSION`, which only `TPM2_GetCapability` takes.
pub(crate) const HT_LOADED_SESSION: u8 = 0x02;
pub(crate) const HT_SAVED_SESSION: u8 = 0x03;
pub(crate) const HT_PERMANENT: u8 = 0x40;
pub(crate) const HT_PERSISTENT: u8 = 0x81;
pub(crate) const HT_TRANSIENT: u8 = 0x80;
/// `PLATFORM_PERSISTENT`: persistent handles below it are the owner's to assign, from it up the platform's (Part 2
/// Table 29, Part 3 28.5).
pub(crate) const PLATFORM_PERSISTENT: u32 = 0x8180_0000;
/// `TRANSIENT_FIRST`: the handle of the first loaded object.
pub(crate) const TRANSIENT_FIRST: u32 = 0x8000_0000;
pub(crate) const SE_HMAC: u8 = 0x00;
/// `HMAC_SESSION_FIRST`: the handle of the first HMAC session.
pub(crate) const HMAC_SESSION_FIRST: u32 = 0x0200_0000;
pub(crate) const SE_POLICY: u8 = 0x01;
pub(crate) const SE_TRIAL: u8 = 0x03;
/// `POLICY_SESSION_FIRST`: the handle of the first policy or trial session.
pub(crate) const POLICY_SESSION_FIRST: u32 = 0x0300_0000;
pub(crate) const HT_POLICY_SESSION: u8 = 0x03;
pub(crate) const RH_NULL: u32 = 0x4000_0007;
pub(crate) const RS_PW: u32 = 0x4000_0009;
/// `TPM_HT_HMAC_SESSION` and `TPM_HT_POLICY_SESSION` (Table 27), the top octet of a session handle.
pub(crate) const HT_SESSIONS: [u8; 2] = [0x02, 0x03];

/// A format-one code about parameter `n`.
pub(crate) const fn in_parameter(code: u32, n: u32) -> u32 {
    code + RC_P + n * RC_1
}

/// A format-one code about handle `n`.
pub(crate) const fn in_handle(code: u32, n: u32) -> u32 {
    code + n * RC_1
}

/// A format-one code about session `n`.
pub(crate) const fn in_session(code: u32, n: u32) -> u32 {
    code + RC_S + n * RC_1
}
