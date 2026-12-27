//! A software TPM 2.0 device that lives in memory: command bytes in, response bytes out.
//!
//! It is for tests and lab work that need no hardware. It is not a hardware TPM, claims no conformance, and protects
//! nothing.
//!
//! ```
//! let mut device = vtpmkit::Device::new();
//! // TPM2_Startup(TPM_SU_CLEAR): tag, size, command code, startup type.
//! let response = device.execute(&[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0]);
//! assert_eq!(response, [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]);
//! ```
//!
//! Implemented: `TPM2_Startup`, `Shutdown`, `GetCapability` (algorithms, handles, commands, PCRs, PCR properties, ECC
//! curves and TPM properties), `SelfTest`, `IncrementalSelfTest` and `GetTestResult` (software known-answer tests),
//! `TestParms`, `StirRandom`, `PCR_Read`, `PCR_Extend`, `PCR_Event`, `PCR_Reset`, `StartAuthSession` (SHA-256;
//! HMAC, policy and trial, bound or not, salted with an ECC P-256 decryption key or not), `PolicyAuthValue`,
//! `PolicyPassword`, `PolicyPCR`,
//! `PolicyCommandCode`, `PolicyOR`, `PolicyRestart`,
//! `PolicyGetDigest`, `PolicySecret` (no expiration, so no ticket), `PolicyAuthorize`, `FlushContext`,
//! `CreatePrimary`, `Create`, `Load`, `ReadPublic`, `Sign` (ECC P-256, owner hierarchy), `LoadExternal` (a public key only)
//! and `VerifySignature`, `ECDH_ZGen` (ECC P-256 decryption keys) and `ECDH_KeyGen`, `GetRandom`, `Hash` (SHA-256 and
//! SHA-384, with the hash-check ticket that `Sign` verifies) and `NV_DefineSpace`, `UndefineSpace`, `ReadPublic`,
//! `Write`, `Increment`, `SetBits`, `Extend`, `Read`, `ReadLock`, `WriteLock`, `GlobalWriteLock` (ordinary, counter, bit
//! field and extend indexes; no `NV_ChangeAuth`),
//! `HierarchyChangeAuth` (owner, platform and lockout), `Clear`, `ClearControl`, `EvictControl`,
//! `DictionaryAttackLockReset`, `DictionaryAttackParameters` (with dictionary attack protection; no clock, so
//! [`Device::time_passed`] says how much powered time has gone by), hash, event and HMAC
//! sequences (`HashSequenceStart`, `HMAC_Start`, `SequenceUpdate`, `SequenceComplete`, `EventSequenceComplete`), and
//! `HMAC` with HMAC-SHA256 keys that `CreatePrimary` and `Create` make, and `Unseal` of the sealed data objects that they
//! take, with `ObjectChangeAuth` for a child of a storage key.
//! Nothing is written to disk: a "persistent" object survives a TPM Reset ([`Device::tpm_init`]) and is lost with the
//! process. A policy session authorizes only `Sign`, `HMAC`, `HMAC_Start` and `ECDH_ZGen` with a key that has an `authPolicy`, `Unseal`
//! and `ObjectChangeAuth` (and `PolicySecret` for one), and the only assertions are `PolicyAuthValue`, `PolicyPassword`, `PolicyPCR`,
//! `PolicyCommandCode`, `PolicyOR`, `PolicySecret` and `PolicyAuthorize`: there is no policy
//! on storage keys, NV indexes, PCRs or the hierarchies. A session may encrypt the first
//! parameter (AES-128-CFB or XOR), which hides nothing from an observer when the session has no key and the entity no
//! `authValue`. There is no RSA or symmetric salt, no audit
//! session, attestation command or endorsement key; the endorsement hierarchy has only a proof for hash-check tickets.

mod capability;
mod codes;
mod commands;
mod crypto;
mod da;
mod device;
mod hash;
mod hierarchy;
mod keys;
mod nv;
mod param;
mod params;
mod pcr;
mod selftest;
mod sequence;
mod session;
mod wire;

pub use device::Device;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "vtpmkit");
    }
}
