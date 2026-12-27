# vtpmkit

A software TPM 2.0 device that lives in memory: command bytes in, response bytes out. It is for tests and lab work that
need no hardware. It is not a hardware TPM, claims no conformance, and protects nothing.

It implements fifty-nine commands: `TPM2_Startup` and `Shutdown`; `TPM2_GetCapability` for its algorithms, handles,
commands, PCR banks and properties, ECC curves and the TPM properties of things it has; `TPM2_SelfTest`,
`IncrementalSelfTest` and `GetTestResult` (software known-answer tests, run only when asked), `TestParms` and
`StirRandom` (mixed into what `GetRandom` returns); `TPM2_PCR_Read`, `PCR_Extend`, `PCR_Event` and `PCR_Reset` on
SHA-256 and SHA-384 banks; HMAC, policy and trial sessions (`TPM2_StartAuthSession`, `TPM2_FlushContext`), bound
to an entity or not, salted with an ECC P-256 storage parent or decryption key or not (no RSA or symmetric salt), with
parameter encryption (AES-128-CFB or XOR; there is no audit session);
`TPM2_PolicyAuthValue`, `PolicyPassword`, `PolicyPCR`, `PolicyCommandCode`, `PolicyOR`, `PolicyRestart` and
`PolicyGetDigest`;
`TPM2_PolicySecret` (no expiration: there is no clock, so no ticket) and `PolicyAuthorize`;
`TPM2_CreatePrimary`, `Create`, `Load`, `ReadPublic` and `Sign` with ECC P-256 keys under the owner hierarchy;
`TPM2_ECDH_ZGen` with ECC P-256 decryption keys made the same way (the shared point, with no KDF) and `TPM2_ECDH_KeyGen`
with the public point of any loaded ECC key;
`TPM2_LoadExternal` of a public ECC P-256 signing key (never a private part) and `TPM2_VerifySignature` (ECDSA with
SHA-256), which returns a verified ticket;
`TPM2_HierarchyChangeAuth` (owner, platform and lockout), `Clear` and `ClearControl`;
`TPM2_EvictControl` (at most seven persistent keys, which survive a TPM Reset but are held in memory only: nothing is
written to disk, and they are gone with the process);
`TPM2_DictionaryAttackLockReset` and `DictionaryAttackParameters`, with dictionary attack protection for keys without
`noDA`, NV indexes without `TPMA_NV_NO_DA` and lockoutAuth (the device has no clock: `Device::time_passed` says how
much powered time has gone by);
`TPM2_GetRandom`; `TPM2_Hash` with SHA-256 and SHA-384, whose hash-check ticket `Sign` verifies;
`TPM2_HashSequenceStart`, `SequenceUpdate`, `SequenceComplete` and `EventSequenceComplete` (hash, event and HMAC
sequences, which share the three object slots);
`TPM2_HMAC` and `HMAC_Start` with HMAC-SHA256 keys that `CreatePrimary` and `Create` make (the device makes the secret;
a caller cannot supply one, and `Sign` and `VerifySignature` do not take such a key);
`TPM2_Unseal` of sealed data objects (1 to 128 octets that `CreatePrimary` or `Create` take), opened by password, HMAC or
policy session, and `TPM2_ObjectChangeAuth` for a child of a storage key; and
`TPM2_NV_DefineSpace`, `UndefineSpace`, `ReadPublic`, `Write`, `Increment`, `SetBits`, `Extend`, `Read`, `ReadLock`,
`WriteLock` and `GlobalWriteLock` on ordinary, counter, bit field and extend indexes, with their lock, orderly and
clear-on-startup attributes (no orderly counter and no `NV_ChangeAuth`, which needs a policy on the index).
`Device::tpm_init` stands in for a power cycle, after which `Startup(STATE)` resumes what `Shutdown(STATE)` saved.
Everything is lost when the device is dropped. There is no attestation command, endorsement key or guest transport.
Policy support is partial: a policy session authorizes only `TPM2_Sign`, `HMAC`, `HMAC_Start` and `ECDH_ZGen` with a key that has an
`authPolicy`, `TPM2_Unseal` and `TPM2_ObjectChangeAuth` with a sealed object or such a key (and `TPM2_PolicySecret` for
one), the assertions are only those listed above, and there is no policy
on storage keys, NV indexes, PCRs or the hierarchies.

## Use

    cargo add vtpmkit

```rust
let mut device = vtpmkit::Device::new();
// TPM2_Startup(TPM_SU_CLEAR): tag, size, command code, startup type.
let response = device.execute(&[0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0]);
assert_eq!(response, [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0, 0]);
```

## Develop

The tests drive the device with `tpmkit`, taken from a checkout beside this one:

    git clone https://github.com/b1tninja-labs/tpmkit ../tpmkit

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see [docs/msrv.md](https://github.com/b1tninja-labs/vtpmkit/blob/main/docs/msrv.md)). Contributing:
[CONTRIBUTING.md](https://github.com/b1tninja-labs/vtpmkit/blob/main/CONTRIBUTING.md).
