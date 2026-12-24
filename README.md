# vtpmkit

A software TPM 2.0 device that answers tpmkit's command stream, for virtual-TPM work with Hyper-V guests and passkey and key-attestation tests

Status: `Device::execute` takes a command buffer and returns a response buffer, and implements `TPM2_Startup`, the
properties query of `TPM2_GetCapability`, and `TPM2_PCR_Read` and `TPM2_PCR_Extend` on SHA-256 and SHA-384 banks, starts and flushes unbound HMAC sessions, and creates, loads and signs with ECC P-256 keys under the owner hierarchy, and defines, writes and reads NV indexes held in memory. Nothing else is
implemented, and it is not on crates.io.

## Use

    cargo add vtpmkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
