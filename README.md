# vtpmkit

A software TPM 2.0 device that answers tpmkit's command stream, for virtual-TPM work with Hyper-V guests and passkey and key-attestation tests

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add vtpmkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
