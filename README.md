# vtpmkit

A software TPM 2.0 device that answers tpmkit's command stream, for virtual-TPM work with Hyper-V guests and passkey and key-attestation tests

Status: `Device::execute` takes a command buffer and returns a response buffer, checking the header only. No TPM
command is implemented yet, and it is not on crates.io.

## Use

    cargo add vtpmkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
