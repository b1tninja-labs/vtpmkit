# Instructions for coding agents

`vtpmkit` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.

## This project

`PLAN.md` is the design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md`
the sources and what was read. Scaffolded 2026-12-20 at the owner's request; thirty-eight TPM commands are implemented. It is the device end
of `tpmkit`'s wire, not a second client.

- No command code, handle, structure layout or algorithm identifier from memory. Read it, cite it in `docs/sources.md`.
- Never claim conformance; never present the device as hardware; never persist or export secret state unless decision D5
  allows it.
- Never connect this device to a Hyper-V guest or a real TPM path, and never turn on a virtual machine's TPM, without the
  owner (`hyperward`'s `AGENTS.md`).
