# vtpmkit roadmap: the obligation matrix and the open decisions

Written 2026-12-20. `vtpmkit` is a Rust workspace; `PLAN.md` holds the design and the ladder, `docs/sources.md` the
sources and what was read. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Every row is `[open]` today and no TCG document was read for this project.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the stub, or says `none` for a row whose work is not code.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Spine: read the TCG TPM 2.0 Library parts that define the command set, state and responses, write each section and what was read into `docs/sources.md`, and fix the revision with `tpmkit`'s decision D2 (rung 0) | TCG TPM 2.0 Library Parts 1 to 4 and ISO/IEC 11889 as served by `primarysource` (unread by this project) | none: review |
| [open] | Device object: one command buffer in, one response buffer out; a malformed or truncated buffer yields the specified error response and never a panic, shown by a fuzz-style test (rung 1) | TCG TPM 2.0 Library Parts 1 and 3 (unread) | none: not started |
| [open] | Startup and one read-only capability query answered, with `tpmkit` as the client in the test (rung 2) | TCG TPM 2.0 Library Part 3 (unread); `tpmkit` ROADMAP rung 3 | none: not started |
| [open] | PCR extend and read (rung 3) | TCG TPM 2.0 Library Part 3 (unread) | none: not started |
| [open] | Sessions and authorization checked on the device side with the primitives `tpmkit` already holds (rung 4) | TCG TPM 2.0 Library Parts 1 and 3 (unread); `tpmkit` rung 4 | none: not started |
| [open] | Key creation, load and sign, and the signature verified by code outside the device (rung 5) | TCG TPM 2.0 Library Part 3 (unread) | none: not started |
| [open] | The device's identity states that it is virtual, and no endorsement or manufacturer value could be mistaken for a vendor's (all rungs) | `PLAN.md`, "What it must not do" | none: not started |
| [open] | NV storage, and persistence only if D5 allows it (rung 6) | TCG TPM 2.0 Library Part 3 (unread); decision D5 | none: not started |

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| D1 | Name: `vtpmkit` was free on crates.io on 2026-12-20; publish at all? | `publish = false` stays |
| D2 | Which TCG revision, shared with `tpmkit`'s D2 | nothing built until answered |
| D3 | Path dependency on `tpmkit` for marshalling and constants, or a separate copy | no dependency |
| D4 | Any connection to a Hyper-V guest, and by what route | none: a lab device only |
| D5 | May the device persist state (an NV file, an endorsement seed) and where | no: memory only |
