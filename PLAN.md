# vtpmkit: a software TPM 2.0 device

Status: **scaffolded 2026-12-20 at the owner's request; untiered and unsequenced; thirty-eight commands implemented.** The Rust
workspace and its gates exist; rungs 0 to 6 are done and no row of `ROADMAP.md` is `[open]`.

## The idea

`tpmkit` is a **client**: it marshals commands, parses responses and speaks to a TPM through a `Transport`, and its plan
says in terms that a TPM implementation or simulator is "a test peer, not something built here". `vtpmkit` is the other
end of that wire: a software TPM 2.0 that receives a command buffer and returns a response buffer, so that key,
attestation and passkey work can run with no hardware, no real owner secrets and no risk to a real TPM's state.

Uses, in order of how close they are: a deterministic peer for `tpmkit`'s round-trip tests (today a simulator's socket
stands in, `tpmkit-sim`); a TPM-backed signing seam for `ctapkit`'s virtual authenticator and for a TPM-backed virtual
smart card (both noted in `tpmkit`'s design documents); and a lab device for Hyper-V guest work. For the last, note that
Hyper-V's own virtual TPM is implemented inside the host's worker process; this project does not replace it, and any
connection to a guest is a separate decision (D4).

## Where the neighbours stop

| Concern | Where it lives |
|---|---|
| Command and response marshalling, handles, sessions, the `Transport` trait | `tpmkit` |
| Test peer over a simulator's TCP socket | `tpmkit-sim` (inside `tpmkit`) |
| Key signing for passkeys | `ctapkit` (plan) |
| Hyper-V virtual machine control and the guest's TPM setting | `hyperward` (never turn a TPM on without asking; see its `AGENTS.md`) |

Whether `vtpmkit` reuses `tpmkit`'s marshalling by path dependency (D3) or defines its own is open.

## What it must not do

- **Pretend to be hardware.** Its manufacturer is the TCG registry's simulator value and its vendor strings say virtual, and it has no
  endorsement hierarchy or certificate, so a verifier can refuse it, the same rule `ctapkit` sets for a virtual authenticator.
- **Persist or export secrets without an owner decision (D5).** The default is a device that lives in memory and is
  gone when the process ends.
- **Claim conformance.** A software TPM passing its own tests is not a result about any other TPM. A conformance claim
  needs the TCG test material and a named run.
- **Claim a command code, handle, structure layout or algorithm identifier from memory.** The `tcg` collection and
  ISO/IEC 11889 are served by `primarysource` (per `tpmkit/docs/sources.md`, 2026-12-15); read them and cite them in
  `docs/sources.md` in the same change.

## Ladder

0. Sources: read the Library parts that define commands and state, record sections in `docs/sources.md`, choose the
   revision (with `tpmkit`'s D2).
1. A device object that accepts a command buffer and returns a response buffer; a malformed buffer gets the
   specified error and never a panic.
2. Startup and a first read-only capability query.
3. PCRs: extend and read.
4. Sessions and authorization, with the primitives `tpmkit` already holds.
5. Key creation, load, sign and a signature check from outside.
6. NV storage, and persistence if D5 allows it.

A rung is done when its rows are `[ok]` with a test that can fail; the first test is that `tpmkit` can drive the device.
