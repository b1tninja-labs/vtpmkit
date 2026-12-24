# vtpmkit roadmap: the obligation matrix and the open decisions

Written 2026-12-20. `vtpmkit` is a Rust workspace; `PLAN.md` holds the design and the ladder, `docs/sources.md` the
sources and what was read. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. Rungs 1 to 4 are the `[ok]` rows. Source reading was done 2026-12-20 to 23 (`docs/sources.md`); only the sections listed there count as read. The baseline is 01.59 (D2); the sections read in 01.38 were compared with 01.59 by text diff on 2026-12-23 (`docs/sources.md`, "Checked against 01.59").

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the stub, or says `none` for a row whose work is not code.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Spine: read the TCG TPM 2.0 Library parts that define the command set, state and responses, write each section and what was read into `docs/sources.md`, and fix the revision with `tpmkit`'s decision D2 (rung 0) | `tcg` and `iso` are served (checked 2026-12-20); read 2026-12-20 to 23: the sections logged in `docs/sources.md`; not read: most of Part 2, Part 4, most command tables; revision recommendation in `docs/sources.md` awaits owner D2 | none: review |
| [ok] | Device object: one command buffer in, one response buffer out; a malformed or truncated buffer yields the specified error response and never a panic, shown by a fuzz-style test (rung 1) | TCG TPM 2.0 Library Rev 01.59 (read in 01.38, compared 2026-12-23) Part 3 5.2 (header checks), 5.3 (mode checks), 5.8 (unmarshaling errors), 6.1 (tag), 6.2 (response codes), Part 1 18, Part 2 6.6.1 and Tables 13-15, 19 read 2026-12-20 and 21; `TPM_RC` values (Part 2 Table 16) read 2026-12-23; most Part 2 type definitions not read; built as `crates/vtpmkit/src/device.rs`: the three header checks of Part 3 5.2 only. No command is implemented, so parameter unmarshaling errors (5.8) arrive with each command and the mode checks (5.3) with rung 2 | `crates/vtpmkit/tests/device.rs` (6 tests, passed 2026-12-23; constructed vectors, no TPM or simulator peer): `an_unimplemented_command_is_refused_by_code_with_either_tag`, `an_unrecognised_tag_is_answered_first_and_in_the_tpm12_form`, `a_size_that_is_not_the_buffer_length_is_refused`, `every_truncation_of_a_command_is_answered`, `a_header_too_short_for_a_code_but_truthful_about_its_size_is_refused_by_code`, `arbitrary_buffers_get_exactly_one_of_the_three_answers` (50000 seeded buffers, not a fuzzer). Broken once each and reverted: no-sessions tag on the bad-tag reply, size not checked, unchecked slice of the size field |
| [ok] | Startup and one read-only capability query answered, with `tpmkit` as the client in the test (rung 2) | TCG TPM 2.0 Library Rev 01.59 (read in 01.38, compared 2026-12-23) Part 3 9.2, 9.3, 30.2 and Part 1 12.2 to 12.4 read 2026-12-20 and 21; Part 2 capability types (Tables 20, 22, 23, 39, 94, 105, 109, 110) read 2026-12-23; `tpmkit` ROADMAP rung 3; Part 3 9.3, 30.2 and 5.3, 5.5, 5.8 re-read in 01.59 on 2026-12-23. Gaps: no sessions (an audit session on GetCapability is refused), no Shutdown so `Startup(STATE)` is always refused, only `TPM_CAP_TPM_PROPERTIES` with ten properties, no Failure mode; `TPM_RC_SIZE` for leftover octets is inferred | `crates/vtpmkit/tests/client.rs` (6 tests, passed 2026-12-23; `tpmkit` builds and parses, dev-dependency by path, so CI needs the sibling checkout): `nothing_but_startup_is_taken_before_startup`, `a_refused_startup_leaves_the_device_unstarted`, `the_revision_is_read_from_the_properties`, `the_identity_says_virtual_and_names_no_vendor`, `a_query_returns_one_group_and_says_when_there_is_more`, `what_is_not_implemented_is_refused`. Broken once each and reverted: no startup check, a failed startup starting the device, group boundary ignored, moreData fixed to NO, revision changed, leftover octets accepted |
| [ok] | PCR extend and read (rung 3) | TCG TPM 2.0 Library Rev 01.59 Part 3 5.5, 5.6 (password), 22.1, 22.2, 22.4; Part 2 Tables 45, 79, 93, 109-111 and the session attributes table; PC Client PTP 1.05 4.6, Tables 6 and 7 (read 2026-12-23). Built: SHA-256 and SHA-384 banks of 24 at locality 0 (SHA-384 added after the rung; the update counter advances once for each bank changed, Part 3 22.1), password authorization with the empty authValue on `PCR_Extend` only. Gaps: no `PCR_Reset`, `PCR_Event` or `PCR_Allocate`, PCR properties not reported by `GetCapability`, no audit session on `PCR_Read`; the error codes for a malformed authorization area are partly inferred | `crates/vtpmkit/tests/pcr.rs` (10 tests, passed 2026-12-23; `tpmkit` builds and parses, expected digests computed with Python `hashlib`): `an_extend_hashes_the_old_value_with_the_digest_and_counts`, `startup_values_follow_the_profile`, `some_pcrs_are_uncounted_and_some_cannot_be_extended`, `a_read_returns_at_most_eight_and_says_which`, `a_refused_extend_changes_nothing`, `every_truncation_and_single_octet_change_of_an_extend_is_answered`, `each_bank_hashes_with_its_own_algorithm`, `two_digests_for_one_bank_extend_it_twice_and_count_once`, `a_bad_second_digest_leaves_the_first_bank_alone`, `a_read_of_two_banks_shares_the_eight`. Broken once each and reverted: digest and old value swapped, locality ignored, every PCR counted, no eight-value limit, reset values all zero, any password accepted, extend before authorization; for two banks: SHA-384 bank hashing with SHA-256, one count for all banks or one per digest, second digest ignored, eight values per selection, empty selection dropped, any digest count taken |
| [ok] | Sessions and authorization checked on the device side with the primitives `tpmkit` already holds (rung 4) | TCG TPM 2.0 Library Rev 01.59 Part 1 18.7, 18.8, 19.6, Part 3 5.5 to 5.7, 11.1, 28.4 (read 2026-12-23). Built: unbound, unsalted SHA-256 HMAC sessions, three slots, `TPM2_StartAuthSession` and `TPM2_FlushContext`, used to authorize `PCR_Extend`. The device computes the HMAC itself (`tpmkit` has only the `Crypto` trait, no backend). The HMAC key is empty because every authorized entity is a PCR: the tests cover binding to command, parameters and nonces, not knowledge of a secret. Gaps: no bound, salted or policy sessions, no parameter encryption, no audit sessions; several error codes for refused inputs are this device's choice | `crates/vtpmkit/tests/session.rs` (5 tests, passed 2026-12-23; `tpmkit` builds and parses, HMAC computed in the test from FIPS 198-1 over `sha2`): `an_hmac_session_authorizes_extends_and_rolls_its_nonce`, `a_replayed_or_altered_command_is_refused_and_changes_nothing`, `a_session_ends_when_asked_to_and_not_after_a_failure`, `three_sessions_load_and_flush_frees_one`, `only_unbound_unsalted_sha256_hmac_sessions_start`. Broken once each and reverted: HMAC not checked, nonce not rolled, continueSession ignored, parameters or name left out of cpHash, wrong rpHash, flush doing nothing or keeping the upper octet, short nonce accepted, policy type accepted |
| [open] | Key creation, load and sign, and the signature verified by code outside the device (rung 5) | TCG TPM 2.0 Library Rev 01.59 (read in 01.38, compared 2026-12-23) Part 3 12.1, 12.2, 12.4, 20.2, 24.1, Part 1 14, 23.7, 26 read 2026-12-23; Part 2 key structures not read; decisions D2, D5 | none: not started |
| [open] | The device's identity states that it is virtual, and no endorsement or manufacturer value could be mistaken for a vendor's (all rungs) | `PLAN.md`, "What it must not do" | none: not started |
| [open] | NV storage, and persistence only if D5 allows it (rung 6) | TCG TPM 2.0 Library Part 3 (unread); decision D5 | none: not started |

## Planned, not started

Kept here as prose, not rows. Nothing below is built, tested or claimed.

The only TPM chip available for development is the one in the owner's machine (owner, 2026-12-23). The owner ran
`tpmtool getdeviceinformation` on it that day: TPM 2.0, manufacturer AMD, specification 1.59, errata date 2020-06-18, PC
Client profile 1.05. Those are the chip's own reports; no command was sent to it for this project. Support for any other hardware is planned only.

- **Version 185 and 01.38 profiles.** Further behaviour sets for the device beside the 01.59 baseline, for the places
  where they differ. See D2.
- **TPM 1.2.** An optional feature, so that `tpmkit` can be tested against 1.x behaviour without old hardware. Blocked:
  the TPM 1.2 Main Specification is cited by served documents but was not found in the collection (searched
  2026-12-23). A matching client feature would change `tpmkit`'s non-goal, which is `tpmkit`'s owner decision. A test
  against this device alone would not show that a 1.2 chip works. 1.0 and 1.1 are not considered.

## Open decisions (owner)

| # | Decision | Default until answered |
|---|---|---|
| D1 | Name: `vtpmkit` was free on crates.io on 2026-12-20; publish at all? | `publish = false` stays |
| D2 | Which TCG revision, shared with `tpmkit`'s D2. **Decided by the owner 2026-12-23: Rev 01.59 with errata 1.8**, the revision the development chip reports. Other revisions are planned profiles. `tpmkit` took the same baseline the same day (its commit 71c0f5a) | decided; the cited 01.38 sections were compared with 01.59 on 2026-12-23 |
| D3 | Path dependency on `tpmkit` for marshalling and constants, or a separate copy | no dependency |
| D4 | Any connection to a Hyper-V guest, and by what route | none: a lab device only |
| D5 | May the device persist state (an NV file, an endorsement seed) and where | no: memory only |
