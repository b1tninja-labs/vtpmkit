# Sources

The sources for `vtpmkit`. Rule: a row of `ROADMAP.md` names an obligation only where the source below was **read**;
otherwise it is `[open]` and names the source to read. "Located" means a search found it and nothing more was read.

## What exists

Superseded 2026-12-20 by the check below; the 2026-12-15 claim in `tpmkit/docs/sources.md` was re-checked and holds.

### What is served (checked 2026-12-20)

`primarysource_collections` lists `tcg` and `iso` among 38 served collections.

- **`tcg` is served.** `tcg_info` answered for `tpm2-r138-part1` (Rev 01.38 Part 1, 2016-09, status `superseded`, 225
  sections), `tpm2-v184-part3` (Version 184, 2025-03, `superseded`, 483 sections) and `tpm2-v185-part3` (Version 185,
  2026-03-12, `final`, 509 sections). Searches also returned `tpm2-r183-part1/2/3` and `tpm2-r183-part3-code`,
  `tpm2-v184-part1`, `tpm2-v185-part1`, `tpm2-r138-errata116`, and PTP `ptp-1.04`, `-1.05`, `-1.06`, `-1.07` and
  `ptp-r43`. This agrees with `tpmkit/docs/sources.md` (25 PDFs, imported 2026-12-15), except that the revision
  tpmkit calls "01.83" appears here as `r183` and Version 184 is served as well. I did not enumerate all 25.
  **Missed on 2026-12-20, found 2026-12-23:** Rev 01.59 is served too: `tpm2-r159-part1`, `-part2`, `-part3` (2019-11,
  `superseded`, retrieved 2026-12-17) and `tpm2-r159-errata18` (Errata 1.8). Part 4 of 01.59 (text and code) was found locally on 2026-12-23 and has not been read for these rungs. None of
  their text has been read for the rungs below.
- **ISO/IEC 11889:2015 is served**: `iso:11889-1@2015` to `iso:11889-4@2015` (`iso_docs`; Part 3 has 484 pages).
  Part 1 is marked "Corrected version".
- **Not served here**: nothing needed for rung 0 was missing. The collections that are not served (`bbf`, `cavp`,
  `cfr`, `cve`, `debpolicy`, `dmtf`, `gitdocs`, `kconfig`, `pep`, `pms`, `rpmdocs`, `usbids`, `zim`) have no bearing on a
  TPM. The tcg collection has no conformance or test-vector document that I found; none was searched for by name
  beyond the searches in the log.
- **Numbering differs between copies.** Rev 01.38 Part 3 as indexed numbers command processing 5, response values 6
  and `TPM2_Startup` 9.3. ISO/IEC 11889-3 numbers the same text 6, 7 and 10.3 (one clause more, a Scope/notation
  difference). Part 1's outline for 01.38 starts mid-document (first indexed clause 5.1) and the v184 and v185 Part 1
  number Startup at 10.2.3.1 and 9.2.3.1. Cite by document, heading and line range, never by number alone.

## What must be read

Still unread after rung 0:

- Part 2 structures beyond those listed below, Part 3 clauses for each command a rung builds, and Part 4 supporting
  routines. `tpmkit` has read parts of Part 2 for its constants; vtpmkit takes nothing
  from those notes without reading the section itself.
- The conformance and test material, if a conformance claim is ever wanted (it is not today).

## Rung 0 reading (2026-12-20)

All `tcg_read` text below is Rev 01.38 unless another document is named. Paraphrased; no specification text is held
here, and no value or code from memory.

**Part 3 5.1 Command Processing, introduction** (`tpm2-r138-part3`, lines 1028-1037). Defines the checks every
implementation must make. A response code in parentheses after a check is the normative code. Unless stated otherwise
the order of checks is not normative, so different TPMs may answer differently when a command has several errors.

**Part 3 5.2 Command Header Validation** (lines 1038-1056; same in ISO 11889-3 6.2 via `iso_read`, and v185 Part 3 5.2,
lines 1205-1222). Three checks, to be done in this order: the tag unmarshals and is one of the two allowed tags
(`TPM_RC_BAD_TAG`); a `UINT32` commandSize unmarshals and, where an interface buffer is loaded by hardware, the
octet count of the buffer matches it exactly (`TPM_RC_COMMAND_SIZE`); a `TPM_CC` unmarshals and is an implemented
command (`TPM_RC_COMMAND_CODE`). v185 words these three the same way.

**Part 3 5.3 Mode Checks** (lines 1057-1094; v185 lines 1223-1254). In order: in Failure mode, only `GetTestResult`
and `GetCapability` with the no-sessions tag are processed, anything else gets `TPM_RC_FAILURE`; in Field Upgrade mode
only the field-upgrade-data command is accepted (`TPM_RC_UPGRADE`); before `TPM2_Startup`, only Startup is accepted
(`TPM_RC_INITIALIZE`). Notes: a TPM may be in Failure mode from `_TPM_Init`, so the first Startup may be answered with
`TPM_RC_FAILURE`; some failures leave a TPM unable to record Startup, so it may answer the failure-mode commands
before Startup. Mode checks may come before or after header validation.

**Part 3 5.4 Handle Area Validation** (lines 1095-1168). Done after header validation, in any order. A handle count
implied by the command that is not satisfied, or a handle inconsistent with the command syntax, is `TPM_RC_VALUE`.
Per kind: a transient object must be loaded and a session must be present (`TPM_RC_REFERENCE_H0` plus the handle's
position); a persistent object's hierarchy must be enabled and the object present (`TPM_RC_HANDLE`, `TPM_RC_OBJECT_MEMORY`
if RAM is short); an NV index must exist, its hierarchy not be disabled (`TPM_RC_HANDLE`) and its read or write lock not
set when the command needs that access (`TPM_RC_NV_LOCKED`; the 01.38 text says `TPM_RC_LOCKED`, corrected by errata 1.16
section 2.37.4, lines 2391-2402); a hierarchy handle needs its enable set (`TPM_RC_HIERARCHY`);
a PCR handle must be in the supported range (`TPM_RC_VALUE`).

**Part 3 5.8 Parameter Unmarshaling** (lines 1362-1452). The parameters must be validated against their Part 2 types
even where a command does not use them. An unmarshaling error returns an error response and no command processing
occurs. Table 3 (checked 2026-12-21 against the raw page; the pairing holds, and Part 2 names the reserved-bits code
`TPM_RC_RESERVED_BITS` where Table 3 says `TPM_RC_RESERVED`) lists
codes for each class of failure, including `TPM_RC_INSUFFICIENT` (input buffer shorter than the type needs),
`TPM_RC_SIZE` (a size field larger or smaller than allowed), `TPM_RC_VALUE`, `TPM_RC_RESERVED` (reserved attribute bit
set), `TPM_RC_TAG`, `TPM_RC_TYPE`, `TPM_RC_SCHEME`, `TPM_RC_HASH`, `TPM_RC_KEY_SIZE`. The reference implementation adds
the parameter number to the code; that is optional.

**Part 3 5.9 Command Post Processing** (lines 1453-1485). A non-success result leaves session and audit data
untouched and produces a 10-octet response. On success with the sessions tag, the response parameter may be
encrypted, a new nonce is generated per session and an HMAC computed where appropriate. Password authorization has no
session nonce.

**Part 3 6.1 Tag** (lines 1488-1500). A successful response carries the command's tag; a failed one carries the
no-sessions tag. When the command tag is not one of the two allowed, the response is the TPM 1.2 compatible bad-tag
answer: tag `TPM_ST_RSP_COMMAND`, a 10-octet response size and `TPM_RC_BAD_TAG`. (The numeric values are in Part 2
and are not copied here.)

**Part 3 6.2 Response Codes** (lines 1502-1642). A non-success code means the command did not complete and TPM state
is unchanged, with the single exception that dictionary-attack logic may change on an authorization failure. Table 4
lists command-independent codes with their meaning: `TPM_RC_CANCELED`, `CONTEXT_GAP`, `LOCKOUT` (DA lockout),
`MEMORY`, `NV_RATE`, `NV_UNAVAILABLE`, `OBJECT_HANDLES`, `OBJECT_MEMORY`, `REFERENCE_Hx`, `REFERENCE_Sx`, `RETRY`,
`SESSION_HANDLES`, `SESSION_MEMORY`, `SUCCESS`, `TESTING`, `YIELDED`. `TPM_RC_SUCCESS` says anything else is a
10-octet error response. Every row was raw-checked (2026-12-21 and 23, pp. 14-16) and the pairing holds. Errata 1.16 section 2.37.3
confirms that a DA lockout refusal is `TPM_RC_LOCKOUT`.

**Part 1 12.2 Basic TPM Operational States** (lines 3941-4100). Power-off; Initialization on `_TPM_Init` (for a
software implementation `_TPM_Init` "may be a dedicated procedure call", which is what a device object's constructor
or reset would be); in Initialization the only expected first command is Startup (or field-upgrade data in FUM) and
anything else returns `TPM_RC_INITIALIZE` (or `TPM_RC_UPGRADE`) without entering Failure mode, and the TPM keeps
waiting. Startup types: Reset (Startup(CLEAR) after Shutdown(CLEAR) or no shutdown), Restart (Startup(CLEAR) after
Shutdown(STATE); PCR reset), Resume (Startup(STATE) after Shutdown(STATE)). Startup(STATE) with no preceding
Shutdown(STATE) returns `TPM_RC_VALUE`. Invalid NV state sends the TPM to Failure mode. Figure 5, read only as
extracted text, was not checked.

**Part 1 12.3 Self-Test Modes and 12.4 Failure Mode** (lines 4209-4305). Untested algorithms are tested on demand; a
failed test enters Failure mode (`TPM_RC_FAILURE`). After Startup, self-test commands may run tests, and until they
finish a command needing a testable function gets `TPM_RC_TESTING`. In Failure mode every command except
`GetTestResult` and `GetCapability` returns `TPM_RC_FAILURE`, and the only way out is `_TPM_Init`. Failure mode must
answer only a small set of properties through `TPM_CAP_TPM_PROPERTIES`: manufacturer, four vendor strings, vendor TPM
type and two firmware version values (names from the list; values are Part 2).

**Part 3 9.3.1 TPM2_Startup general description** (lines 1747-1860, partial). Startup is valid only after `_TPM_Init`;
a second Startup, or any other command when Startup is required, returns `TPM_RC_INITIALIZE`. A failed
restore of saved state on Restart or Resume enters Failure mode and returns `TPM_RC_FAILURE`. On any Startup: platform
hierarchy enable set, all transient objects, sessions and sequences flushed, lockoutAuth use enabled when
lockoutRecovery is zero. (The 01.38 text also resets time on any Startup; errata 1.16 section 2.10, lines 1893-1897,
removes that sentence. Part 1 36.2 on time was not read.) Reset also: platform auth and policy emptied, NV write-lock and `STCLEAR` handling, context
encryption key regenerated, resetCount incremented, restartCount cleared, PCR in all banks reset to defaults. Restart:
restartCount incremented, platform auth emptied, PCR reset. Resume: continues the H-CRTM method of the previous
Startup. The rest was read 2026-12-21, below.

**Errata 1.16 section 2.35** (`tpm2-r138-errata116`, lines 2335-2341). A reference-code issue in Part 3 9.3 means a
Restart after Startup from locality 3 is treated as a Reset, so restartCount might not be as expected. A device that
models localities must say which behaviour it follows.

## Further reading (2026-12-21)

Read by four subagents of this session with `tcg_read`, Rev 01.38 unless another document is named, and merged here.
Paraphrased. Their longer notes are outside the repository and are not a source.

### Response codes and header types

**Part 2 6.6.1** (lines 2746-2778). A response code is 32 bits with the upper bits zero. A failure response is tag,
size and code only; it leaves nonces, sessions, audit and state alone apart from dictionary-attack values.

**Part 2 Tables 13 to 15** (raw). Two formats, told apart by one bit. Format zero carries a TPM 2.0 flag, a vendor flag
and a warning flag. Format one carries a flag saying the error is in a parameter and a number: the parameter number,
or a handle position, or a session position offset from the handles. Only format-one codes take these modifiers.

**Part 2 Table 19** (raw, lines 3388-3427) and **Table 68** (layout, lines 5929-5944). The structure tag is a `UINT16`; a
command tag may be only no-sessions or sessions, and the failure code of that type is `TPM_RC_BAD_TAG`.

**Part 2 Table 16** (response-code values, pp. 38-42): the whole table was read raw on 2026-12-23. No value is copied
here; a test cites the table and page for the values it asserts.

**Conflict inside 01.38, open.** For an unrecognised command tag, Part 3 6.1 gives the TPM 1.2 compatible answer with
`TPM_RC_BAD_TAG`; Part 2 6.6.1 (lines 2768-2772) allows that only for a TPM with 1.2 compatibility and otherwise gives
the no-sessions tag with `TPM_RC_TAG`. No errata entry was found by search. Proposed for rung 1: follow Part 3 6.1,
which is the command-processing text, and name the choice in the test.

### Sessions, authorization and command structure

**Part 3 5.5 Session Area Validation** (lines 1169-1235). The sessions tag must match what the command needs
(`TPM_RC_AUTH_CONTEXT`, `TPM_RC_AUTH_MISSING`); `authorizationSize` has a minimum and a maximum derived from the header and
handles (`TPM_RC_AUTHSIZE`); a session handle must be HMAC, policy or the password handle and be loaded; at most three
sessions and one each of audit, decrypt and encrypt (`TPM_RC_ATTRIBUTES`); one session for each handle that needs
authorization.

**Part 3 5.6 Authorization Checks** (lines 1237-1346). Only for handles that need authorization, in a mandatory order:
availability of the authorization, physical presence, dictionary-attack lockout, role rules, policy checks, then the
HMAC or password check. A failure changes no state, except that `TPM_RC_AUTH_FAIL` may change the lockout count.

**Part 3 5.7 Parameter Decryption** (lines 1353-1360). Decryption happens before parameters are parsed; asking for it on
a command with no encryptable parameter is `TPM_RC_ATTRIBUTES`.

**Part 1 11.2 Command Processing Overview** (lines 2803-2946; illustrative, not normative). Header, handles,
authorizations, parameters, execute, marshal. State does not change until parameters and resources are validated.

**Part 1 18.1 to 18.8** (lines 5631-6195). Command: header, up to the command's handles, then `authorizationSize` and one
to three sessions only with the sessions tag, then parameters. Response: header, at most one handle, `parameterSize`
only with the sessions tag, parameters, sessions. Header sizes count the whole buffer; `authorizationSize` and
`parameterSize` exclude themselves. Tables 4 to 7 were layout text and were not verified.

**Errata 1.16 section 2.38.1** (lines 2438-2457): a reference-code size check in parameter encryption and decryption.

### `_TPM_Init`, Startup, Shutdown, testing and capability

**Part 3 9.2 `_TPM_Init`** (lines 1710-1744). Initializes and tests what the next command needs; platform-specific
signal, with no software way to raise it that does not also reset the platform. How a software device and its test
harness model this is a design point.

**Part 3 9.3, rest** (lines 1860-1917; Tables 5 and 6 raw). Resume requires the same H-CRTM method
(`TPM_RC_LOCALITY`). `TPM_SU_STATE` when a clear start is required is `TPM_RC_VALUE`, as is an unknown startup type.
`TPM2_Startup` takes the no-sessions tag and one startup-type parameter; its response is the header alone. The reference
code (`tpm2-r138-part3-code`, lines 2030-2351, read from 2030 only) restricts localities, which it says is a PC Client
rule, and does not treat a failed restore the way the prose does (prose: Failure mode). Errata 1.16 sections 2.35
(a Restart after a locality-3 Startup handled as Reset), 2.32 (PCR update counter with several banks), 2.36 (failed
tries after a non-orderly shutdown) and 2.6 (self-healing across boots) bear on later rungs.

**nullProof and nullSeed.** Part 3 of 01.38 does not mention them, but Part 1 37.4, Table 33 (lines 13297-13361, raw)
sets both afresh on each TPM Reset, as Version 185 does.

**Part 3 9.4 `TPM2_Shutdown`** (lines 1928-1999; Tables 7 and 8 raw). An orderly shutdown saves the volatile clock part;
the state type also saves session tracking, preserved PCR and related counters; loaded sessions and transient objects
are never saved. A later command may nullify the shutdown.

**Part 3 10.1 and 10.2** (lines 2000-2096). Nothing depending on an untested function is returned before its test;
`TPM_RC_TESTING` while tests run; a failed test enters Failure mode. 10.3 and 10.4 were not read.

**Part 3 30.2 `TPM2_GetCapability`** (lines 10729-10956; Tables 201 and 202 raw). The caller names a category, a first
property and a maximum count; the TPM may return fewer and says whether more remain. In Failure mode only the
properties listed in Part 1 12.4 are answered. The table of categories and return types (p. 342) agrees with Part 2
Table 22 on category, property type and return type (raw, 2026-12-23); Part 3 spells the ECC-curve category slightly
differently from Part 2.

### Version 185 against 01.38 with errata 1.16

Differences in meaning seen in the clauses compared:

1. **Part 3 6.1, unrecognised tag** (`tpm2-v185-part3`, lines 1633-1637). Version 185 makes the TPM 1.2 style answer
   depend on 1.2 compatibility and otherwise gives the no-sessions tag with `TPM_RC_TAG`, while its 5.2 still names
   `TPM_RC_BAD_TAG`. Its errata 1 does not address this.
2. **Part 3 9.3** (lines 1924-1993). Version 185 adds rules for ACT and for the PCR update counter and qualifies the PCR
   defaults on Restart.
3. **Part 1 self-test** (informative). The FIPS 140-2 note of 01.38 is replaced by a pointer to other guidance.

With errata 1.16 applied, the NV lock codes, the time reset and nullProof/nullSeed are not differences. Part 3 5.4
(otherwise), 5.8, 5.9, 6.2 and Part 1 operational states, self-test and Failure mode read the same in meaning; parts of
those tables were compared only as layout text. Not compared: 5.5 to 5.7, Part 2, 9.4, 10 and `TPM2_GetCapability`.

## Reading for rungs 1 to 5 (2026-12-23)

Four subagents. The `tcg_*` tools were not offered to them, so they read the pinned local copy: extracted text under
`D:\reference\tcg\corpus` (line numbers are file lines, which matched `tcg_read` numbering where compared) and
`pdftotext -raw` of the PDFs in `D:\reference\tcg\raw` (cited by table and page). PDF hashes were not re-checked and no
page image was viewed. Paraphrased; Rev 01.38 unless another revision is named.

### Capability and self-test types (rung 2)

- **Part 2 Tables 20, 22, 23, 39** (`TPM_SU`, `TPM_CAP`, `TPM_PT`, `TPMI_YES_NO`, raw): the constants a capability
  answer and Startup are built from. `TPM_PT` has a fixed group and a variable group.
- **Part 2 Tables 94, 105, 109, 110** and clause 10.10 (p. 105): a tagged property is a property and a 32-bit value; the
  list is a count and entries, capped by the maximum capability buffer; capability data is the category then a union,
  which has no arm for the vendor category.
- **Part 2 unmarshaling** (p. 21): an error returns a code with no command processing; a type's table may name the code.
- **Part 3 Tables 9 and 10** (`TPM2_SelfTest`, p. 31, raw): one yes/no parameter; header-only response.
- **Errata 1.16:** 2.24 replaces the specification year and day of year that a device reports (Part 2 Table 6), 2.22 and
  2.28 change the meaning of two other properties.

### PCRs (rung 3)

- **Part 1 17** (lines 5290-5630): extend hashes the old value with the new digest in the bank of its algorithm. A
  selection is a list of hash algorithm and bit array. A read may return fewer digests than selected and says which.
  Default values, reset localities and which PCRs survive Resume are platform attributes, and a virtual TPM may choose
  its own.
- **Part 3 22** (Tables 103, 104, 107, 108, 115, 116): extend and reset need the sessions tag and authorization of the
  PCR (extend also accepts the null handle and then does nothing); read needs none. Extend returns only the header and
  session area; read returns an update counter, the selection returned and the digests. Reset of a disallowed PCR is
  `TPM_RC_LOCALITY`.
- **Part 2 Tables 44, 72, 73, 85, 86, 101 to 103:** the handle, digest, selection and list types; one read returns at
  most eight digests.
- **Errata 1.16:** 2.32, the update counter rises once per bank on extend and once on reset; 2.27, a new PCR allocation
  takes effect at `_TPM_Init`.
- **Version 185:** no difference in meaning seen for extend, read, reset and their types (layout text).
- **Not decided:** how many PCRs, which banks, defaults and reset localities. The PC Client profile was not read.

### Authorization (rung 4)

- **Part 1 19.1 to 19.6** (lines 6359-7378): password, HMAC and policy authorization; nonce size rules; the session key
  (KDFa over the bind authValue and salt, empty when both handles are null); the authorization HMAC, its nonce order in
  each direction, the bound-session rule and the case where an empty hmac is allowed.
- **Part 1 19.7** (sampled: lines 7429-7628, 7755-7994) and **19.8** (lines 8295-8495): policy context values;
  dictionary-attack state, `TPM_RC_LOCKOUT`, and counted against uncounted failures.
- **Part 1 21.1 to 21.3** (lines 8685-8806): only the first parameter is encrypted, by XOR or CFB.
- **Part 3 11.1 `TPM2_StartAuthSession`** (lines 2263-2441): handles, parameters, response and its failure codes.
- **Errata 1.16:** 2.5, 2.6, 2.21 (the salt is asymmetric only), 2.36, 2.37.2, 2.37.3.
- **Version 185:** `StartAuthSession` requires the `decrypt` attribute on the salt key (`TPM_RC_ATTRIBUTES`); which
  policy sessions use the authValue in the HMAC and in encryption is spelled out.
- **To settle before rung 4:** 01.38 equation 28 and its own note (line 6798) disagree on the authValue for a salted and
  bound policy session (follow the note, as 185 does); Part 1 19.8.3 names `TPM_RC_POLICY` where Part 3 5.6 names
  `TPM_RC_POLICY_FAIL`; a password session's `continueSession` is described both as ignored and as the only settable bit.

### Keys (rung 5)

- **Part 3 12.1, 12.2, 12.4, 20.2, 24.1** (Create, Load, ReadPublic, Sign, CreatePrimary; Tables 19 to 22, 25, 26, 99,
  100, 157, 158, raw): the same template, data and seed must give the same primary object; Create returns the private
  area to the caller and leaves nothing loaded; Load checks integrity before decrypting.
- **Part 1 14.3, 14.4, 23.7, 26.4 to 26.7, 27.6, 27.7.5, 37.3, 37.5:** seeds, proofs, the protected private area and
  persistence. Primary-key generation is a vendor choice, so a test must not expect another TPM's public key for the
  same seed.
- **Errata 1.16:** 2.3, 2.12, 2.15 (seed and proof sizes), 2.18, 2.31; 2.29, 2.39 and 2.42 seen by title only.
- **Version 185:** `TPM2_Sign` is deprecated in favour of `TPM2_SignDigest`, and some key attribute combinations are
  deprecated.
- **For D5 (not answered):** the specification expects seeds to persist. A memory-only device makes new ones at each
  start, so primary keys change and a saved private blob no longer loads after a restart.

## Not read, with the reason

- Part 2 structures other than those above, including templates, object attributes, signature schemes and tickets;
  `tpmkit` has read some for its own constants. Each rung reads what it builds from.
- Part 1 22 (protection keys), 36.2 (time), the parts of 19.7 not sampled, 23.1 to 23.6, most of 27.
- Part 3 detailed actions (reference code) other than Startup, Shutdown and capability samples; `EvictControl`,
  `FlushContext`, 10.3, 10.4, policy and NV commands.
- Part 4 supporting routines; the PC Client profile.
- ISO/IEC 11889: only Part 3 6.2 and Part 2 7.6.3 were read. The relationship of the ISO text to any TCG revision was
  not established.

## Recommendation for the TCG revision (not a decision)

Superseded 2026-12-23 by the owner's decision, in "01.59 and the owner's chip" below.

`tpmkit` recorded, as decided 2026-12-15 by the owner's instruction "start with the version we have available", a
baseline of Rev 01.38 with errata 1.16, later revisions reached by asking the TPM. That is the owner's, and D2 here is
the owner's too. My recommendation, for the owner to accept or overturn:

1. **Follow `tpmkit`: baseline Rev 01.38 with errata 1.16** for the first rungs. Reasons: `tpmkit`'s tests, constants and
   framing are already tied to it, so "tpmkit can drive the device" is a like-for-like test; all four Parts are served and
   it is what WebAuthn cites. Rung 1 is not independent of the choice: the answer to an unrecognised command tag differs
   (Version 185 comparison above), so its test must cite the revision it follows.
2. **Say plainly that 01.38 is `superseded`** (`tcg_info`), and that Version 185 (2026-03-12) is the `final` served one.
   The device then reports what it implements through its own capability answers and never claims a revision it was not
   tested against.
3. **Revisit at rung 3 or 5**, before the first command whose behaviour changed (the Startup lists above, and
   `TPM2_Sign`, deprecated in 185). A 01.38 device that offers `TPM2_Sign` still offers a command 185 defines; a 185
   baseline would need `TPM2_SignDigest` here and in `tpmkit`.

Open question for the owner, not answered here: whether the device should aim for 185 behaviour from the start,
since a software device has no installed base on 01.38.

### 01.59 and the owner's chip (2026-12-23)

The chip available for development reports specification 1.59 and PC Client profile 1.05 (`tpmtool`, run by the owner).
`ptp-1.05` section 1 requires library Rev 01.59 or later, which is consistent.

**Decided by the owner 2026-12-23: the baseline is 01.59 with errata 1.8** (D2), replacing the 01.38 recommendation
above. It
matches the only real TPM there is to compare `tpmkit` against. `tpmkit` chose 01.38 on 2026-12-15 as the version then
available; the 01.59 files were retrieved on 2026-12-17. Before building: compare 01.59 with the 01.38 clauses
read here, since every section cited for rungs 1 to 5 is 01.38. `TPM2_SignDigest` is new in Version 185, so signing on
this baseline is `TPM2_Sign`.

### Checked against 01.59 (2026-12-23)

The clauses cited above for rungs 0 to 6 were compared between 01.38 and 01.59 by a script diff of the extracted corpus
text, by subagents, with errata 1.8 searched by heading and keyword. This is a comparison, not a fresh read; no page
images, no detailed actions or Part 4 code. Line numbers below are in the `tpm2-r159-*` corpus files. Statements above
that cite 01.38 or errata 1.16 hold for 01.59 except as listed here.

**Clause numbers** cited in Part 1 and Part 3 are unchanged. **Table numbers** moved: Part 2 Tables 39 to 40, 44 to 45,
68 to 73, 72 to 79, 85 to 92, 86 to 93, 94 to 101, 101 to 109, 102 to 110, 103 to 111, 105 to 113, 109 to 118, 110 to
119; Tables 13 to 16, 19, 20, 22 and 23 keep theirs (Table 16 is now pp. 39-43). The PCR, Sign and CreatePrimary command
tables in Part 3 move by 7.

**Errata 1.16 already in the 01.59 text:** 2.6, 2.10, 2.21, 2.22, 2.27, 2.28, 2.32, 2.36, 2.37.2, 2.37.3, 2.37.4.
**Errata 1.8 2.1** (lines 159-181) sets the spec date to year 2026, day 32, meaning the latest behaviour-changing errata
a TPM follows; the development chip reports 2020-06-18.

**Changed against 01.38:**

- Part 3 9.3 Startup and 9.4 Shutdown add handling for the optional ACT timers; errata 1.8 2.3 clears the signaled
  state on Reset and Restart.
- Part 3 30.2 GetCapability adds `TPM_CAP_ACT` (optional, with ACT) and states what Failure mode may answer.
- Part 3 11.1 StartAuthSession: a salt key without `decrypt` is `TPM_RC_ATTRIBUTES`, a wrong scheme `TPM_RC_VALUE`
  (`TPM_RC_SCHEME` acceptable).
- Part 3 12.1 Create: a data object with `sign` and `decrypt` both clear or both set and a non-null scheme is
  `TPM_RC_SCHEME`.
- Part 3 20.2 Sign: a key with `x509sign` is refused with `TPM_RC_ATTRIBUTES`.
- Part 3 22.1: an extend counts once per bank in the PCR update counter, a multi-bank reset once.
- Part 1 19.6 (lines 7420-7443): for a policy session `authValue` is in the HMAC key only if `isAuthValueNeeded` is set,
  whatever the binding.
- Part 1 19.8: failedTries may be bumped after a non-orderly restart only when a protected object was accessed.
- Part 1 21.1 NOTE 1: a policy session used for parameter encryption includes `authValue` even without
  `TPM2_PolicyAuthValue`.

**So two changes this file attributes to Version 185 already apply to 01.59:** the `decrypt` requirement on a salt key,
and which policy sessions use `authValue`.

**Open points:** the salted and bound policy HMAC key is mostly settled by the 19.6 rule, though its own subsection
(eq. 27, lines 7600-7610) still says "if required". `TPM_RC_POLICY` against `TPM_RC_POLICY_FAIL`, `continueSession`
wording (lines 6866 and 6890) and the unrecognised-tag conflict are unchanged.

**Not checked:** errata 1.16 reference-code items 2.3, 2.12, 2.15, 2.31 and 2.35; Part 3 22.3 and 22.5 to 22.7, policy
and NV commands; Part 2 key structures.

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | `primarysource_collections`, `iso_docs`, `tcg_info`, `tcg_search`, `iso_outline` | tcg and iso served; see "What is served" |
| 2026-12-20 | `tcg_read`, `iso_read`: r138 Part 3 5.1-5.4, 5.8, 5.9, 6.1, 6.2, 9.3.1 (to line 1860); r138 Part 1 12.2 to 12.4; errata 1.16 2.35; v185 Part 3 5.2, 5.3, 9.3.1 (to line 1930); ISO 11889-3 6.2 | details in "Rung 0 reading"; Tables 3 and 4 were layout text, to verify against the raw table before a test relies on them |
| 2026-12-21 | `tcg_read`, `iso_read` (four subagents): r138 Part 2 6.6.1, Tables 13-16, 19, 68; Part 3 5.5-5.7, 9.2, 9.3 rest, 9.4, 10.1, 10.2, 30.2, Tables 3-4 raw check; Part 1 11.2, 18.1-18.8, 37.4; errata 1.16 2.6, 2.10, 2.32, 2.33, 2.36-2.38; v185 comparison; ISO 11889-2 7.6.3 | see "Further reading"; three statements of 2026-12-20 corrected |
| 2026-12-23 | local corpus and `pdftotext -raw` (four subagents): r138 Part 2 Tables 6 to 110 as listed (16 whole), Part 3 Tables 4, 9, 10, PCR, session and key commands, Part 1 14, 17, 19, 21, 23.7, 26, 27, 37; errata 1.16; v185 counterparts in part | see "Reading for rungs 1 to 5" |
| 2026-12-23 | `tcg_info` r159 Parts 1-3, `tcg_search` for r159 errata, `ptp-1.05` section 1; `tpmtool` output supplied by the owner | 01.59 served; see "01.59 and the owner's chip" |
| 2026-12-23 | Script diff of 01.38 and 01.59 clauses cited for rungs 0 to 6, errata 1.8 by heading | No clause renumbered in Part 1 or 3; table numbers moved; see "Checked against 01.59" |
| 2026-12-23 | Rev 01.59 Part 3 5.2 and 6.1 (corpus text, lines 1050-1073 and 1502-1515); Part 2 Table 16 rows `TPM_RC_BAD_TAG`, `COMMAND_SIZE`, `COMMAND_CODE` and Table 19 tag rows (`pdftotext -raw`) | Read directly for rung 1; values are in `crates/vtpmkit/src/device.rs` |
| 2026-12-23 | Rev 01.59 Part 3 5.3, 5.5 (first paragraphs), 5.8 and Table 3, 9.3 (general description, Table 5), 30.2 (general description, command and response tables); Part 2 Tables 12, 16, 20, 22, 23, 101, 113, 118, 119 rows used; Part 4 one unmarshaling check for leftover octets | Read for rung 2. The TCG Vendor ID Registry is cited by the EK profile and was not found in the collection, so the device reports manufacturer zero |
| 2026-12-23 | Rev 01.59 Part 3 22.1, 22.2, 22.4, parts of 5.5 and 5.6; Part 2 Tables 45, 65, 79, 93, 109-111, session attributes, values used; PC Client PTP 1.05 4.6, 4.6.1 (Table 6, raw text), Table 7 | Read for rung 3. PTP 1.05 (status superseded in the collection) requires SHA-256 and SHA-384; the device has SHA-256 only |
| 2026-12-23 | Rev 01.59 Part 1 18.7, 18.8, 19.5, 19.6 (19.6.3, 19.6.4, 19.6.5, session key creation, 19.6.15, termination; corpus text); Part 3 11.1 (general description, command and response tables), 28.4; Part 2 command code, response code, handle and session type values used | Read for rung 4. With an empty `sessionKey` and `authValue` the HMAC key is empty and the HMAC may be omitted (19.6.15). The Name of a PCR is its handle (Part 1 16, Table 3) |
| 2026-12-23 | Rev 01.59 Part 3 12.1, 12.2, 20.2, 24.1 (general descriptions, command and response tables); Part 1 11.4.10.2, 22.1 to 22.5 with Figure 17, 26.5, 27.8; Part 2 `TPMA_OBJECT`, `TPMT_PUBLIC`, ECC parameter, sensitive, creation data and ticket structures, values used (corpus text) | Read for rung 5. `TPMA_OBJECT` consistency rules (Part 2 8.3.3) not read: the device takes two exact attribute sets. `TPM2_Sign`, `TPM2_Load` reference code not read, so several response codes are the device's choice |
| 2026-12-23 | Rev 01.59 Part 3 31.3, 31.4, 31.6, 31.7, 31.13 (general descriptions, command and response tables); Part 2 `TPMS_NV_PUBLIC`, `TPMA_NV` bits, command and response code values (corpus text) | Read for rung 6. Part 1 37 was read in 01.38 for the earlier rung reading and not re-read; Part 3 31.1 not read |
| 2026-12-23 | TCG TPM Vendor ID Registry, Family 1.2 and 2.0, Version 1.08, 2026-07-20, published (<https://trustedcomputinggroup.org/resource/vendor-id-registry/>; fetched PDF, `pdftotext`): 4 introduction, 4.2 and Table 3 | Simulator and testing values are `SIM0` to `SIM7` and `TST0` to `TST7`; they imply no protections and are not for production virtual TPMs, which use assigned values (4.1). Zero is not listed. The device reports `SIM0` |
| 2026-12-23 | Review of the built code by four subagents, then these read to check their findings: Rev 01.59 Part 1 (`authValue` padding in the sensitive area), Part 3 5.4, 5.6, 31.1; Part 3 code `TPM2_PCR_Extend` and Part 4 code `PCRExtend`, `TPMCapGetProperties`; Part 2 `TPMA_SESSION` and response code values | Nine defects fixed: private area showed the password length; unwritten index checked the password first; wrong codes for unavailable index authorization, wrong handle kinds, flush of a non-context handle and reserved session bits; PCR update counter counted two digests of one bank once; a property below the fixed group returned nothing; the Sign hostile-input test never reached Sign |
| 2026-12-25 | Rev 01.59 Part 3 5.4 (handle validation), 12.4 and 16.1 (general descriptions, command and response tables, detailed actions); Part 2 Table 41 `TPMI_DH_OBJECT`, Table 80 `TPM2B_DIGEST`, the two command codes; Part 4 code, the two command code defines; errata 1.8 searched by name | Read for `TPM2_ReadPublic` and `TPM2_GetRandom`. The cap on `GetRandom` is 48 octets, the largest digest implemented (the reference action clamps to `sizeof(TPMU_HA)`). No sequence objects exist, so `TPM_RC_SEQUENCE` cannot arise; a sessions tag is refused, though Part 3 allows audit and encryption sessions |
| 2026-12-25 | Rev 01.59 Part 3 15.4 (general description, command and response tables) with its detailed actions, 20.2 (general description, tables, actions lines 16-55); Part 4 code `TicketIsSafe`, `TicketComputeHashCheck`, `HierarchyGetProof`; Part 2 6.2 `TPM_GENERATED`, `TPMI_RH_HIERARCHY`, `TPMI_ALG_HASH`, 10.4.8, 10.7.6; Part 1 on tickets and `TPM_GENERATED_VALUE` (corpus text); errata 1.8 searched for Hash, Sign and ticket, no hit | Read for `TPM2_Hash`. The sources differ on the ticket HMAC: Part 2 10.7.6 covers tag and digest, the Part 4 code also the hash algorithm; the code is followed. Data shorter than `TPM_GENERATED_VALUE` gets a ticket, as in the Part 3 actions (`TicketIsSafe` alone would refuse it). Platform and endorsement have a random proof for tickets and nothing else (device choice). Response codes for unmarshaling failures follow Part 2's types; their order is the device's. An empty ticket is not checked by an unrestricted key, whatever hierarchy it names (Part 3 20.2 actions) |
| 2026-12-25 | Rev 01.59, corpus text: Part 3 5.5, 5.6, 5.9, 11.1, 23.17, 23.19; Part 1 19.6 (equations (21), (22), empty HMAC key), 19.7 (reset after use); Part 4 code `ParseSessionBuffer`, `CheckPolicyAuthSession`, `IsAuthPolicyAvailable`, entity load status of session handles, command and response HMAC, `SessionResetPolicyData` call, `authPolicy` size check; command codes, session types and response codes from Part 4 defines (the Part 2 text shifts command codes). Errata 1.8 not re-read | Read for the first slice of policy sessions. Choices where the parts differ or the device narrows them: `userWithAuth` CLEAR with a password or HMAC session is `TPM_RC_POLICY_FAIL` (Part 3 5.6; the Part 4 code answers `AUTH_UNAVAILABLE`); an empty HMAC is taken when the key is empty even after `TPM2_PolicyAuthValue` (Part 1 19.6 and the code; Part 3 5.6 item 8 reads stricter). Only a signing key may have an `authPolicy` |
| 2026-12-25 | Rev 01.59 Part 1 12.2.2, 12.2.3; Part 3 9.3, 9.4, 22.1 (update counter), 22.8 with its detailed actions; Part 3 code `TPM2_Startup`, `TPM2_Shutdown`; Part 4 code `PCRStartup`, `PCRStateSave`, `PCRIsResetAllowed`, `PCRChanged`; Part 2 `TPM_SU` and the two command code values; PTP 1.05 Tables 6 and 7 (corpus text) | Read for `TPM2_PCR_Reset`, `TPM2_Shutdown` and `Startup(STATE)`. Device choices: `Device::tpm_init` is `_TPM_Init`; saved state is in memory only; only a change to the update counter or PCR 0 to 15 voids it; on Restart and Resume the counter goes up once per counted PCR set to its initial value (+20, +4), as `PCRStartup` does, though 22.1 can be read as once per command; on Reset it stays zero. The uncounted PCRs are PTP's, not the reference code's TCB group |
| 2026-12-25 | Rev 01.59, corpus text: Part 3 22.3 and 30.2 with their detailed actions; Part 2 Tables 22, 27, 30, 37, 45, 85, 100 to 112; Part 4 code `AlgorithmCapGetImplemented`, `s_algorithms`, `CommandCapGetCCList`, `s_ccAttr`, `PCRCapGetAllocation`, `TPMCapGetProperties`, `PermanentCapGetHandles`, `NextPermanentHandle`, `SessionCapGetLoaded`, `PCRExtend`, `PCRChanged`, the `TPM_CC_PCR_Event` define; Part 1 17.4, 17.5 and the revision note on the update counter. Errata 1.8 not re-read | Read for the listings of `TPM2_GetCapability` and for `TPM2_PCR_Event`. Device choices: `TPM_CAP_ALGS` lists only what a command takes by identifier (AES, SHA-256, SHA-384, ECDSA, ECC, CFB), not HMAC or the KDF used inside; permanent handles are owner, null, password, endorsement and platform, the last two naming hash-check tickets only, and no lockout or platform NV; `TPMA_CC.nv` is reported as the reference table has it, though nothing is persisted; a property is compared whole, not cut to 16 bits as `AlgorithmCapGetImplemented` casts it; `PCR_Event` returns both digests for a null handle, which Part 3 also lets be empty. PCR properties, curves, PP and audit commands, policies and ACT are refused with `TPM_RC_VALUE` |
| 2026-12-25 | Rev 01.59 Part 1 37.2 (allocation, deletion, hybrid indexes, updating; counter, bit field and extend indexes); Part 3 31.1, 31.2, 31.3, 31.4, 31.7 to 31.10, 31.13 with the detailed actions of `NV_DefineSpace`, `Write`, `Increment`, `Extend`, `SetBits` and `Read`; Part 2 13.2 `TPM_NT`, 13.4 `TPMA_NV`; Part 4 code `NvWriteAccessChecks`, the maximum count on delete, the `TPM_NT` and command code defines; errata 1.8 searched for NV and counter (only `NV_WriteLock`, `ReadLock` and `Certify`) | Read for `NV_Increment`, `NV_SetBits` and `NV_Extend`. The sources differ on where a new counter starts: Part 1 37.2.6.3 asks for more than any counter of the same Name has had (the reference code tracks deleted counters), Part 3 31.2 for more than any count of any counter. The device follows the stricter: one mark raised by every increment, which the first increment passes. Part 3 31.2 puts the initialization at creation, Part 1 and the code at the first increment; unwritten either way. `NV_Read` of a counter or bit field uses the offset, though it may be ignored. No orderly or `CLEAR_STCLEAR` index |
| 2026-12-25 | Rev 01.59, corpus text: Part 3 5.6 (policy checks), 11.2, 23 (policy context updates), 23.7, 23.17, 23.18 with detailed actions; Part 1 17.5, 17.9, 19.7 (`pcrUpdateCounter`, `isPasswordNeeded`); Part 2 `TPMS_PCR_SELECTION`, `TPML_PCR_SELECTION`, `TPMI_SH_POLICY`, `TPM_RC_PCR_CHANGED`; Part 4 code `CheckPolicyAuthSession`, `CheckPWAuthSession`, `ParseSessionBuffer`, password response, `SessionPCRValueIsCurrent`, `SessionResetPolicyData`, `PCRComputeCurrentDigest`, `PCRChanged`; command code defines. Errata 1.8 read for every policy clause, the earlier slice included: only 2.5 (`PolicyNV`, `PolicyCounterTimer`) and 2.6.2 (`PolicyAuthorize`) touch policy commands, neither built; 2.1's date is already reported; no change | Read for `TPM2_PolicyPassword`, `PolicyPCR` and `PolicyRestart`. Choices: the session's counter is kept apart from "not set", since the reference code's zero is a count this device has after a TPM Reset; when digest and counter both fail the answer is `TPM_RC_POLICY_FAIL` (Part 3 5.6 order; the Part 4 code looks at the counter first, though its comment says the order does not matter); in `PolicyPCR` a changed counter is said before a wrong `pcrDigest` (the actions); PCR 16 and 21 to 23 do not advance the counter (PTP 1.05), so a policy over them is not invalidated; a `pcrDigest` over 48 octets is `TPM_RC_SIZE` |
| 2026-12-25 | Rev 01.59, corpus text: Part 3 24.6 to 24.8 with detailed actions, 31.3 and 31.4 (platform and owner rules), Shutdown actions; Part 1 13.3, 13.4, 13.7, 13.8, 37.2 (deletion); Part 2 `TPMI_RH_HIERARCHY_AUTH`, `TPMI_RH_CLEAR`, `TPMI_YES_NO`, `TPM_RC_AUTH_FAIL`, `TPM_RC_DISABLED`; Part 4 code `HierarchyStartup`, `NvFlushHierarchy`, `ObjectFlushHierarchy`, `SessionStartup`, `PCRChanged`, response HMAC, `g_clearOrderly`, lockout authorization failure, `s_ccAttr`, the three command code defines, `TPM_RH_LOCKOUT`. Errata 1.8 not re-read | Read for `TPM2_HierarchyChangeAuth`, `Clear` and `ClearControl`. Device choices: no endorsementAuth, as nothing here takes it; a new value is at most 32 octets (the parts tie the limit to the context integrity hash, and no context is saved); a wrong lockoutAuth is `TPM_RC_AUTH_FAIL` but disables nothing, there being no dictionary attack protection; `Clear` leaves sessions loaded and the NV counter high mark standing; `PLATFORMCREATE` that does not fit the handle is `TPM_RC_ATTRIBUTES` on handle 1, as the Part 3 actions have it; platformAuth reads and writes no index, `PPREAD` and `PPWRITE` not being implemented; no `phEnable`, `shEnable`, `ehEnable` or `HierarchyControl` |
| 2026-12-25 | Rev 01.59, corpus text: Part 1 32.4; Part 3 5.5 (session area), 12.4, 17.4 to 17.7 and `FlushContext` with their detailed actions; Part 2 10.4.8 and the `flushed` bit of `TPMA_CC`; Part 4 code `AllocateSequenceSlot`, `ObjectCreateHashSequence`, `ObjectCreateEventSequence`, `ObjectIsSequence`, `TicketIsSafe`, `IsAuthValueAvailable`, `IsAuthPolicyAvailable`, `ParseSessionBuffer` and `RetrieveSessionData` (two sessions, no HMAC or policy session twice), `s_ccAttr`, the four command code and two response code defines; errata 1.8 2.8 (sequence objects) | Read for hash and event sequences. The sources differ on short data: `TPM2_Hash` gives a ticket for fewer than four octets, a sequence whose first buffer is that short, empty included, gives none (Part 3 17.6 NOTE 2, `TicketIsSafe`). Only the first buffer is looked at. The ticket HMAC covers the hash algorithm, as for `TPM2_Hash`. Sequences use the three object slots and are listed as transient handles. Errata 2.8 names commands that are not built. A third session on `EventSequenceComplete` is `TPM_RC_AUTHSIZE`, as no audit or encryption session is implemented; parameter errors are said before `TPM_RC_MODE`. No HMAC sequence, H-CRTM sequence or context save |
| 2026-12-25 | Rev 01.59, corpus text: Part 3 5.6 (policy checks), 23 (policy context updates), 23.6 and 23.11 with detailed actions; Part 2 10.9.5 `TPML_DIGEST`, `TPM_RC_POLICY_CC`; Part 4 code `TPML_DIGEST_Unmarshal`, `CheckPolicyAuthSession`, `SessionResetPolicyData`, `s_ccAttr`, the two command code defines; errata 1.8 searched for both commands and trial sessions, no hit | Read for `TPM2_PolicyCommandCode` and `TPM2_PolicyOR`. A second, different code is `TPM_RC_VALUE` (23.11 and its actions), though the context update rules of clause 23 say `TPM_RC_POLICY_CC`. At authorization the bound code is checked before the digest (Part 3 5.6 order; the Part 4 code checks it after digest and counter). A code is implemented if it is in `commands.rs`. An entry over 48 octets in a `PolicyOR` list is `TPM_RC_SIZE` |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 5.4, 24.6 and 28.5 (general description, command and response tables) with the detailed actions of `TPM2_EvictControl`; Part 2 7.2, 7.3, Table 29 (`PERSISTENT_FIRST`, `PLATFORM_PERSISTENT`), `TPMI_DH_PERSISTENT`, `TPMI_RH_PROVISION`, `TPM_RC` values used; Part 4 code `s_ccAttr`, the command code define, `ObjectLoadEvict`, `NvAddEvictObject`, `NvFlushHierarchy`, `NvCapGetPersistent`, the sequence object's `temporary` attribute; PTP 1.05 4.1 (`TPM_PT_HR_PERSISTENT_MIN`, 7) | Read for `TPM2_EvictControl`. Device choices: at most 7 persistent objects (`TPM_RC_NV_SPACE` past them), in memory only (D5); a persistent object takes no transient slot, where the reference code loads it into one for each command. Part 3 28.5 has the owner evict only in its own range while its actions check only the hierarchy; no platform-range object can exist here, so the two do not differ. No physical presence, no `TPM_PT_HR_PERSISTENT` properties |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 12.3 and 20.1 with their detailed actions, 20.2 (general description), 24.6 (general description); Part 2 `TPMA_OBJECT` bits, 10.7.4 `TPMT_TK_VERIFIED`, 11.3 `TPMT_SIGNATURE`, `TPM_ST_VERIFIED` and response code values; Part 4 code `SchemeChecks`, `PublicAttributesValidation`, `ObjectLoad`, `CryptValidateKeys`, `CryptValidateSignature`, `CryptEccValidateSignature`, `TicketComputeVerified`, `HierarchyIsEnabled`, `ObjectSetLoadedAttributes`, `IsAuthValueAvailable`, `s_ccAttr`, the two command code defines (0x167, 0x177); errata 1.8 searched for both commands and the ticket, no hit | Read for `TPM2_LoadExternal` and `TPM2_VerifySignature`. Device choices: only a public ECC P-256 signing key with SHA-256 name (`sign` SET, `decrypt` CLEAR), no `TPM_ALG_NULL` nameAlg; a private part is refused, outside the null hierarchy with `TPM_RC_HIERARCHY` as the actions have it and within it with `TPM_RC_SIZE` of `inPrivate` (the library allows it); only ECDSA with SHA-256 over a 32-octet digest, other schemes and hashes `TPM_RC_SCHEME`; a public-only object answers any authorization with `TPM_RC_AUTH_UNAVAILABLE`; `Clear` leaves external keys of the platform and null hierarchies |
| 2026-12-27 | Rev 01.59, corpus text: Part 1 19.8 (all subsections); Part 3 5.6, 9.3, 9.4 (general descriptions and actions), 24.6 (`DAPreInstall_Init` call), 25.1 to 25.3 with detailed actions, `ClearControl` actions, `TPM_RC_LOCKOUT` and `TPM_RC_RETRY`; Part 2 `TPMA_PERMANENT`, `TPM_PT` variable group; Part 4 code `IsDAExempted`, `IncrementLockout`, `CheckSessionHMAC`, `CheckLockedOut`, `CheckAuthSession`, `DAPreInstall_Init`, `DAStartup`, `DARegisterFailure`, `DASelfHeal`, `TPMCapGetProperties`, `s_ccAttr`, the command code, response code and property defines, `ACCUMULATE_SELF_HEAL_TIMER`; errata 1.8 2.2; PTP 1.05 searched for dictionary attack settings, none found | Read for dictionary attack protection. Command codes 0x139 and 0x13A, `TPM_RC_LOCKOUT` 0x921, properties 0x200 and 0x20E to 0x211. The first settings (3 tries, 1000 s, 1000 s) are the reference code's. The sources differ: platform NV indexes without `NO_DA` are locked out (Part 1 19.8, Part 3 5.6, Part 4) though Part 3 25.1 says platform entries never are; with `lockoutRecovery` 0 any `Startup` restores lockoutAuth (Part 3 9.3, Part 4), where Part 1 says `Startup(CLEAR)`; `lockoutAuthSet` and `ownerAuthSet` follow a non-empty value (Part 4), not the act of changing it (Part 2). Device choices: no clock, `Device::time_passed` is powered time, and what has accumulated is lost at every `Startup` (the reference default keeps it over an orderly shutdown; Part 1 19.8 only allows that); no `TPM_RC_RETRY` on the first protected use, nothing being written to NV; a voided `Shutdown(STATE)` is not orderly, but a later change that is not saved state does not void a `Shutdown(CLEAR)` unless it uses a protected `authValue`; `tpmGeneratedEPS` is clear, there being no EPS. No lockoutPolicy |
| 2026-12-27 | Rev 01.59, corpus text: Part 1 37.2.4 and 37.2.6; Part 2 13.4 `TPMA_NV`; Part 3 5.4, 9.4, 31.1, 31.3 actions, 31.11, 31.12, 31.14 with actions, 31.15; Part 4 code `NvSetStartupAttributes`, `NvEntityStartup`, `NvSetGlobalLock`, `NvReadAccessChecks`, `NvWriteAccessChecks`, `NvIndexIsAccessible`, `IsReadOperation`, `IsWriteOperation`, `s_ccAttr`, the command code defines (0x132, 0x138, 0x13B, 0x14F), `TPM_RC_NV_LOCKED`; errata 1.8 3.1.1 | Read for the NV locks. 5.4 puts the lock check with the handle checks; the reference code has that test compiled out and judges the lock after authorization (also 31.13 NOTE 1), which is followed. `Shutdown(STATE)` lists the `STCLEAR` flags as saved, but the reference keeps them in the index attributes, so a lock voids nothing here; an update of an orderly index voids it. Device choices: no orderly counter (nothing is lost with the power); `NV_ChangeAuth` not built, as 31.15 requires the ADMIN role by policy and no index has a policy |
| 2026-12-27 | Rev 01.59, corpus text: Part 1 notation (precedence: Part 2, then Part 3 tables, code, narrative); Part 3 1, 23.1, 23.2, 23.4 and 23.16 with detailed actions; Part 2 Table 44 `TPMI_DH_ENTITY`, 10.7.4, 10.7.5 and response code values; Part 4 code `PolicyParameterChecks`, `PolicyContextUpdate`, `CheckPolicyAuthSession`, `CheckAuthSession`, `IsDAExempted`, `IsAuthValueAvailable`, `IsAuthPolicyAvailable`, `EntityGetName`, `ComputeAuthTimeout`, `TicketComputeVerified`, `TicketComputeAuth`, `s_ccAttr`, the defines of 0x151, 0x16A, 0x8023 and the response codes; errata 1.8 2.6.2 | Read for `TPM2_PolicySecret` and `TPM2_PolicyAuthorize`. The sources differ: a bad ticket is `TPM_RC_VALUE` of `checkTicket` in the code and `TPM_RC_POLICY` in the text of 23.16 (the code is taken); 23.4 wants `userWithAuth` of an object, which the code does not ask of a policy session (the code is taken: a password or HMAC is refused as elsewhere, a policy session with the `authValue` is accepted). Device choices: no clock, so a non-zero `expiration` outside a trial session is `TPM_RC_NV_UNAVAILABLE` and no `TPMT_TK_AUTH` is made; the endorsement `authValue` is empty |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 12.1, 12.2, 24.1 (general descriptions, keyedHash), 15.5, 17.2, 17.5, 17.6 with the detailed actions of `TPM2_HMAC`, `HMAC_Start` and `SequenceComplete`; Part 1 32.3, 32.4, 19.8 (sequences), 27.7.5 (symmetric secrets); Part 2 12.2.3.1 (`unique`), `TPMS_KEYEDHASH_PARMS`, `TPMT_KEYEDHASH_SCHEME`, `TPMI_ALG_KEYEDHASH_SCHEME`, `TPMA_OBJECT` sign, `TPM_ALG_HMAC` 0x0005 and `TPM_ALG_KEYEDHASH` 0x0008 (the Part 4 text shifts algorithm values); Part 4 code `SchemeChecks`, `PublicAttributesValidation`, `CryptCreateObject`, `ObjectCreateHMACSequence`, `ObjectFlushHierarchy`, `s_ccAttr`, `s_algorithms`, the command code defines (0x155, 0x15B). Errata 1.8 not re-read | Read for HMAC keys, `TPM2_HMAC` and HMAC sequences. A key that only signs must name the scheme HMAC (`SchemeChecks`), so no key here has a null scheme and `hashAlg` is SHA-256 or null. Device choices: SHA-256 only; the device makes every secret, so a caller's `inSensitive.data` is `TPM_RC_ATTRIBUTES` (the library allows it with `sensitiveDataOrigin` clear); no sealed data object, derivation parent, decrypting or restricted keyedHash key; `TPM2_Sign`, `VerifySignature` and `LoadExternal` take no HMAC key, though the library has all three; parameter errors are said before the key's kind; a started sequence keeps its key state through a flush, eviction or `Clear` |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 5.6 (roles), 12.1, 12.2, 12.7, 12.8, 24.1 (general descriptions and tables); Part 3 code `TPM2_Unseal`, `TPM2_ObjectChangeAuth`, `TPM2_Create` and `TPM2_CreatePrimary` (first actions), `TPM2_HMAC`, `HMAC_Start`; Part 2 `TPMA_OBJECT` bits 5 to 7 and 10, 11.1.13 to 11.1.15 (`MAX_SYM_DATA` 128), `TPM_RC_AUTH_TYPE` 0x124; Part 4 code `CreateChecks`, `PublicAttributesValidation`, `SchemeChecks`, `AdjustAuthSize`, `IsAuthValueAvailable`, `IsPolicySessionRequired`, `CheckAuthSession`, `CheckPolicyAuthSession`, `s_ccAttr`, the defines of 0x150 and 0x15E; errata 1.8 searched for unseal, sealed, the two role attributes and `ObjectChangeAuth`, no hit | Read for sealed data objects, `TPM2_Unseal` and `TPM2_ObjectChangeAuth`. Part 3 12.7 note 1 speaks of a TPM-generated sealed object, which 12.1, Part 2 and `CreateChecks` refuse; the device refuses it. Part 3 puts a bad template under parameter 1 or 2 by case; `inPublic` (2) is used, as the code does. Device narrowing: `fixedTPM` and `fixedParent` SET (no duplication), `nameAlg` SHA-256; a signing or HMAC key still may not set `adminWithPolicy` |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 10.1 to 10.4, 16.2 and 30.3 (general descriptions, command and response tables) with their detailed actions; Part 2 Tables 23, 24, 35, 36, 38, 107, 141 and 199 and the response codes of the interface types; Part 4 code `CryptSelfTest`, `CryptIncrementalSelfTest`, `CryptGetTestResult`, `PCRCapGetProperties`, `PCRGetProperty`, `CryptCapGetECCCurve`, `TPMCapGetProperties`, `s_ccAttr`, the defines of 0x142, 0x143, 0x146, 0x17C, 0x18A, `TPM_CAP`, `TPM_PT`, `TPM_PT_PCR`, `TPM_RC_NEEDS_TEST` and `MAX_ALG_LIST_SIZE` (64); PC Client PTP 1.05 4.1 Table 1, 4.6 and the self-test clause; RFC 4231 4.3, RFC 6979 A.2.5 and SP 800-38A F.3.13 for known answers (SHA-256 and SHA-384 of "abc" from Python's `hashlib`). Errata 1.8 not re-read | Read for the self tests, `StirRandom`, `TestParms`, PCR properties, curves and more TPM properties. The sources differ: PTP has `SelfTest(fullTest=NO)` answer `TPM_RC_TESTING` and test in the background, Part 3 lets it test and then answer, which is followed; `TPM_PT_NV_COUNTERS_AVAIL` counts orderly counters in Part 2 and any counter in the Part 4 code, and is left out. Device choices: the tests are software known answers, run only by the two test commands, with no on-demand testing; `StirRandom` cannot reach the operating system's generator, so its input is hashed into a pool mixed into `GetRandom` only; `TestParms` takes what a template here may have, so AES with ECDSA is refused though each unmarshals alone; `orderly` is what dictionary attack protection keeps. PTP 1.05 asks for every `TPM_PT`; those of absent things are left out, and `ACTIVE_SESSIONS_MAX` is 3 where it asks 64 |
| 2026-12-27 | Rev 01.59, corpus text: Part 1 11.4.7.3, 11.4.10.2, 19.6 (session key, bound sessions, the first authorization's extra nonces), 19.8, 21.1 to 21.3; Part 3 5.5 to 5.7, 11.1; Part 2 `TPM_ALG_XOR` 0x000A, `TPM_CC_Unseal`; Part 4 code `SessionCreate`, `SessionComputeBoundEntity`, `IsSessionBindEntity`, `CheckAuthSession`, `ParseSessionBuffer`, `RetrieveSessionData`, `ComputeCommandHMAC`, `IncrementLockout`, `BuildResponseSession`, `CryptParameterEncryption`, `CryptParameterDecryption`, `s_commandAttributes` (`DECRYPT_2`, `ENCRYPT_2`), `s_algorithms`, the define of 0x15E; errata 1.8 not re-read | Read for bound sessions and parameter encryption. The sources differ: more than three sessions is `TPM_RC_AUTHSIZE` in Part 3 5.5 and `TPM_RC_SIZE` in the code (Part 3 is taken); a policy session started with `bind` is not bound but is under the dictionary attack protection of the entity (the code). Device choices: the binding is compared as the Name and the `authValue` themselves, not folded together by XOR; AES-128 only; the XOR selector's hash must be SHA-256 or SHA-384 and the session's hash is used; no salted and no audit session; a handle of a command that needs no authorization is judged by the command, after the session checks, where the reference judges handles first |
| 2026-12-27 | Rev 01.59, corpus text: Part 3 14.4 and 14.5 (general descriptions, command and response tables) with the detailed actions of `TPM2_ECDH_KeyGen` and `ECDH_ZGen`; Part 1 C.7.2, C.7.3 and the revision notes; Part 2 `TPM_ALG_ECDH` 0x0019, Tables 159, 178, 179, 180, 182 and 197, `TPM_RC_ECC_POINT`; Part 4 code `SchemeChecks`, `PublicAttributesValidation`, `CryptEccPointMultiply`, `s_ccAttr` and `s_commandAttributes` for 0x154 and 0x163, `s_algorithms` for ECDH; errata 1.8 searched for ECDH and ECC, nothing on these; RFC 5903 8.1 (`rfc_read`) for the known answer | Read for ECC key agreement. The sources differ on `KeyGen`: a revision note of Part 1 says it requires `restricted` CLEAR and `decrypt` SET, where Part 1 C.7.2, Part 3 14.4 and its actions check no attribute (the latter are followed). Device choices: an agreement key is exactly `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` and `decrypt`, with `userWithAuth`, `noDA` and an `authPolicy` as for a signing key; the scheme's hash is SHA-256 only and is not used; unmarshaling errors of `inPoint` are said before what the key is; a coordinate may leave out leading zeros and one over 32 octets is `TPM_RC_SIZE`; `ECDH` among the algorithms is `asymmetric` and `method` |
| 2026-12-27 | Rev 01.59: Part 3 11.1 (general description, Table 15 raw text) with the detailed actions of `TPM2_StartAuthSession`; Part 1 11.4.10.3 (`KDFe`, equations (9) to (12)), 4 (the label "SECRET" ends in a zero octet), 19.6 (session key, equations (18), (23) to (27), salt and HMAC), C.6.1, C.6.2, C.8, notation (precedence within Part 3); Part 2 11.4.2, 11.4.3 (`TPM2B_ENCRYPTED_SECRET`); Part 4 code `CryptSecretDecrypt`, `CryptKDFe`, `SessionCreate`; errata 1.8 searched for salt, `tpmKey` and `StartAuthSession`, no entry; RFC 7518 Appendix C (`rfc_read`), a Concat KDF vector with SHA-256 | Read for salted sessions with an ECC `tpmKey`. The sources differ: the text of 11.1 wants the key's scheme to be OAEP or null, the code looks at the scheme of an RSA key only (the code is taken, so a key with the scheme ECDH serves); the code maps every failure to recover the salt, an off-curve point included, to `TPM_RC_VALUE` of `encryptedSalt`, never `TPM_RC_ECC_POINT`. Only `decrypt` is asked of the key, so a restricted storage parent serves. Device choices: octets after the point are refused; over 68 octets is `TPM_RC_SIZE`; a coordinate may leave out leading zeros and `KDFe` takes `x` as it was sent, as the code does, though C.8 asks the caller to pad; a public-only `bind` object is still answered for before the salt. No KDFe vector of the TPM's own `OtherInfo` was looked for beyond RFC 7518 |
| 2026-12-27 | Rev 01.59: Part 2 9.31 (`TPMI_ALG_SYM_MODE`, Table 69), 11.1.4, 11.1.6; Part 3 11.1 actions (the mode check); Part 4 code `CryptSymModeIsValid` (each mode conditional on its being built) | Read for the order of `TPM_RC_MODE` in `TPM2_StartAuthSession`. The device answers for a mode other than CFB while it unmarshals `symmetric`, so before the nonce size, `tpmKey`, `encryptedSalt` and `bind` checks. The 11.1 actions check the mode after all of those, which a TPM implementing other modes reaches; for one that implements CFB alone the interface type answers `TPM_RC_MODE` at unmarshaling (our reading of `TPM_ALG_!ALG` as the implemented modes). Left as it is |
