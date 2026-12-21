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
10-octet error response. Raw-checked 2026-12-21 from `CANCELED` through `REFERENCE_Hx`; the rows after that were read
only as layout text (lines 1596-1636), so verify those before a test asserts on a pairing. Errata 1.16 section 2.37.3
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

**Part 2 Table 16** (response-code values): only its first page was reachable as raw text. The other values were paired
by position from ISO/IEC 11889-2:2015 7.6.3, which is not a raw 01.38 reading. No value is copied here; check the
01.38 PDF page before a test asserts one.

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
properties listed in Part 1 12.4 are answered. The table of categories and return types (lines 10800-10827) was
scrambled layout text and is not verified. The response's data structure is in Part 2 and was not read.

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

## Not read, with the reason

- Part 2 structures, constants and capability types other than the above; `tpmkit` has read some for its own constants.
  Each rung reads what it builds from.
- Part 1 clause 17 (PCR), 19 (authorization detail), 21 (parameter encryption), 36.2 (time): later rungs.
- Part 3 command tables and detailed actions other than those named; Part 3 10.3, 10.4.
- Part 4 supporting routines: not opened.
- ISO/IEC 11889: only Part 3 6.2 and Part 2 7.6.3 were read. The relationship of the ISO text to any TCG revision was
  not established.

## Recommendation for the TCG revision (not a decision)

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
   `tpmkit` notes `TPM2_Sign` deprecated in 185).

Open question for the owner, not answered here: whether the device should aim for 185 behaviour from the start,
since a software device has no installed base on 01.38.

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | `primarysource_collections`, `iso_docs`, `tcg_info`, `tcg_search`, `iso_outline` | tcg and iso served; see "What is served" |
| 2026-12-20 | `tcg_read`, `iso_read`: r138 Part 3 5.1-5.4, 5.8, 5.9, 6.1, 6.2, 9.3.1 (to line 1860); r138 Part 1 12.2 to 12.4; errata 1.16 2.35; v185 Part 3 5.2, 5.3, 9.3.1 (to line 1930); ISO 11889-3 6.2 | details in "Rung 0 reading"; Tables 3 and 4 were layout text, to verify against the raw table before a test relies on them |
| 2026-12-21 | `tcg_read`, `iso_read` (four subagents): r138 Part 2 6.6.1, Tables 13-16, 19, 68; Part 3 5.5-5.7, 9.2, 9.3 rest, 9.4, 10.1, 10.2, 30.2, Tables 3-4 raw check; Part 1 11.2, 18.1-18.8, 37.4; errata 1.16 2.6, 2.10, 2.32, 2.33, 2.36-2.38; v185 comparison; ISO 11889-2 7.6.3 | see "Further reading"; three statements of 2026-12-20 corrected |
