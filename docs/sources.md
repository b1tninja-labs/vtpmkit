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

- Part 2 (structures, `TPM_RC` encoding), Part 3 clauses for each command a rung builds, and Part 4 supporting
  routines: not read for this project. `tpmkit` has read parts of Part 2 for its constants; vtpmkit takes nothing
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
set when the command needs that access (`TPM_RC_LOCKED`); a hierarchy handle needs its enable set (`TPM_RC_HIERARCHY`);
a PCR handle must be in the supported range (`TPM_RC_VALUE`). 5.5 session area validation and 5.6 authorization
checks (lines 1169-1352) were **not read**.

**Part 3 5.8 Parameter Unmarshaling** (lines 1362-1452). The parameters must be validated against their Part 2 types
even where a command does not use them. An unmarshaling error returns an error response and no command processing
occurs. Table 3 (not read from the raw table; the tool warns that layout text can detach a cell from its row, so the
code-to-meaning pairs below are the prose list and still need a `tcg_read('tpm2-r138-part3§table-3')` check) lists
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
10-octet error response. The table was read as layout text; verify the table against the raw text before a test
asserts on a pairing.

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
hierarchy enable set, all transient objects, sessions and sequences flushed, time reset, lockoutAuth use enabled when
lockoutRecovery is zero. Reset also: platform auth and policy emptied, NV write-lock and `STCLEAR` handling, context
encryption key regenerated, resetCount incremented, restartCount cleared, PCR in all banks reset to defaults. Restart:
restartCount incremented, platform auth emptied, PCR reset. Resume: continues the H-CRTM method of the previous
Startup. **Read only to line 1860**; the rest of Resume, the command and response table and the detailed actions
(code) were not read.

**Part 3 9.3 in Version 185** (`tpm2-v185-part3`, lines 1877-1930, partial). The general text is the same through
the Reset list start. Differences seen: the time-reset bullet is replaced by a pointer to a Part 1 "Time" clause, and
TPM Reset adds "change nullProof and nullSeed" at the head of its list. I did not read 01.38's Reset list for nullProof;
the lines I read (1804-1827) do not mention it, so this may be a real difference or my partial read. Not resolved.

**Errata 1.16 section 2.35** (`tpm2-r138-errata116`, lines 2335-2341). A reference-code issue in Part 3 9.3 means a
Restart after Startup from locality 3 is treated as a Reset, so restartCount might not be as expected. A device that
models localities must say which behaviour it follows.

## Not read, with the reason

- Part 3 5.5 and 5.6 (sessions, authorization checks), 5.7: out of rung 0; read at rung 4.
- Part 2 clause 6.6 (response-code encoding: formats, bit layout) and every structure: `tpmkit` read and tested these
  for its own constants (its ROADMAP rows). Rung 1 here must read them itself before a response is built.
- Part 3 9.4 Shutdown, 10 Testing, any command table or detailed action; Part 1 11.2 command processing overview,
  17 PCR, 18 command/response structure, 19 authorization: next rungs.
- Part 4 supporting routines and the Part 3 code: not opened.
- ISO/IEC 11889: only Part 3 6.2 was read, to compare with 01.38 5.2. They match in meaning on that clause; the
  relationship of the ISO text to any TCG revision was not established (the ISO copy states no revision I read).

## Recommendation for the TCG revision (not a decision)

`tpmkit` recorded, as decided 2026-12-15 by the owner's instruction "start with the version we have available", a
baseline of Rev 01.38 with errata 1.16, later revisions reached by asking the TPM. That is the owner's, and D2 here is
the owner's too. My recommendation, for the owner to accept or overturn:

1. **Follow `tpmkit`: baseline Rev 01.38 with errata 1.16** for the first rungs. Reasons: `tpmkit`'s tests, constants and
   framing are already tied to it, so "tpmkit can drive the device" is a like-for-like test; all four Parts are served and
   it is what WebAuthn cites. Of the clauses read here, 5.2, 5.3 and the start of 9.3.1 were compared with v185 and read the
   same apart from the Reset-list difference noted above; 5.4 to 5.9, 6.x and Part 1 12.x were not compared.
2. **Say plainly that 01.38 is `superseded`** (`tcg_info`), and that Version 185 (2026-03-12) is the `final` served one.
   The device then reports what it implements through its own capability answers and never claims a revision it was not
   tested against.
3. **Revisit at rung 3 or 5**, before the first command whose behaviour changed (the first sign was the Startup Reset
   list above, and `tpmkit` notes `TPM2_Sign` deprecated in 185). Not before.

Open question for the owner, not answered here: whether the device should aim for 185 behaviour from the start,
since a software device has no installed base on 01.38.

## Reading log

| Date | What | Result |
|---|---|---|
| 2026-12-20 | Scaffold only | nothing read |
| 2026-12-20 | `primarysource_collections`, `iso_docs`, `tcg_info`, `tcg_search`, `iso_outline` | tcg and iso served; see "What is served" |
| 2026-12-20 | `tcg_read`, `iso_read`: r138 Part 3 5.1-5.4, 5.8, 5.9, 6.1, 6.2, 9.3.1 (to line 1860); r138 Part 1 12.2 to 12.4; errata 1.16 2.35; v185 Part 3 5.2, 5.3, 9.3.1 (to line 1930); ISO 11889-3 6.2 | details in "Rung 0 reading"; Tables 3 and 4 were layout text, to verify against the raw table before a test relies on them |
