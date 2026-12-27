//! The device: one command buffer in, one response buffer out.
//!
//! Basis, TCG TPM 2.0 Library Rev 01.59 (decision D2), recorded in `docs/sources.md`:
//!
//! - Part 3 5.2, command header validation: the tag, then `commandSize`, then the command code, in that order.
//! - Part 3 5.3 (nothing but `TPM2_Startup` before startup), 5.5 (sessions tag), 5.8 (unmarshaling errors).
//! - Part 3 6.1: a failed command is answered with the no-sessions tag; an unrecognised command tag is answered with
//!   `TPM_ST_RSP_COMMAND` and `TPM_RC_BAD_TAG`. Part 2 6.6.1 words the second case differently; this follows Part 3.
//! - Part 3 9.3 (`TPM2_Startup`), 9.4 (`TPM2_Shutdown`), 22 (PCRs, in `pcr.rs`), 30.2 (`TPM2_GetCapability`, in
//!   `capability.rs`), and sessions and policy commands (11.2, 23.6, 23.7, 23.11, 23.17 to 23.19), in `session.rs`. The commands
//!   taken are the rows of `commands.rs`.
//! - Part 3 24.6 to 24.8 (`TPM2_Clear`, `ClearControl`, `HierarchyChangeAuth`, in `hierarchy.rs`).
//! - Part 3 25.2 and 25.3 (`TPM2_DictionaryAttackLockReset`, `DictionaryAttackParameters`), with lockout, in `da.rs`.
//! - Part 3 15.5 and 17.2 (`TPM2_HMAC` and `TPM2_HMAC_Start`, in `keys.rs`), 17.4 to 17.7 (hash, event and HMAC
//!   sequences, in `sequence.rs`).
//! - Part 3 12.4 (`TPM2_ReadPublic`, in `keys.rs`) and 16.1 (`TPM2_GetRandom`).
//! - Part 3 12.7 and 12.8 (`TPM2_Unseal`, `TPM2_ObjectChangeAuth`, in `keys/sealed.rs`).
//! - Part 3 28.5 (`TPM2_EvictControl`, in `keys.rs`): "persistent" is for the life of the process; nothing is written to
//!   disk. The platform's physical presence is not asked.
//! - Part 3 12.3 and 20.1 (`TPM2_LoadExternal` of a public key, `TPM2_VerifySignature`, in `keys/external.rs`).
//! - Part 3 14.4 and 14.5 (`TPM2_ECDH_KeyGen`, `TPM2_ECDH_ZGen`, in `keys/ecdh.rs`), and there the salt of a session
//!   (Part 1 C.6 and 11.4.10.3).
//! - Part 3 31.11, 31.12 and 31.14 (the NV locks, in `nv.rs`).
//! - Part 3 23.2, 23.4 and 23.16 (`TPM2_PolicySecret`, `TPM2_PolicyAuthorize`, in `session.rs`).
//! - Part 3 10.2 to 10.4 (self tests, in `selftest.rs`), 16.2 and 30.3 (`TPM2_StirRandom`, `TestParms`, in
//!   `params.rs`).
//! - Part 1 19.6, 19.8 and 21 and Part 3 5.5 to 5.7 and 11.1 (bound sessions and parameter encryption, in `session.rs`
//!   and `param.rs`).
//! - Part 3 10.1 to 10.4 (self tests and failure mode, in `selftest.rs`), 16.2 and 30.3 (`TPM2_StirRandom`,
//!   `TPM2_TestParms`, in `params.rs`).
//! - Part 2 Tables 23, 101, 113 and 119 for layouts; values are in `codes.rs`.
//!
//! Gaps against those clauses, all deliberate for now:
//!
//! - Sessions are SHA-256 only; they may be bound, salted with an ECC P-256 decryption key (not RSA or a symmetric
//!   key), and may encrypt parameters with AES-128-CFB or XOR (see `session.rs` and `param.rs`). There is no audit
//!   session, so a command with no handle to authorize and no parameter to encrypt refuses a sessions tag with `TPM_RC_AUTH_CONTEXT`.
//! - The only policy assertions are `TPM2_PolicyAuthValue`, `PolicyPassword`, `PolicyPCR`, `PolicyCommandCode`,
//!   `PolicyOR`, `PolicySecret` and `PolicyAuthorize`, and only a signing key, a key-agreement key or a sealed data
//!   object can have an `authPolicy`: storage parents, NV indexes, PCRs and the hierarchies take no policy.
//! - No endorsementAuth, hierarchy policy (so no lockoutPolicy) or `TPM2_HierarchyControl`.
//! - No clock: dictionary attack recovery happens only as [`Device::time_passed`] says that time has.
//! - PCR banks cannot be reallocated.
//! - What `TPM2_Shutdown` saves is held in the `Device` and is lost with it; [`Device::tpm_init`] is the only power cycle.
//! - `TPM2_GetCapability` answers the algorithms, handles, commands, PCR allocation and properties, ECC curves and
//!   the TPM properties of things that are here; other categories are refused with `TPM_RC_VALUE`.
//! - No localities. Self tests run only when `TPM2_SelfTest` or `TPM2_IncrementalSelfTest` asks (see `selftest.rs`),
//!   not on first use of an algorithm; in failure mode `TPM2_GetCapability` answers as usual.

use core::time::Duration;

use crate::capability::{self, Loaded};
use crate::codes::{
    CC_CLEAR, CC_CLEAR_CONTROL, CC_CREATE, CC_CREATE_PRIMARY, CC_DICTIONARY_ATTACK_LOCK_RESET,
    CC_DICTIONARY_ATTACK_PARAMETERS, CC_ECDH_KEY_GEN, CC_ECDH_Z_GEN, CC_EVENT_SEQUENCE_COMPLETE,
    CC_EVICT_CONTROL, CC_FLUSH_CONTEXT, CC_GET_CAPABILITY, CC_GET_RANDOM, CC_GET_TEST_RESULT,
    CC_HASH, CC_HASH_SEQUENCE_START, CC_HIERARCHY_CHANGE_AUTH, CC_HMAC, CC_HMAC_START,
    CC_INCREMENTAL_SELF_TEST, CC_LOAD, CC_LOAD_EXTERNAL, CC_NV_DEFINE_SPACE, CC_NV_EXTEND,
    CC_NV_GLOBAL_WRITE_LOCK, CC_NV_INCREMENT, CC_NV_READ, CC_NV_READ_LOCK, CC_NV_READ_PUBLIC,
    CC_NV_SET_BITS, CC_NV_UNDEFINE_SPACE, CC_NV_WRITE, CC_NV_WRITE_LOCK, CC_OBJECT_CHANGE_AUTH,
    CC_PCR_EVENT, CC_PCR_EXTEND, CC_PCR_READ, CC_PCR_RESET, CC_POLICY_AUTH_VALUE,
    CC_POLICY_AUTHORIZE, CC_POLICY_COMMAND_CODE, CC_POLICY_GET_DIGEST, CC_POLICY_OR,
    CC_POLICY_PASSWORD, CC_POLICY_PCR, CC_POLICY_RESTART, CC_POLICY_SECRET, CC_READ_PUBLIC,
    CC_SELF_TEST, CC_SEQUENCE_COMPLETE, CC_SEQUENCE_UPDATE, CC_SHUTDOWN, CC_SIGN,
    CC_START_AUTH_SESSION, CC_STARTUP, CC_STIR_RANDOM, CC_TEST_PARMS, CC_UNSEAL,
    CC_VERIFY_SIGNATURE, HT_NV_INDEX, HT_PERSISTENT, HT_SESSIONS, HT_TRANSIENT, RC_AUTH_CONTEXT,
    RC_AUTH_MISSING, RC_AUTH_UNAVAILABLE, RC_BAD_TAG, RC_COMMAND_CODE, RC_COMMAND_SIZE,
    RC_DISABLED, RC_FAILURE, RC_HANDLE, RC_INITIALIZE, RC_INSUFFICIENT, RC_SUCCESS, RC_VALUE,
    RH_ENDORSEMENT, RH_LOCKOUT, RH_NULL, RH_OWNER, RH_PLATFORM, ST_NO_SESSIONS, ST_RSP_COMMAND,
    ST_SESSIONS, SU_CLEAR, SU_STATE, in_handle, in_parameter,
};
use crate::commands::{self, Command};
use crate::crypto::random;
use crate::da::{Da, Guard};
use crate::hash;
use crate::hierarchy::Hierarchies;
use crate::keys::{Entity, Keys, Output};
use crate::nv::{Access, Nv};
use crate::param;
use crate::params::{self, Stirred};
use crate::pcr::{self, Pcrs};
use crate::selftest::SelfTests;
use crate::sequence;
use crate::session::Sessions;
use crate::wire::{end, length, push_buffer, take};

/// Octets in a command or response header: tag, size and code.
const HEADER_LEN: usize = 10;

/// A software TPM. It is not hardware and must never be presented as hardware.
///
/// A new device is as after `_TPM_Init`: it takes nothing but `TPM2_Startup`. All state is in memory.
///
/// [`Device::tpm_init`] stands in for a power cycle.
#[derive(Debug, Default)]
pub struct Device {
    started: bool,
    pcrs: Pcrs,
    sessions: Sessions,
    keys: Keys,
    nv: Nv,
    hierarchies: Hierarchies,
    da: Da,
    tests: SelfTests,
    stirred: Stirred,
    /// The last `TPM2_Startup` followed a `TPM2_Shutdown` that still stood.
    orderly: bool,
    /// The PCRs as `TPM2_Shutdown(STATE)` saved them, until a change or a `TPM2_Startup` voids that.
    saved: Option<Pcrs>,
}

/// What the handles of a command that needs authorization name.
struct Named {
    entity: Entity,
    /// The second handle, or zero.
    index: u32,
    /// The Name of a second handle that needs no authorization, which `cpHash` takes too.
    names: Vec<u8>,
    /// The entity of a second handle that needs authorization too.
    sequence: Option<Entity>,
}

impl Device {
    /// A new device, not yet started.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `_TPM_Init`, which a power cycle signals: the device again takes nothing but `TPM2_Startup`.
    ///
    /// Part 1 12.2.2 allows a software TPM to do this with a procedure call. What survives is decided by the
    /// `TPM2_Startup` that follows, from any `TPM2_Shutdown` before this call: after `Shutdown(STATE)`,
    /// `Startup(STATE)` restores PCR 0 to 15 and the update counter (TPM Resume) and `Startup(CLEAR)` restores only
    /// the counter (TPM Restart); otherwise only `Startup(CLEAR)` is accepted (TPM Reset). Loaded objects and sessions
    /// never survive. Persistent objects, NV indexes, the owner hierarchy's seed and proof, ownerAuth, lockoutAuth,
    /// `TPM2_ClearControl`'s flag and the dictionary attack counter and settings always do; platformAuth only through a
    /// Resume. An NV index loses its read lock, and a write lock not held for good, at a Reset or Restart; with
    /// `CLEAR_STCLEAR` it is then unwritten, and an orderly one at a Reset. Nothing is written to disk.
    pub fn tpm_init(&mut self) {
        self.started = false;
        // Which also ends failure mode (Part 3 10.1).
        self.tests = SelfTests::default();
    }

    /// Says that the device has been powered for `elapsed` more time, which is all the time there is for it: it reads
    /// no clock. Failed tries go down, and lockoutAuth comes back, by what has been said here. Time said before
    /// `TPM2_Startup` counts for nothing, and what has accumulated towards a recovery is lost at the next one.
    pub fn time_passed(&mut self, elapsed: Duration) {
        if self.started {
            self.da.pass(elapsed);
        }
    }

    /// Takes one whole command buffer and returns one whole response buffer.
    ///
    /// Any input gets an answer: a buffer that is not a command the device implements gets an error response.
    pub fn execute(&mut self, command: &[u8]) -> Vec<u8> {
        let Some(tag @ (ST_NO_SESSIONS | ST_SESSIONS)) =
            command.first_chunk().map(|t| u16::from_be_bytes(*t))
        else {
            return response(ST_RSP_COMMAND, RC_BAD_TAG, &[]);
        };
        let answer = self.dispatch(tag, command);
        // A command that changes what Shutdown(STATE) saved nullifies it (Part 3 9.4).
        if self
            .saved
            .as_ref()
            .is_some_and(|saved| !self.pcrs.unchanged_since(saved))
        {
            self.saved = None;
            self.da.void_shutdown();
        }
        match answer {
            Ok(Reply::Plain(parameters)) => response(ST_NO_SESSIONS, RC_SUCCESS, &parameters),
            Ok(Reply::Authorized(parameters)) => response(ST_SESSIONS, RC_SUCCESS, &parameters),
            Err(code) => response(ST_NO_SESSIONS, code, &[]),
        }
    }

    /// The checks after the tag, then the command. A failure changes no state (Part 3 6.2), but for what a wrong
    /// `authValue` records (5.6).
    fn dispatch(&mut self, tag: u16, command: &[u8]) -> Result<Reply, u32> {
        let mut rest = command.get(2..).unwrap_or_default();
        let size = take(&mut rest).map(u32::from_be_bytes);
        if size.and_then(|n| usize::try_from(n).ok()) != Some(command.len()) {
            return Err(RC_COMMAND_SIZE);
        }
        // A command code that cannot be read and one that is not implemented are answered alike.
        let code = take(&mut rest).map(u32::from_be_bytes);
        let Some(row) = code.and_then(commands::find) else {
            return Err(RC_COMMAND_CODE);
        };
        let code = row.code;
        // In failure mode only these two are taken, and with no session (Part 3 10.1, 10.4).
        let asks = matches!(code, CC_GET_TEST_RESULT | CC_GET_CAPABILITY);
        if self.tests.failed() && !(asks && tag == ST_NO_SESSIONS) {
            return Err(RC_FAILURE);
        }
        if !self.started && code != CC_STARTUP {
            return Err(RC_INITIALIZE);
        }
        // With the counter turned off there is nothing left to count (Part 4 `DASelfHeal`).
        self.da.pass(Duration::ZERO);
        if row.authorized {
            return self.authorized(tag, code, rest);
        }
        if tag == ST_SESSIONS {
            return self.open_with_sessions(row, rest);
        }
        self.open(code, rest).map(Reply::Plain)
    }

    /// A command none of whose handles needs authorization.
    fn open(&mut self, code: u32, rest: &[u8]) -> Result<Vec<u8>, u32> {
        match code {
            CC_STARTUP => self.startup(rest),
            CC_SHUTDOWN => self.shutdown(rest),
            CC_PCR_READ => self.pcrs.read(rest),
            CC_START_AUTH_SESSION => self.start_auth_session(rest),
            CC_FLUSH_CONTEXT => self.flush(rest),
            CC_NV_READ_PUBLIC => self.nv.read_public(rest),
            CC_READ_PUBLIC => self.keys.read_public(rest),
            CC_LOAD_EXTERNAL => self.keys.load_external(rest),
            CC_ECDH_KEY_GEN => self.keys.ecdh_key_gen(rest),
            CC_VERIFY_SIGNATURE => self.keys.verify_signature(rest),
            CC_GET_RANDOM => get_random(rest, &self.stirred),
            CC_STIR_RANDOM => self.stirred.stir(rest),
            CC_SELF_TEST => self.tests.self_test(rest),
            CC_INCREMENTAL_SELF_TEST => self.tests.incremental(rest),
            CC_GET_TEST_RESULT => self.tests.result(rest),
            CC_TEST_PARMS => params::test_parms(rest),
            CC_HASH => hash::command(&mut self.keys, rest),
            CC_HASH_SEQUENCE_START => sequence::start(&mut self.keys, rest),
            CC_POLICY_AUTHORIZE => self.sessions.policy_authorize(rest, &self.keys),
            CC_POLICY_AUTH_VALUE => self.sessions.policy_auth_value(rest),
            CC_POLICY_COMMAND_CODE => self.sessions.policy_command_code(rest),
            CC_POLICY_GET_DIGEST => self.sessions.policy_get_digest(rest),
            CC_POLICY_OR => self.sessions.policy_or(rest),
            CC_POLICY_PASSWORD => self.sessions.policy_password(rest),
            CC_POLICY_PCR => self.sessions.policy_pcr(rest, &self.pcrs),
            CC_POLICY_RESTART => self.sessions.policy_restart(rest),
            CC_GET_CAPABILITY => capability::command(
                rest,
                &Loaded {
                    keys: &self.keys,
                    sessions: &self.sessions,
                    nv: &self.nv,
                    hierarchies: &self.hierarchies,
                    da: &self.da,
                    orderly: self.orderly,
                },
            ),
            // A row of the table with no arm here.
            _ => Err(RC_COMMAND_CODE),
        }
    }

    /// A command none of whose handles needs authorization, with sessions that decrypt or encrypt. One with nothing to
    /// do either to takes none here, since there are no audit sessions.
    fn open_with_sessions(&mut self, row: &Command, mut rest: &[u8]) -> Result<Reply, u32> {
        if param::sized(row.code) == (false, false) {
            return Err(RC_AUTH_CONTEXT);
        }
        let mut handles = Vec::new();
        let mut names = Vec::new();
        for n in 1..=row.handle_count() {
            let handle = take(&mut rest).ok_or(in_handle(RC_INSUFFICIENT, n))?;
            handles.extend_from_slice(&handle);
            names.extend(self.name_of(u32::from_be_bytes(handle)));
        }
        let counter = self.pcrs.update_counter();
        let (authorizations, parameters) =
            self.sessions
                .authorize(&mut rest, row.code, &[], &names, counter, &mut self.da)?;
        handles.extend_from_slice(&parameters);
        let mut reply = self.open(row.code, &handles)?;
        let at = if row.has_response_handle() { 4 } else { 0 };
        let mut parameters = reply.split_off(at.min(reply.len()));
        let sessions = self
            .sessions
            .respond(authorizations, row.code, &mut parameters)?;
        reply.extend_from_slice(&length(parameters.len()).to_be_bytes());
        reply.extend(parameters);
        reply.extend(sessions);
        Ok(Reply::Authorized(reply))
    }

    /// The Name of what a handle names: of an object or an index its own, else the handle. What names nothing is
    /// answered by the command.
    fn name_of(&self, handle: u32) -> Vec<u8> {
        let name = match handle.to_be_bytes()[0] {
            HT_NV_INDEX => self.nv.name_of(handle),
            HT_TRANSIENT | HT_PERSISTENT => self.keys.object_entity(handle, 1).ok().map(|e| e.name),
            _ => None,
        };
        name.unwrap_or_else(|| handle.to_be_bytes().to_vec())
    }

    /// `TPM2_StartAuthSession`, whose `bind` handle may name any entity with an `authValue`.
    fn start_auth_session(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = |at: usize| {
            let octets = command.get(at..).and_then(<[u8]>::first_chunk);
            octets.map(|o| u32::from_be_bytes(*o))
        };
        // The first handle is answered for first, so bind is looked at only if tpmKey names what it may.
        let bind = match (handle(0), handle(4)) {
            (Some(key), Some(bind))
                if bind != RH_NULL
                    && (key == RH_NULL || self.keys.object_entity(key, 1).is_ok()) =>
            {
                Some(self.bind_entity(bind)?)
            }
            _ => None,
        };
        self.sessions.start(command, bind.as_ref(), &self.keys)
    }

    /// The entity of a `bind` handle (`TPMI_DH_ENTITY`), the second handle.
    fn bind_entity(&self, handle: u32) -> Result<Entity, u32> {
        let unknown = in_handle(RC_HANDLE, 2);
        match handle.to_be_bytes()[0] {
            HT_NV_INDEX => self.nv.authorizing(handle).map_err(|_| unknown),
            // A public key on its own has no authValue to bind to (Part 3 11.1 actions).
            HT_TRANSIENT | HT_PERSISTENT => {
                let entity = self.keys.object_entity(handle, 2)?;
                if self.keys.is_public_only(handle) {
                    return Err(unknown);
                }
                Ok(entity)
            }
            _ if handle < pcr::COUNT => Ok(pcr_entity(handle)),
            _ if matches!(handle, RH_OWNER | RH_ENDORSEMENT | RH_PLATFORM | RH_LOCKOUT) => {
                self.hierarchies.entity(handle, &[handle])
            }
            _ => Err(in_handle(RC_VALUE, 2)),
        }
    }

    /// A command whose first handle needs authorization. The NV commands on an index have a second handle, which does
    /// not; `TPM2_EventSequenceComplete` has a second one that does.
    fn authorized(&mut self, tag: u16, code: u32, mut rest: &[u8]) -> Result<Reply, u32> {
        let handle = take(&mut rest)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        let Named {
            entity,
            index,
            names,
            sequence,
        } = self.named(tag, code, handle, &mut rest)?;
        if tag != ST_SESSIONS {
            return Err(RC_AUTH_MISSING);
        }
        // A public key on its own has no authorization of any kind (Part 4 `IsAuthValueAvailable`).
        if self.keys.is_public_only(handle) || sequence.is_some() && self.keys.is_public_only(index)
        {
            return Err(RC_AUTH_UNAVAILABLE);
        }
        if code == CC_POLICY_SECRET && self.nv.auth_read_refused(handle) {
            return Err(RC_AUTH_UNAVAILABLE);
        }
        let counter = self.pcrs.update_counter();
        let entities: Vec<Entity> = std::iter::once(entity).chain(sequence).collect();
        let (mut authorizations, parameters) =
            self.sessions
                .authorize(&mut rest, code, &entities, &names, counter, &mut self.da)?;
        let mut output = self.run_authorized(code, handle, index, &parameters)?;
        // An orderly index's data is part of what Shutdown saved (Part 3 9.4).
        if matches!(code, CC_NV_WRITE | CC_NV_SET_BITS | CC_NV_EXTEND) && self.nv.is_orderly(index)
        {
            self.saved = None;
            self.da.void_shutdown();
        }
        if matches!(code, CC_CLEAR | CC_HIERARCHY_CHANGE_AUTH) {
            if let Some(first) = authorizations.first_mut() {
                first.rekey(self.hierarchies.auth(handle));
            }
        }
        let sessions = self
            .sessions
            .respond(authorizations, code, &mut output.parameters)?;
        // The response handle, parameterSize, the parameters and the sessions.
        let mut reply = output
            .handle
            .map_or_else(Vec::new, |h| h.to_be_bytes().to_vec());
        reply.extend_from_slice(&length(output.parameters.len()).to_be_bytes());
        reply.extend_from_slice(&output.parameters);
        reply.extend_from_slice(&sessions);
        Ok(Reply::Authorized(reply))
    }

    /// What the handles of a command that needs authorization name: the entity of the first and, for some, a second
    /// handle, which `rest` is moved past.
    fn named(&mut self, tag: u16, code: u32, handle: u32, rest: &mut &[u8]) -> Result<Named, u32> {
        let access = match code {
            CC_NV_UNDEFINE_SPACE => Some(Access::Undefine),
            CC_NV_WRITE | CC_NV_INCREMENT | CC_NV_SET_BITS | CC_NV_EXTEND | CC_NV_WRITE_LOCK => {
                Some(Access::Write)
            }
            CC_NV_READ => Some(Access::Read),
            CC_NV_READ_LOCK => Some(Access::ReadLock),
            _ => None,
        };
        // The second handle of a command that has one.
        let mut index = 0;
        let mut names = Vec::new();
        let mut sequence = None;
        let entity = match (code, access) {
            (_, Some(access)) => {
                index = take(rest)
                    .map(u32::from_be_bytes)
                    .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                self.nv.check_handles(handle, index, access)?;
                // A missing session is said before what the index would allow one (Part 3 5.5, then 5.6).
                if tag != ST_SESSIONS {
                    return Err(RC_AUTH_MISSING);
                }
                let entity = self.nv.entity(handle, index, access, &self.hierarchies)?;
                names = self.name_of(index);
                entity
            }
            // The Name of a PCR is its handle, and its authValue is empty (PTP 1.05 4.6).
            (CC_PCR_EXTEND | CC_PCR_EVENT | CC_EVENT_SEQUENCE_COMPLETE, _)
                if handle == RH_NULL || handle < pcr::COUNT =>
            {
                if code == CC_EVENT_SEQUENCE_COMPLETE {
                    index = take(rest)
                        .map(u32::from_be_bytes)
                        .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                    sequence = Some(self.keys.object_entity(index, 2)?);
                }
                pcr_entity(handle)
            }
            // TPM2_PCR_Reset takes no null handle.
            (CC_PCR_RESET, _) if handle < pcr::COUNT => pcr_entity(handle),
            (CC_PCR_EXTEND | CC_PCR_EVENT | CC_PCR_RESET | CC_EVENT_SEQUENCE_COMPLETE, _) => {
                return Err(in_handle(RC_VALUE, 1));
            }
            (CC_POLICY_SECRET, _) => {
                let entity = self.secret_entity(handle)?;
                index = take(rest)
                    .map(u32::from_be_bytes)
                    .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                self.sessions.policy_at(index, 2)?;
                // A session's Name is its handle, and it is in cpHash.
                names = index.to_be_bytes().to_vec();
                entity
            }
            // The one command here that takes the ADMIN role. The parent needs no authorization.
            (CC_OBJECT_CHANGE_AUTH, _) => {
                let entity = self.keys.admin_entity(handle)?;
                index = take(rest)
                    .map(u32::from_be_bytes)
                    .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                names = self.keys.object_entity(index, 2)?.name;
                entity
            }
            (CC_CREATE_PRIMARY, _) => self.hierarchies.entity(handle, &[RH_OWNER])?,
            (CC_EVICT_CONTROL, _) => {
                let entity = self.hierarchies.entity(handle, &[RH_OWNER, RH_PLATFORM])?;
                index = take(rest)
                    .map(u32::from_be_bytes)
                    .ok_or(in_handle(RC_INSUFFICIENT, 2))?;
                // The object needs no authorization, but its Name is in cpHash (Part 1 18.7).
                names = self.keys.object_entity(index, 2)?.name;
                entity
            }
            (CC_NV_DEFINE_SPACE | CC_NV_GLOBAL_WRITE_LOCK, _) => {
                self.hierarchies.entity(handle, &[RH_OWNER, RH_PLATFORM])?
            }
            (CC_HIERARCHY_CHANGE_AUTH, _) => self
                .hierarchies
                .entity(handle, &[RH_OWNER, RH_PLATFORM, RH_LOCKOUT])?,
            (CC_CLEAR | CC_CLEAR_CONTROL, _) => self
                .hierarchies
                .entity(handle, &[RH_LOCKOUT, RH_PLATFORM])?,
            (CC_DICTIONARY_ATTACK_LOCK_RESET | CC_DICTIONARY_ATTACK_PARAMETERS, _) => {
                self.hierarchies.entity(handle, &[RH_LOCKOUT])?
            }
            _ => self.keys.entity(handle)?,
        };
        Ok(Named {
            entity,
            index,
            names,
            sequence,
        })
    }

    /// The `authHandle` of `TPM2_PolicySecret`: any entity with an `authValue` (`TPMI_DH_ENTITY`, no null handle).
    fn secret_entity(&self, handle: u32) -> Result<Entity, u32> {
        match handle.to_be_bytes()[0] {
            HT_NV_INDEX => self.nv.authorizing(handle),
            _ if handle < pcr::COUNT => Ok(pcr_entity(handle)),
            _ if matches!(handle, RH_OWNER | RH_ENDORSEMENT | RH_PLATFORM | RH_LOCKOUT) => {
                self.hierarchies.entity(handle, &[handle])
            }
            // Also what refuses every other handle.
            _ => self.keys.entity(handle),
        }
    }

    /// `TPM2_PolicySecret` on the Name of `handle`, extending the policy session `session`.
    fn policy_secret(&mut self, handle: u32, session: u32, rest: &[u8]) -> Result<Output, u32> {
        let name = self.secret_entity(handle)?.name;
        Ok(Output {
            handle: None,
            parameters: self.sessions.policy_secret(session, &name, rest)?,
        })
    }

    /// What an authorized command does, once its session has been accepted.
    fn run_authorized(
        &mut self,
        code: u32,
        handle: u32,
        index: u32,
        rest: &[u8],
    ) -> Result<Output, u32> {
        Ok(match code {
            CC_POLICY_SECRET => self.policy_secret(handle, index, rest)?,
            CC_CREATE_PRIMARY => self.keys.create_primary(rest)?,
            CC_CREATE => self.keys.create(handle, rest)?,
            CC_LOAD => self.keys.load(handle, rest)?,
            CC_SIGN => self.keys.sign(handle, rest)?,
            CC_ECDH_Z_GEN => self.keys.ecdh_z_gen(handle, rest)?,
            CC_UNSEAL => self.keys.unseal(handle, rest)?,
            CC_OBJECT_CHANGE_AUTH => self.keys.change_auth(handle, index, rest)?,
            CC_HMAC | CC_HMAC_START => self.hmac(code, handle, rest)?,
            CC_EVICT_CONTROL => self.evict_control(handle, index, rest)?,
            CC_NV_DEFINE_SPACE => {
                self.nv.define(handle, rest)?;
                Output::default()
            }
            CC_NV_UNDEFINE_SPACE => {
                self.nv.undefine(handle, index, rest)?;
                Output::default()
            }
            CC_HIERARCHY_CHANGE_AUTH => {
                self.hierarchies.change_auth(handle, rest)?;
                // platformAuth is part of the saved state, which a change therefore voids (Part 3 24.8 actions).
                if handle == RH_PLATFORM {
                    self.saved = None;
                    self.da.void_shutdown();
                }
                Output::default()
            }
            CC_CLEAR_CONTROL => {
                self.hierarchies.clear_control(handle, rest)?;
                Output::default()
            }
            CC_CLEAR => {
                self.clear(rest)?;
                Output::default()
            }
            CC_DICTIONARY_ATTACK_LOCK_RESET => {
                self.da.lock_reset(rest)?;
                Output::default()
            }
            CC_DICTIONARY_ATTACK_PARAMETERS => {
                self.da.set_parameters(rest)?;
                Output::default()
            }
            CC_NV_WRITE
            | CC_NV_INCREMENT
            | CC_NV_SET_BITS
            | CC_NV_EXTEND
            | CC_NV_READ
            | CC_NV_WRITE_LOCK
            | CC_NV_READ_LOCK
            | CC_NV_GLOBAL_WRITE_LOCK => self.run_nv(code, index, rest)?,
            CC_PCR_RESET => {
                self.pcrs.reset(handle, rest)?;
                Output::default()
            }
            CC_PCR_EXTEND => {
                let pcr = (handle != RH_NULL).then_some(handle);
                self.pcrs.extend(pcr, rest)?;
                Output::default()
            }
            CC_PCR_EVENT => {
                let pcr = (handle != RH_NULL).then_some(handle);
                Output {
                    handle: None,
                    parameters: self.pcrs.event(pcr, rest)?,
                }
            }
            CC_SEQUENCE_UPDATE => {
                sequence::update(&mut self.keys, handle, rest)?;
                Output::default()
            }
            CC_SEQUENCE_COMPLETE => Output {
                handle: None,
                parameters: sequence::complete(&mut self.keys, handle, rest)?,
            },
            CC_EVENT_SEQUENCE_COMPLETE => {
                let pcr = (handle != RH_NULL).then_some(handle);
                Output {
                    handle: None,
                    parameters: sequence::event_complete(
                        &mut self.keys,
                        &mut self.pcrs,
                        pcr,
                        index,
                        rest,
                    )?,
                }
            }
            // A row of the table with no arm here.
            _ => return Err(RC_COMMAND_CODE),
        })
    }

    /// The commands on the data and locks of NV indexes; `TPM2_NV_GlobalWriteLock` names none.
    fn run_nv(&mut self, code: u32, index: u32, rest: &[u8]) -> Result<Output, u32> {
        match code {
            CC_NV_WRITE => self.nv.write(index, rest)?,
            CC_NV_INCREMENT => self.nv.increment(index, rest)?,
            CC_NV_SET_BITS => self.nv.set_bits(index, rest)?,
            CC_NV_EXTEND => self.nv.extend(index, rest)?,
            CC_NV_WRITE_LOCK => self.nv.write_lock(index, rest)?,
            CC_NV_READ_LOCK => self.nv.read_lock(index, rest)?,
            CC_NV_GLOBAL_WRITE_LOCK => self.nv.global_write_lock(rest)?,
            CC_NV_READ => {
                return Ok(Output {
                    handle: None,
                    parameters: self.nv.read(index, rest)?,
                });
            }
            // A command that `run_authorized` does not send here.
            _ => return Err(RC_COMMAND_CODE),
        }
        Ok(Output::default())
    }

    fn evict_control(&mut self, handle: u32, index: u32, rest: &[u8]) -> Result<Output, u32> {
        self.keys.evict_control(handle, index, rest)?;
        Ok(Output::default())
    }

    /// `TPM2_HMAC`, or `TPM2_HMAC_Start`, whose response is the new sequence's handle and nothing else.
    fn hmac(&mut self, code: u32, handle: u32, rest: &[u8]) -> Result<Output, u32> {
        Ok(if code == CC_HMAC {
            Output {
                handle: None,
                parameters: self.keys.hmac(handle, rest)?,
            }
        } else {
            Output {
                handle: Some(self.keys.hmac_start(handle, rest)?),
                parameters: Vec::new(),
            }
        })
    }

    /// `TPM2_Clear` (Part 3 24.6). Sessions stay; the update counter advances, which voids a policy that read it and,
    /// in `execute`, what `TPM2_Shutdown(STATE)` saved.
    fn clear(&mut self, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        if self.hierarchies.clear_disabled() {
            return Err(RC_DISABLED);
        }
        self.hierarchies.clear();
        self.keys.clear();
        self.nv.clear();
        self.da.clear();
        self.pcrs.advance_counter();
        Ok(())
    }

    /// `TPM2_FlushContext`: a session or a loaded object, named by a parameter.
    fn flush(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut parameters).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        match handle.to_be_bytes()[0] {
            HT_TRANSIENT => self.keys.flush(handle)?,
            kind if HT_SESSIONS.contains(&kind) => self.sessions.flush(handle)?,
            // Not a context handle at all (Part 2 `TPMI_DH_CONTEXT`).
            _ => return Err(in_parameter(RC_VALUE, 1)),
        }
        Ok(Vec::new())
    }

    fn startup(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        if self.started {
            return Err(RC_INITIALIZE);
        }
        let kind = take(&mut parameters)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        // An unknown type, or STATE with nothing saved.
        let resume = match kind {
            SU_CLEAR => false,
            SU_STATE if self.saved.is_some() => true,
            _ => return Err(in_parameter(RC_VALUE, 1)),
        };
        // TPM Reset with nothing saved, else Restart or Resume (Part 3 9.3). The saved state is used up.
        if !resume {
            self.nv.start_up(self.saved.is_none());
        }
        self.pcrs = self
            .saved
            .take()
            .map_or_else(Pcrs::default, |saved| saved.started_from(resume));
        // platformAuth lasts through a Resume only (Part 1 13.3).
        if !resume {
            self.hierarchies.reset_platform();
        }
        self.sessions = Sessions::default();
        self.keys.flush_all();
        self.orderly = self.da.is_orderly();
        self.da.start_up();
        self.started = true;
        Ok(Vec::new())
    }

    /// `TPM2_Shutdown`: `STATE` keeps a copy of the PCRs, `CLEAR` drops any there is.
    fn shutdown(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let kind = take(&mut parameters)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
        self.saved = match kind {
            SU_CLEAR => None,
            SU_STATE => Some(self.pcrs.clone()),
            _ => return Err(in_parameter(RC_VALUE, 1)),
        };
        self.da.shut_down();
        Ok(Vec::new())
    }
}

/// A PCR, or the null handle: the Name is the handle and the `authValue` empty (PTP 1.05 4.6).
fn pcr_entity(handle: u32) -> Entity {
    Entity {
        name: handle.to_be_bytes().to_vec(),
        auth: Vec::new(),
        policy: None,
        user_with_auth: true,
        guard: Guard::Exempt,
    }
}

/// What a successful command sends back.
enum Reply {
    /// Response parameters, with no sessions.
    Plain(Vec<u8>),
    /// Any response handle, `parameterSize`, parameters and the session's answer.
    Authorized(Vec<u8>),
}

/// The most `TPM2_GetRandom` returns: what a `TPM2B_DIGEST` holds here, a SHA-384 digest.
const MAX_RANDOM: usize = 48;

/// `TPM2_GetRandom`: asking for more than fits is not an error (Part 3 16.1).
fn get_random(mut parameters: &[u8], stirred: &Stirred) -> Result<Vec<u8>, u32> {
    let wanted = take(&mut parameters)
        .map(u16::from_be_bytes)
        .ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
    end(parameters)?;
    let octets = stirred.mix(random::<MAX_RANDOM>()?);
    let mut out = Vec::new();
    push_buffer(&mut out, &octets[..usize::from(wanted).min(MAX_RANDOM)]);
    Ok(out)
}

/// A header and, on success, parameters. An error response is the header alone (Part 2 6.6.1).
fn response(tag: u16, code: u32, parameters: &[u8]) -> Vec<u8> {
    let size = HEADER_LEN + parameters.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&length(size).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(parameters);
    out
}

#[cfg(test)]
mod tests {
    use super::Device;

    /// The response code of a command with no handles, with `tag` and `parameters`.
    fn send(device: &mut Device, tag: u8, code: u32, parameters: &[u8]) -> u32 {
        let size = u8::try_from(10 + parameters.len()).unwrap();
        let mut command = vec![0x80, tag, 0, 0, 0, size];
        command.extend_from_slice(&code.to_be_bytes());
        command.extend_from_slice(parameters);
        let reply = device.execute(&command);
        u32::from_be_bytes(reply[6..10].try_into().unwrap())
    }

    /// No command can make a test fail, so the failure is put in here (Part 3 10.1).
    #[test]
    fn failure_mode_takes_only_the_questions_until_init() {
        let mut device = Device::new();
        assert_eq!(send(&mut device, 1, 0x144, &[0, 0]), 0);
        device.tests.fail();
        // SelfTest, GetRandom, Shutdown and Startup.
        for (code, parameters) in [
            (0x143, &[1][..]),
            (0x17B, &[0, 1]),
            // StirRandom, Unseal and ObjectChangeAuth.
            (0x146, &[0, 0]),
            (0x15E, &[]),
            (0x150, &[]),
            (0x145, &[0, 0]),
            (0x144, &[0, 0]),
        ] {
            for tag in [1, 2] {
                let got = send(&mut device, tag, code, parameters);
                assert_eq!(got, 0x101, "{code:#x}");
            }
        }
        let capability = [0, 0, 0, 6, 0, 0, 1, 0, 0, 0, 0, 1];
        assert_eq!(send(&mut device, 1, 0x17A, &capability), 0);
        assert_eq!(send(&mut device, 1, 0x17C, &[]), 0);
        // With a session tag neither is taken.
        assert_eq!(send(&mut device, 2, 0x17C, &[]), 0x101);
        assert_eq!(send(&mut device, 2, 0x17A, &capability), 0x101);
        device.tpm_init();
        assert_eq!(send(&mut device, 1, 0x144, &[0, 0]), 0);
        assert_eq!(send(&mut device, 1, 0x17B, &[0, 1]), 0);
    }
}
