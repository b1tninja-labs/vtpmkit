//! Authorization: the password session, and HMAC and policy sessions, unbound or bound, salted or not; with them
//! parameter encryption (`param.rs`).
//!
//! Basis: Library Rev 01.59 Part 1 18.7 and 18.8 (`cpHash`, `rpHash`), 19.6 (nonces, the HMAC, its omission with an empty
//! key, termination), Part 3 5.5, 5.6, 11.1 (`TPM2_StartAuthSession`) and 28.4 (`TPM2_FlushContext`).
//!
//! An unbound, unsalted session has an empty `sessionKey`, so the HMAC key is the entity's `authValue`. For a PCR, the
//! owner hierarchy or a key made with no password that is empty too: the HMAC then ties an authorization to its command,
//! parameters and nonces, proves knowledge of no secret, and may be left out (19.6.15).
//!
//! Policy sessions (Part 1 19.7, Part 3 11.2, 23.7, 23.17 to 23.19): the assertions are `TPM2_PolicyAuthValue`,
//! `TPM2_PolicyPassword`, `TPM2_PolicyPCR`, `TPM2_PolicyCommandCode` (23.11) and `TPM2_PolicyOR` (23.6). The first puts the `authValue` into the HMAC key, the second has it sent
//! in the clear in the `hmac` field; both add the same to the digest and the later one decides. Without either the key
//! is empty. A policy session authorizes only an entity that has a policy (here an ECC or HMAC signing key or a sealed data object) whose `authPolicy` equals
//! the session's digest and, after `TPM2_PolicyPCR`, only while the PCR update counter is what it was then. After a use
//! that keeps it loaded, or `TPM2_PolicyRestart`, it is as new. After `TPM2_PolicyCommandCode` it authorizes only that
//! command. `TPM2_PolicyOR` replaces the digest alone, if the digest is on its list; a trial session is not asked.
//! A trial session authorizes nothing. For the ADMIN role (`TPM2_ObjectChangeAuth`) a policy session also has to have
//! run `TPM2_PolicyCommandCode`, and the `authValue` serves without one only if `adminWithPolicy` is CLEAR. No assertion sets a time or locality, so neither is checked.
//!
//! `TPM2_PolicySecret` (23.4) takes the authorization of any entity here and extends the digest with its Name and
//! `policyRef`. A policy session serves as that authorization only if it asks for the `authValue` (`TPM_RC_MODE`). Its
//! `cpHashA` binds the session to one command. The device has no clock, so any `expiration` but zero is
//! `TPM_RC_NV_UNAVAILABLE`, what the Part 4 code answers where times cannot be compared, and no `TPMT_TK_AUTH` is ever
//! made. `TPM2_PolicyAuthorize` (23.16) replaces the digest, if a `TPMT_TK_VERIFIED` of this device shows that the key
//! named signed it with `policyRef`; what earlier assertions require of the authorization stays required. A trial
//! session is asked for neither the ticket nor the parameter checks, only for the authorization itself.
//!
//! A wrong `authValue`, as a password or in an HMAC, is counted by `da.rs` for what it protects.
//!
//! A session started with a `bind` entity or a salt has
//! `sessionKey = KDFa(SHA-256, authValue || salt, "ATH", nonceTPM, nonceCaller)` (Part 1 19.6, equations (18), (23) and
//! (25)), the `authValue` being that of the `bind` entity; either part may be empty, and a key is made also for an empty
//! `authValue` without salt. The salt is recovered from `encryptedSalt` with the ECC P-256 decryption key `tpmKey`
//! (`keys/ecdh.rs`). An HMAC session then leaves the `authValue` out of the HMAC key when
//! it authorizes the entity whose Name and `authValue` are, at that command, those it was bound to; a change of either
//! (`TPM2_HierarchyChangeAuth`, the first write of an NV index) ends that. A policy session is never bound and takes the
//! `authValue` only if its policy asks. A session bound to an entity under dictionary attack protection is under it in
//! every use (19.8): it is refused in lockout, and a wrong HMAC is counted whatever it was used on; bound to
//! lockoutAuth, against lockoutAuth.
//!
//! Besides one session for each handle that needs authorization, a command may have others, up to three in all, that
//! only decrypt the first command parameter or encrypt the first response parameter. Such a session proves its
//! `sessionKey` with an HMAC like any other, and the first authorization's command HMAC takes in its `nonceTPM` (19.6.5).
//! `sessionValue` (21.1) is `sessionKey`, with the `authValue` of the entity the session authorizes, bound or not, policy
//! or not. An unbound session that authorizes nothing, or an entity without a password, has an empty `sessionValue`: its
//! encryption hides nothing from who sees the nonces. Audit sessions are not implemented.
//!
//! A salt from an RSA or symmetric key is not implemented: the device has no such key.
//!
//! The counter is that of `pcr.rs`: a change to PCR 16 or 21 to 23 does not advance it, so a session outlives one even
//! when its policy covers that PCR (Part 1 17.9, PTP 1.05 Table 6).

use hmac::Mac;
use sha2::{Digest, Sha384};

use crate::codes::{
    ALG_SHA256, ALG_SHA384, CC_OBJECT_CHANGE_AUTH, CC_POLICY_AUTH_VALUE, CC_POLICY_AUTHORIZE,
    CC_POLICY_COMMAND_CODE, CC_POLICY_OR, CC_POLICY_PCR, CC_POLICY_SECRET, HMAC_SESSION_FIRST,
    HT_POLICY_SESSION, HT_SESSIONS, POLICY_SESSION_FIRST, RC_ATTRIBUTES, RC_AUTH_MISSING,
    RC_AUTH_TYPE, RC_AUTH_UNAVAILABLE, RC_AUTHSIZE, RC_CPHASH, RC_FAILURE, RC_HANDLE, RC_HASH,
    RC_INSUFFICIENT, RC_MODE, RC_NONCE, RC_NV_UNAVAILABLE, RC_PCR_CHANGED, RC_POLICY_CC,
    RC_POLICY_FAIL, RC_REFERENCE_H0, RC_REFERENCE_S0, RC_RESERVED_BITS, RC_SESSION_HANDLES,
    RC_SIZE, RC_SYMMETRIC, RC_TAG, RC_VALUE, RH_NULL, RS_PW, SE_HMAC, SE_POLICY, SE_TRIAL,
    ST_AUTH_SECRET, ST_VERIFIED, in_handle, in_parameter, in_session,
};
use crate::commands;
use crate::crypto::{DIGEST, hash, hmac, kdfa, mac, random};
use crate::da::{Da, Guard};
use crate::hash::hierarchy;
use crate::keys::{Entity, Keys, trimmed};
use crate::param::{self, Symmetric};
use crate::pcr::Pcrs;
use crate::wire::{end, push_buffer, take, take_slice};

/// Sessions that can be loaded at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_LOADED_MIN`).
pub(crate) const SLOTS: usize = 3;
/// The least `nonceCaller` that `TPM2_StartAuthSession` takes (Part 3 11.1).
const LEAST_NONCE: usize = 16;
const CONTINUE: u8 = 0x01;
/// `auditExclusive`, `auditReset` and `audit`.
const AUDIT: u8 = 0x86;
const DECRYPT: u8 = 0x20;
const ENCRYPT: u8 = 0x40;
/// The sessions that a command may have (Part 3 5.5).
const MOST_SESSIONS: usize = 3;
/// The longest `TPM2B_ENCRYPTED_SECRET` for the keys here: a `TPMS_ECC_POINT` of P-256 (Part 2 `TPMU_ENCRYPTED_SECRET`).
const MOST_SECRET: usize = 2 * (2 + DIGEST);
/// The longest `pcrDigest`: a `TPM2B_DIGEST` holds the largest digest implemented, SHA-384.
const MOST_DIGEST: usize = 48;
/// The longest `TPM2B_NAME`: an algorithm and the largest digest.
const MOST_NAME: usize = 2 + MOST_DIGEST;
/// The entries that a `TPM2_PolicyOR` list may have (Part 2 `TPML_DIGEST`).
const OR_LIST: core::ops::RangeInclusive<u32> = 2..=8;

#[derive(Debug, Default)]
pub(crate) struct Sessions {
    /// HMAC, policy and trial sessions share the slots.
    slots: [Option<Session>; SLOTS],
}

struct Session {
    /// Its length is the session's nonce size.
    nonce_tpm: Vec<u8>,
    /// Nothing for an HMAC session.
    policy: Option<Policy>,
    /// `sessionKey`: empty for an unbound, unsalted session.
    key: Vec<u8>,
    /// The entity an HMAC session is bound to.
    bound: Option<Bound>,
    /// What protects the `authValue` of the `bind` entity, which every use of the session is then under.
    bind_guard: Guard,
    symmetric: Option<Symmetric>,
}

/// The Name and `authValue` of the bind entity as the session started.
struct Bound {
    name: Vec<u8>,
    auth: Vec<u8>,
}

/// Says nothing of the session key or of the bound `authValue`.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("policy", &self.policy)
            .field("symmetric", &self.symmetric)
            .finish_non_exhaustive()
    }
}

/// The context of a policy or trial session; the default is that of a new one (Part 3 11.1).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Policy {
    trial: bool,
    digest: [u8; DIGEST],
    auth_value: AuthValue,
    /// `pcrUpdateCounter` as the first `TPM2_PolicyPCR` found it. The reference code marks "not set" with zero, which
    /// is a count that this device can have, so it is kept apart.
    pcr_counter: Option<u32>,
    /// The one command that `TPM2_PolicyCommandCode` allows the session to authorize.
    command_code: Option<u32>,
    /// The `cpHash` of the one command, with its handles and parameters, that the session may authorize.
    cp_hash: Option<[u8; DIGEST]>,
}

/// How a policy wants the entity's `authValue`: `isAuthValueNeeded` and `isPasswordNeeded`, never both.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
enum AuthValue {
    #[default]
    Unused,
    /// In the HMAC key.
    Hmac,
    /// In the clear.
    Password,
}

impl Policy {
    /// Makes the context that of a new session of the same type.
    fn restart(&mut self) {
        *self = Self {
            trial: self.trial,
            ..Self::default()
        };
    }

    /// The digest extended by an assertion's command code and what follows it.
    fn extend(&mut self, code: u32, rest: &[&[u8]]) {
        let code = code.to_be_bytes();
        let mut parts: Vec<&[u8]> = vec![&self.digest, &code];
        parts.extend_from_slice(rest);
        self.digest = hash(&parts);
    }

    /// `PolicyUpdate()` (Part 3 23.2.3): the command code and the Name, then `policyRef` in a second extend, which is
    /// made even when it is empty.
    fn update(&mut self, code: u32, name: &[u8], reference: &[u8]) {
        self.extend(code, &[name]);
        self.digest = hash(&[&self.digest, reference]);
    }
}

/// A session of a command that has been checked and not yet acknowledged.
pub(crate) enum Authorization {
    Password,
    Hmac {
        slot: usize,
        nonce_caller: Vec<u8>,
        /// Made before the command runs, so that a failing random source changes nothing.
        next_nonce: Vec<u8>,
        attributes: u8,
        /// The caller sent an HMAC, or the key is not empty, so the response carries one.
        with_hmac: bool,
        /// The HMAC key of the command, which is also that of the response (Part 3 5.9).
        key: Vec<u8>,
        /// `sessionValue`, for parameter encryption.
        value: Vec<u8>,
        /// The octets of `sessionKey` at the start of both.
        session_key: usize,
        /// The entity's `authValue` is in `key`.
        include_auth: bool,
    },
}

impl Authorization {
    /// For a command that changed the `authValue` that authorized it: the response HMAC uses the new one (Part 3 24.6 and
    /// 24.8) if the command's used the old one, and is left out only if it and the command's HMAC are both empty.
    pub(crate) fn rekey(&mut self, auth: &[u8]) {
        if let Self::Hmac {
            key,
            session_key,
            include_auth,
            with_hmac,
            ..
        } = self
        {
            if *include_auth {
                key.truncate(*session_key);
                key.extend_from_slice(auth);
            }
            *with_hmac |= !key.is_empty();
        }
    }

    fn attributes(&self) -> u8 {
        match self {
            Self::Password => CONTINUE,
            Self::Hmac { attributes, .. } => *attributes,
        }
    }
}

/// The fields of one session block in a command.
struct Block<'a> {
    handle: u32,
    nonce: &'a [u8],
    attributes: u8,
    hmac: &'a [u8],
}

/// `n` random octets, at most a digest's worth.
fn nonce(n: usize) -> Result<Vec<u8>, u32> {
    Ok(random::<DIGEST>()?.get(..n).ok_or(RC_FAILURE)?.to_vec())
}

/// A `TPM2B` inside the authorization area.
fn sized<'a>(from: &mut &'a [u8]) -> Result<&'a [u8], u32> {
    let size = take(from).map(u16::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    take_slice(from, usize::from(size)).ok_or(RC_AUTHSIZE)
}

/// A `TPM2B` parameter `n` of at most `most` octets.
fn parameter<'a>(from: &mut &'a [u8], most: usize, n: u32) -> Result<&'a [u8], u32> {
    let short = in_parameter(RC_INSUFFICIENT, n);
    let size = usize::from(take(from).map(u16::from_be_bytes).ok_or(short)?);
    if size > most {
        return Err(in_parameter(RC_SIZE, n));
    }
    take_slice(from, size).ok_or(short)
}

/// The authorization area: `authorizationSize` and one to three session blocks.
fn blocks<'a>(from: &mut &'a [u8]) -> Result<Vec<Block<'a>>, u32> {
    let size = take(from).map(u32::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    // At least a handle, an empty nonce, the attributes and an empty value (Part 3 5.5).
    let mut area = usize::try_from(size)
        .ok()
        .filter(|n| *n >= 9)
        .and_then(|n| take_slice(from, n))
        .ok_or(RC_AUTHSIZE)?;
    let mut blocks = Vec::with_capacity(MOST_SESSIONS);
    while !area.is_empty() {
        if blocks.len() == MOST_SESSIONS {
            return Err(RC_AUTHSIZE);
        }
        blocks.push(Block {
            handle: u32::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
            nonce: sized(&mut area)?,
            attributes: u8::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
            hmac: sized(&mut area)?,
        });
    }
    Ok(blocks)
}

/// The dictionary attack protection that a wrong HMAC meets (Part 4 `IncrementLockout`): a session bound to lockoutAuth
/// counts against it, and one bound to a protected entity counts whatever it authorizes.
const fn counted(bind: Guard, entity: Guard, include_auth: bool) -> Guard {
    match (bind, entity) {
        (Guard::Lockout, _) | (Guard::Counted, Guard::Lockout) => Guard::Lockout,
        (Guard::Counted, _) => Guard::Counted,
        (Guard::Exempt, entity) if include_auth => entity,
        (Guard::Exempt, _) => Guard::Exempt,
    }
}

/// The `authValue` of an entity, if it alone authorizes the role that the command takes (Part 3 5.6): with userWithAuth
/// CLEAR it does not. For the ADMIN role, `user_with_auth` in the entity says that adminWithPolicy is CLEAR.
fn auth_value(entity: &Entity, admin: bool, n: u32) -> Result<&[u8], u32> {
    match (entity.user_with_auth, admin) {
        (true, _) => Ok(&entity.auth),
        (false, true) => Err(RC_AUTH_TYPE),
        (false, false) => Err(in_session(RC_POLICY_FAIL, n)),
    }
}

/// What the command HMAC of a session takes in, besides the session's own `nonceTPM`.
struct Signed<'a> {
    cp_hash: [u8; DIGEST],
    /// `nonceTPMdecrypt` and `nonceTPMencrypt`, for the first authorization session (Part 1 19.6.5).
    nonces: &'a [u8],
}

/// Checks the HMAC of a block with `key`; an empty one stands for the right one only when the key is empty. Returns
/// whether there was one to check.
fn verified(
    block: &Block<'_>,
    key: &[u8],
    nonce_tpm: &[u8],
    signed: &Signed<'_>,
) -> Result<Option<bool>, u32> {
    if block.hmac.is_empty() && key.is_empty() {
        return Ok(Some(false));
    }
    let parts: [&[u8]; 5] = [
        &signed.cp_hash,
        block.nonce,
        nonce_tpm,
        signed.nonces,
        &[block.attributes],
    ];
    Ok(mac(key, &parts)?
        .verify_slice(block.hmac)
        .ok()
        .map(|()| true))
}

impl Sessions {
    /// Checks the sessions of a command: one for each of the `entities` of its handles that need authorization, in their
    /// order, and any that only encrypt or decrypt. `cpHash` takes the entities' Names, then `names`, those of the other
    /// handles. Returns the sessions and the parameters, the first of them decrypted if a session says so; `from` is left
    /// at the parameters as they were sent.
    pub(crate) fn authorize(
        &self,
        from: &mut &[u8],
        code: u32,
        entities: &[Entity],
        names: &[u8],
        pcr_counter: u32,
        da: &mut Da,
    ) -> Result<(Vec<Authorization>, Vec<u8>), u32> {
        let blocks = blocks(from)?;
        let (decrypt, encrypt) = self.consistent(&blocks, code)?;
        if blocks.len() < entities.len() {
            return Err(RC_AUTH_MISSING);
        }
        let mut all: Vec<u8> = entities.iter().flat_map(|e| e.name.clone()).collect();
        all.extend_from_slice(names);
        let cp_hash = hash(&[&code.to_be_bytes(), &all, from]);

        // The nonces of the other sessions that decrypt or encrypt, in that order and each once.
        let mut nonces = Vec::new();
        if !entities.is_empty() {
            let second = encrypt.filter(|n| Some(*n) != decrypt);
            for n in [decrypt, second].into_iter().flatten().filter(|n| *n != 0) {
                let block = blocks.get(n).ok_or(RC_FAILURE)?;
                let (_, session) = self.loaded(block.handle).ok_or(RC_FAILURE)?;
                nonces.extend_from_slice(&session.nonce_tpm);
            }
        }

        let mut checked = Vec::with_capacity(blocks.len());
        for (n, block) in (1..).zip(&blocks) {
            let signed = Signed {
                cp_hash,
                nonces: if n == 1 { &nonces } else { &[] },
            };
            let index = checked.len();
            let entity = entities.get(index);
            checked.push(self.check(block, n, code, entity, &signed, pcr_counter, da)?);
        }

        // Decryption comes after every HMAC, which is over the parameter as it was sent (Part 1 21.1).
        let mut parameters = from.to_vec();
        if let Some(index) = decrypt {
            let (Some(block), Some(Authorization::Hmac { slot, value, .. })) =
                (blocks.get(index), checked.get(index))
            else {
                return Err(RC_FAILURE);
            };
            let session = self.slots.get(*slot).and_then(Option::as_ref);
            let session = session.ok_or(RC_FAILURE)?;
            let n = u32::try_from(index).map_err(|_| RC_FAILURE)? + 1;
            let data = param::first(&mut parameters).ok_or(in_session(RC_SIZE, n))?;
            session.symmetric.ok_or(RC_FAILURE)?.apply(
                value,
                block.nonce,
                &session.nonce_tpm,
                data,
                false,
            )?;
        }
        Ok((checked, parameters))
    }

    /// Everything about the session blocks that can be said before any authorization is looked at (Part 3 5.5). Returns
    /// which block decrypts and which encrypts.
    fn consistent(
        &self,
        blocks: &[Block<'_>],
        code: u32,
    ) -> Result<(Option<usize>, Option<usize>), u32> {
        let (can_decrypt, can_encrypt) = param::sized(code);
        let (mut decrypt, mut encrypt) = (None, None);
        for (index, (n, block)) in (1..).zip(blocks).enumerate() {
            // Bits 3 and 4 are reserved (Part 2 `TPMA_SESSION`).
            if block.attributes & 0x18 != 0 {
                return Err(in_session(RC_RESERVED_BITS, n));
            }
            if block.attributes & AUDIT != 0 {
                return Err(in_session(RC_ATTRIBUTES, n));
            }
            if block.handle == RS_PW {
                if !block.nonce.is_empty() {
                    return Err(in_session(RC_NONCE, n));
                }
                if block.attributes & !CONTINUE != 0 {
                    return Err(in_session(RC_ATTRIBUTES, n));
                }
                continue;
            }
            let kind = block.handle.to_be_bytes()[0];
            if !HT_SESSIONS.contains(&kind) {
                return Err(in_session(RC_HANDLE, n));
            }
            let (_, session) = self.loaded(block.handle).ok_or(RC_REFERENCE_S0 + n - 1)?;
            // The handle's type has to be the session's.
            if (kind == HT_POLICY_SESSION) != session.policy.is_some() {
                return Err(in_session(RC_HANDLE, n));
            }
            // Only the password session may stand twice (Part 4 `RetrieveSessionData`).
            if blocks.iter().take(index).any(|b| b.handle == block.handle) {
                return Err(in_session(RC_HANDLE, n));
            }
            for (bit, allowed, place) in [
                (DECRYPT, can_decrypt, &mut decrypt),
                (ENCRYPT, can_encrypt, &mut encrypt),
            ] {
                if block.attributes & bit != 0 {
                    if !allowed || place.replace(index).is_some() {
                        return Err(in_session(RC_ATTRIBUTES, n));
                    }
                    if session.symmetric.is_none() {
                        return Err(in_session(RC_SYMMETRIC, n));
                    }
                }
            }
        }
        Ok((decrypt, encrypt))
    }

    /// Checks session `n`, which authorizes `entity` or, with none, only encrypts or decrypts.
    #[expect(clippy::too_many_arguments)]
    fn check(
        &self,
        block: &Block<'_>,
        n: u32,
        code: u32,
        entity: Option<&Entity>,
        signed: &Signed<'_>,
        pcr_counter: u32,
        da: &mut Da,
    ) -> Result<Authorization, u32> {
        // The one command here that takes the ADMIN role.
        let admin = code == CC_OBJECT_CHANGE_AUTH;
        let without_policy = |entity: &Entity| auth_value(entity, admin, n).map(|_| ());

        if block.handle == RS_PW {
            // A password is for authorization and nothing else.
            let entity = entity.ok_or(in_session(RC_HANDLE, n))?;
            // Before the value or userWithAuth is looked at (Part 3 5.6).
            da.admit(entity.guard)?;
            without_policy(entity)?;
            // Trailing zeros are not part of an authValue.
            if trimmed(&entity.auth) != trimmed(block.hmac) {
                return Err(da.failed(entity.guard, n));
            }
            return Ok(Authorization::Password);
        }

        let (slot, session) = self.loaded(block.handle).ok_or(RC_REFERENCE_S0 + n - 1)?;
        // A trial session computes a digest and nothing else (Part 3 11.1).
        if session.policy.is_some_and(|p| p.trial) {
            return Err(in_session(RC_ATTRIBUTES, n));
        }
        let nonce_tpm = session.nonce_tpm.as_slice();
        if block.nonce.len() > nonce_tpm.len() {
            return Err(in_session(RC_NONCE, n));
        }
        // Before anything that would tell whether the bind authValue was guessed (Part 4 `ParseSessionBuffer`).
        if !matches!(session.bind_guard, Guard::Exempt) {
            da.admit(session.bind_guard)?;
        }
        let asks_password = session
            .policy
            .is_some_and(|p| p.auth_value == AuthValue::Password);

        let mut key = session.key.clone();
        let mut value = session.key.clone();
        let mut include_auth = false;
        // The password of a policy that asked for one, which stands where the HMAC would.
        let mut password = None;
        if let Some(entity) = entity {
            // An authorization session encrypts with the authValue, bound or not (Part 1 21.1).
            let auth = trimmed(&entity.auth);
            value.extend_from_slice(auth);
            include_auth = match session.policy {
                None => !session
                    .bound
                    .as_ref()
                    .is_some_and(|b| b.name == entity.name && b.auth == auth),
                // A policy session that asked for no authValue neither meets the lockout nor counts
                // (Part 4 `CheckAuthSession`).
                Some(policy) => policy.auth_value != AuthValue::Unused,
            };
            if include_auth {
                da.admit(entity.guard)?;
            }
            match session.policy {
                None => without_policy(entity)?,
                Some(policy) => {
                    let wanted = entity.policy.as_deref().ok_or(RC_AUTH_UNAVAILABLE)?;
                    // TPM2_PolicySecret is for who knows the authValue (Part 3 23.4).
                    if code == CC_POLICY_SECRET && policy.auth_value == AuthValue::Unused {
                        return Err(in_session(RC_MODE, n));
                    }
                    // Before the digest, as Part 3 5.6 lists them.
                    if policy.command_code.is_some_and(|bound| bound != code) {
                        return Err(in_session(RC_POLICY_CC, n));
                    }
                    // An empty authPolicy is no digest's equal.
                    // The ADMIN role also asks for TPM2_PolicyCommandCode (Part 4 `CheckPolicyAuthSession`).
                    if wanted != policy.digest || admin && policy.command_code.is_none() {
                        return Err(in_session(RC_POLICY_FAIL, n));
                    }
                    // After the digest, as Part 3 5.6 lists them.
                    if policy.pcr_counter.is_some_and(|was| was != pcr_counter) {
                        return Err(RC_PCR_CHANGED);
                    }
                    if policy.cp_hash.is_some_and(|bound| bound != signed.cp_hash) {
                        return Err(in_session(RC_POLICY_FAIL, n));
                    }
                }
            }
            if asks_password {
                password = Some(auth);
            } else if include_auth {
                key.extend_from_slice(auth);
            }
        } else if block.attributes & (DECRYPT | ENCRYPT) == 0 {
            return Err(in_session(RC_ATTRIBUTES, n));
        }

        let entity_guard = entity.map_or(Guard::Exempt, |e| e.guard);
        let guard = counted(session.bind_guard, entity_guard, include_auth);
        let with_hmac = if let Some(wanted) = password {
            if wanted != trimmed(block.hmac) {
                return Err(da.failed(guard, n));
            }
            false
        } else {
            let found = verified(block, &key, nonce_tpm, signed)?;
            // A policy that asks for a password gets no HMAC back (Part 4 `BuildSingleResponseAuth`).
            found.ok_or_else(|| da.failed(guard, n))? && !asks_password
        };
        Ok(Authorization::Hmac {
            slot,
            nonce_caller: block.nonce.to_vec(),
            next_nonce: nonce(nonce_tpm.len())?,
            attributes: block.attributes,
            with_hmac,
            key,
            value,
            session_key: session.key.len(),
            include_auth,
        })
    }

    /// The session blocks of a successful response, and the sessions' new state. The first response parameter is
    /// encrypted if a session says so, before any `rpHash` (Part 1 21.1); on an error the response is not sent.
    pub(crate) fn respond(
        &mut self,
        authorizations: Vec<Authorization>,
        code: u32,
        parameters: &mut [u8],
    ) -> Result<Vec<u8>, u32> {
        if let Some(Authorization::Hmac {
            slot,
            nonce_caller,
            next_nonce,
            value,
            ..
        }) = authorizations
            .iter()
            .find(|a| a.attributes() & ENCRYPT != 0)
        {
            let session = self.slots.get(*slot).and_then(Option::as_ref);
            let symmetric = session.and_then(|s| s.symmetric).ok_or(RC_FAILURE)?;
            let data = param::first(parameters).ok_or(RC_FAILURE)?;
            symmetric.apply(value, next_nonce, nonce_caller, data, true)?;
        }
        let mut out = Vec::new();
        for authorization in authorizations {
            out.extend(self.acknowledge(authorization, code, parameters)?);
        }
        Ok(out)
    }

    /// The session block of a successful response, and the session's new state.
    fn acknowledge(
        &mut self,
        authorization: Authorization,
        code: u32,
        parameters: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let Authorization::Hmac {
            slot,
            nonce_caller,
            next_nonce,
            attributes,
            with_hmac,
            key,
            ..
        } = authorization
        else {
            // No nonce, continueSession, no HMAC.
            return Ok(vec![0, 0, CONTINUE, 0, 0]);
        };
        let mut out = u16::try_from(next_nonce.len())
            .map_err(|_| RC_FAILURE)?
            .to_be_bytes()
            .to_vec();
        out.extend_from_slice(&next_nonce);
        out.push(attributes);
        if with_hmac {
            let rp = hash(&[&0u32.to_be_bytes(), &code.to_be_bytes(), parameters]);
            let tag = hmac(&key, &[&rp, &next_nonce, &nonce_caller, &[attributes]])?;
            out.extend_from_slice(&32u16.to_be_bytes());
            out.extend_from_slice(&tag);
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        if let Some(session) = self.slots.get_mut(slot) {
            if attributes & CONTINUE == 0 {
                *session = None;
            } else if let Some(session) = session {
                session.nonce_tpm = next_nonce;
                // A used policy has to be run again (Part 1 19.7).
                if let Some(policy) = &mut session.policy {
                    policy.restart();
                }
            }
        }
        Ok(out)
    }

    /// The handles of the loaded sessions, in slot order.
    pub(crate) fn handles(&self) -> impl Iterator<Item = u32> {
        (0..).zip(&self.slots).filter_map(|(slot, session)| {
            let first = match session.as_ref()?.policy {
                Some(_) => POLICY_SESSION_FIRST,
                None => HMAC_SESSION_FIRST,
            };
            Some(first + slot)
        })
    }

    /// The slot that a session handle names, whatever its type, if a session is in it.
    fn loaded(&self, handle: u32) -> Option<(usize, &Session)> {
        let slot = usize::try_from(handle & 0x00FF_FFFF).ok()?;
        self.slots
            .get(slot)?
            .as_ref()
            .map(|session| (slot, session))
    }

    /// The policy or trial session that is the one handle of a policy command; `command` is left at the parameters.
    fn policy(&mut self, command: &mut &[u8]) -> Result<&mut Policy, u32> {
        let handle = take(command).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        self.policy_at(handle, 1)
    }

    /// The policy or trial session that handle `n` of a command names.
    pub(crate) fn policy_at(&mut self, handle: u32, n: u32) -> Result<&mut Policy, u32> {
        if handle.to_be_bytes()[0] != HT_POLICY_SESSION {
            return Err(in_handle(RC_VALUE, n));
        }
        let (slot, _) = self.loaded(handle).ok_or(RC_REFERENCE_H0 + n - 1)?;
        let session = self.slots.get_mut(slot).and_then(Option::as_mut);
        let policy = session.and_then(|session| session.policy.as_mut());
        // An HMAC session under a policy session's handle.
        let policy = policy.ok_or(in_handle(RC_HANDLE, n))?;
        Ok(policy)
    }

    /// The session of a policy command that has no parameters.
    fn policy_only(&mut self, mut command: &[u8]) -> Result<&mut Policy, u32> {
        let policy = self.policy(&mut command)?;
        end(command)?;
        Ok(policy)
    }

    /// `TPM2_PolicyAuthValue` (Part 3 23.17).
    pub(crate) fn policy_auth_value(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy_only(command)?;
        policy.extend(CC_POLICY_AUTH_VALUE, &[]);
        policy.auth_value = AuthValue::Hmac;
        Ok(Vec::new())
    }

    /// `TPM2_PolicyPassword` (Part 3 23.18): the digest is extended as by `TPM2_PolicyAuthValue`.
    pub(crate) fn policy_password(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy_only(command)?;
        policy.extend(CC_POLICY_AUTH_VALUE, &[]);
        policy.auth_value = AuthValue::Password;
        Ok(Vec::new())
    }

    /// `TPM2_PolicyPCR` (Part 3 23.7 and its detailed actions).
    pub(crate) fn policy_pcr(&mut self, mut command: &[u8], pcrs: &Pcrs) -> Result<Vec<u8>, u32> {
        let policy = self.policy(&mut command)?;
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let size = usize::from(take(&mut command).map(u16::from_be_bytes).ok_or(short)?);
        if size > MOST_DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let expected = take_slice(&mut command, size).ok_or(short)?;
        // What is left is the selection. All its bits are of implemented PCRs, so it goes into the digest as it came.
        let current = pcrs.digest(command, 2)?;
        let digest = if policy.trial && !expected.is_empty() {
            expected
        } else {
            &current
        };
        if !policy.trial {
            let now = pcrs.update_counter();
            if policy.pcr_counter.is_some_and(|was| was != now) {
                return Err(RC_PCR_CHANGED);
            }
            if !expected.is_empty() && expected != current {
                return Err(in_parameter(RC_VALUE, 1));
            }
            policy.pcr_counter = Some(now);
        }
        policy.extend(CC_POLICY_PCR, &[command, digest]);
        Ok(Vec::new())
    }

    /// `TPM2_PolicyCommandCode` (Part 3 23.11).
    pub(crate) fn policy_command_code(&mut self, mut command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy(&mut command)?;
        let code = take(&mut command).map(u32::from_be_bytes);
        let code = code.ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(command)?;
        if policy.command_code.is_some_and(|bound| bound != code) {
            return Err(in_parameter(RC_VALUE, 1));
        }
        if commands::find(code).is_none() {
            return Err(in_parameter(RC_POLICY_CC, 1));
        }
        policy.extend(CC_POLICY_COMMAND_CODE, &[&code.to_be_bytes()]);
        policy.command_code = Some(code);
        Ok(Vec::new())
    }

    /// `TPM2_PolicyOR` (Part 3 23.6): the digest, not the rest of the context, starts over.
    pub(crate) fn policy_or(&mut self, mut command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy(&mut command)?;
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = take(&mut command).map(u32::from_be_bytes).ok_or(short)?;
        if !OR_LIST.contains(&count) {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let mut list = Vec::new();
        let mut matched = policy.trial;
        for _ in 0..count {
            let size = usize::from(take(&mut command).map(u16::from_be_bytes).ok_or(short)?);
            if size > MOST_DIGEST {
                return Err(in_parameter(RC_SIZE, 1));
            }
            let entry = take_slice(&mut command, size).ok_or(short)?;
            matched |= entry == policy.digest;
            list.extend_from_slice(entry);
        }
        end(command)?;
        if !matched {
            return Err(in_parameter(RC_VALUE, 1));
        }
        policy.digest = [0; DIGEST];
        policy.extend(CC_POLICY_OR, &[&list]);
        Ok(Vec::new())
    }

    /// `TPM2_PolicySecret` (Part 3 23.2 and 23.4), once the authorization of the entity has been accepted: `name` is that
    /// entity's and `handle` the policy session, the second handle. There is no clock, so no ticket is made.
    pub(crate) fn policy_secret(
        &mut self,
        handle: u32,
        name: &[u8],
        mut command: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let nonce_tpm = self.loaded(handle).map(|(_, s)| s.nonce_tpm.clone());
        let policy = self.policy_at(handle, 2)?;
        let nonce = parameter(&mut command, MOST_DIGEST, 1)?;
        let cp_hash = parameter(&mut command, MOST_DIGEST, 2)?;
        let reference = parameter(&mut command, MOST_DIGEST, 3)?;
        let expiration = take(&mut command).map(i32::from_be_bytes);
        let expiration = expiration.ok_or(in_parameter(RC_INSUFFICIENT, 4))?;
        end(command)?;
        // A trial session is not asked (Part 3 23.1).
        if !policy.trial {
            if !nonce.is_empty() && nonce_tpm.as_deref() != Some(nonce) {
                return Err(in_parameter(RC_NONCE, 1));
            }
            // Where the Part 4 code cannot compare times it answers so (`PolicyParameterChecks`).
            if expiration != 0 {
                return Err(RC_NV_UNAVAILABLE);
            }
            if !cp_hash.is_empty() {
                let bound =
                    <[u8; DIGEST]>::try_from(cp_hash).map_err(|_| in_parameter(RC_SIZE, 2))?;
                if policy.cp_hash.is_some_and(|was| was != bound) {
                    return Err(RC_CPHASH);
                }
                policy.cp_hash = Some(bound);
            }
        }
        policy.update(CC_POLICY_SECRET, name, reference);
        // An empty timeout and the null ticket.
        let mut out = Vec::new();
        push_buffer(&mut out, &[]);
        out.extend_from_slice(&ST_AUTH_SECRET.to_be_bytes());
        out.extend_from_slice(&RH_NULL.to_be_bytes());
        push_buffer(&mut out, &[]);
        Ok(out)
    }

    /// `TPM2_PolicyAuthorize` (Part 3 23.16, with errata 1.8 2.6.2): a signed digest stands for the one the session has.
    /// Only the digest starts over; what the assertions before it require is still required.
    pub(crate) fn policy_authorize(
        &mut self,
        mut command: &[u8],
        keys: &Keys,
    ) -> Result<Vec<u8>, u32> {
        let policy = self.policy(&mut command)?;
        let approved = parameter(&mut command, MOST_DIGEST, 1)?;
        let reference = parameter(&mut command, MOST_DIGEST, 2)?;
        let key_sign = parameter(&mut command, MOST_NAME, 3)?;
        let short = in_parameter(RC_INSUFFICIENT, 4);
        if u16::from_be_bytes(take(&mut command).ok_or(short)?) != ST_VERIFIED {
            return Err(in_parameter(RC_TAG, 4));
        }
        let owner = hierarchy(&mut command, 4)?;
        let proof = parameter(&mut command, MOST_DIGEST, 4)?;
        end(command)?;

        let (alg, digest) = key_sign
            .split_first_chunk()
            .ok_or(in_parameter(RC_INSUFFICIENT, 3))?;
        let size = match u16::from_be_bytes(*alg) {
            ALG_SHA256 => DIGEST,
            ALG_SHA384 => MOST_DIGEST,
            _ => return Err(in_parameter(RC_HASH, 3)),
        };
        if digest.len() != size {
            return Err(in_parameter(RC_SIZE, 3));
        }
        if !policy.trial {
            if approved != policy.digest {
                return Err(in_parameter(RC_VALUE, 1));
            }
            // aHash, with the nameAlg of the key.
            let signed = if size == DIGEST {
                hash(&[approved, reference]).to_vec()
            } else {
                let parts = Sha384::new().chain_update(approved);
                parts.chain_update(reference).finalize().to_vec()
            };
            if !keys.verified(owner, &signed, key_sign, proof)? {
                return Err(in_parameter(RC_VALUE, 4));
            }
        }
        policy.digest = [0; DIGEST];
        policy.update(CC_POLICY_AUTHORIZE, key_sign, reference);
        Ok(Vec::new())
    }

    /// `TPM2_PolicyRestart` (Part 3 11.2): the session keeps its handle, type and `nonceTPM`.
    pub(crate) fn policy_restart(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        self.policy_only(command)?.restart();
        Ok(Vec::new())
    }

    /// `TPM2_PolicyGetDigest` (Part 3 23.19).
    pub(crate) fn policy_get_digest(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy_only(command)?;
        let mut out = Vec::new();
        push_buffer(&mut out, &policy.digest);
        Ok(out)
    }

    /// `TPM2_StartAuthSession` for an HMAC, policy or trial session with SHA-256, salted if `tpmKey`, the first handle,
    /// names a key of `keys`. `bind` is the entity that the second handle names, if it names one. Returns the response's
    /// handle and `nonceTPM`.
    pub(crate) fn start(
        &mut self,
        mut command: &[u8],
        bind: Option<&Entity>,
        keys: &Keys,
    ) -> Result<Vec<u8>, u32> {
        let tpm_key = take(&mut command).map(u32::from_be_bytes);
        let tpm_key = tpm_key.ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        let tpm_key = (tpm_key != RH_NULL).then_some(tpm_key);
        // What names no object is said before anything else (Part 3 5.4).
        if let Some(handle) = tpm_key {
            keys.object_entity(handle, 1)?;
        }
        let bind_handle = take(&mut command).map(u32::from_be_bytes);
        if bind_handle.ok_or(in_handle(RC_INSUFFICIENT, 2))? != RH_NULL && bind.is_none() {
            return Err(in_handle(RC_VALUE, 2));
        }
        let size = take(&mut command).map(u16::from_be_bytes);
        let size = usize::from(size.ok_or(in_parameter(RC_INSUFFICIENT, 1))?);
        let caller = take_slice(&mut command, size).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if !(LEAST_NONCE..=DIGEST).contains(&caller.len()) {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let encrypted = parameter(&mut command, MOST_SECRET, 2)?;
        let [kind] = take(&mut command).ok_or(in_parameter(RC_INSUFFICIENT, 3))?;
        let (first, policy) = match kind {
            SE_HMAC => (HMAC_SESSION_FIRST, None),
            SE_POLICY | SE_TRIAL => {
                let policy = Policy {
                    trial: kind == SE_TRIAL,
                    ..Policy::default()
                };
                (POLICY_SESSION_FIRST, Some(policy))
            }
            _ => return Err(in_parameter(RC_VALUE, 3)),
        };
        let symmetric = Symmetric::parse(&mut command, 4)?;
        if u16::from_be_bytes(take(&mut command).ok_or(in_parameter(RC_INSUFFICIENT, 5))?)
            != ALG_SHA256
        {
            return Err(in_parameter(RC_HASH, 5));
        }
        end(command)?;
        let salt = match tpm_key {
            Some(handle) => Some(keys.salt(handle, encrypted)?),
            // encryptedSalt is empty when tpmKey is the null handle.
            None if encrypted.is_empty() => None,
            None => return Err(in_parameter(RC_VALUE, 2)),
        };

        let nonce = nonce(caller.len())?;
        // Made for a bind entity also when its authValue is empty (Part 1 19.6.10).
        let key = if bind.is_none() && salt.is_none() {
            Vec::new()
        } else {
            let auth = bind.map_or(&[][..], |entity| trimmed(&entity.auth));
            let secret = [auth, salt.as_ref().map_or(&[][..], |s| s)].concat();
            kdfa::<DIGEST>(&secret, "ATH", &nonce, caller)?.to_vec()
        };
        let (handle, session) = (first..)
            .zip(self.slots.iter_mut())
            .find(|(_, session)| session.is_none())
            .ok_or(RC_SESSION_HANDLES)?;
        let mut out = handle.to_be_bytes().to_vec();
        out.extend_from_slice(
            &u16::try_from(nonce.len())
                .map_err(|_| RC_FAILURE)?
                .to_be_bytes(),
        );
        out.extend_from_slice(&nonce);
        // A policy session is not bound (Part 4 `SessionCreate`), but is under the bind entity's protection.
        let bound = bind.filter(|_| policy.is_none()).map(|entity| Bound {
            name: entity.name.clone(),
            auth: trimmed(&entity.auth).to_vec(),
        });
        *session = Some(Session {
            nonce_tpm: nonce,
            policy,
            key,
            bound,
            bind_guard: bind.map_or(Guard::Exempt, |entity| entity.guard),
            symmetric,
        });
        Ok(out)
    }

    /// `TPM2_FlushContext` of a session.
    pub(crate) fn flush(&mut self, handle: u32) -> Result<(), u32> {
        let [kind, index @ ..] = handle.to_be_bytes();
        // The upper octet of a session handle is ignored.
        let session = HT_SESSIONS
            .contains(&kind)
            .then(|| u32::from_be_bytes([0, index[0], index[1], index[2]]))
            .and_then(|slot| usize::try_from(slot).ok())
            .and_then(|slot| self.slots.get_mut(slot))
            .filter(|session| session.is_some())
            .ok_or(in_parameter(RC_HANDLE, 1))?;
        *session = None;
        Ok(())
    }
}
