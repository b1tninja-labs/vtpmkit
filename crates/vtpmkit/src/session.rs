//! Authorization: the password session, and HMAC and policy sessions that are unbound and unsalted.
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
//! is empty. A policy session authorizes only an entity that has a policy (here an ECC or HMAC signing key) whose `authPolicy` equals
//! the session's digest and, after `TPM2_PolicyPCR`, only while the PCR update counter is what it was then. After a use
//! that keeps it loaded, or `TPM2_PolicyRestart`, it is as new. After `TPM2_PolicyCommandCode` it authorizes only that
//! command. `TPM2_PolicyOR` replaces the digest alone, if the digest is on its list; a trial session is not asked.
//! A trial session authorizes nothing. No assertion sets a time or locality, so neither is checked.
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
//! The counter is that of `pcr.rs`: a change to PCR 16 or 21 to 23 does not advance it, so a session outlives one even
//! when its policy covers that PCR (Part 1 17.9, PTP 1.05 Table 6).

use hmac::Mac;
use sha2::{Digest, Sha384};

use crate::codes::{
    ALG_NULL, ALG_SHA256, ALG_SHA384, CC_OBJECT_CHANGE_AUTH, CC_POLICY_AUTH_VALUE,
    CC_POLICY_AUTHORIZE, CC_POLICY_COMMAND_CODE, CC_POLICY_OR, CC_POLICY_PCR, CC_POLICY_SECRET,
    HMAC_SESSION_FIRST, HT_POLICY_SESSION, HT_SESSIONS, POLICY_SESSION_FIRST, RC_ATTRIBUTES,
    RC_AUTH_MISSING, RC_AUTH_TYPE, RC_AUTH_UNAVAILABLE, RC_AUTHSIZE, RC_CPHASH, RC_FAILURE,
    RC_HANDLE, RC_HASH, RC_INSUFFICIENT, RC_MODE, RC_NONCE, RC_NV_UNAVAILABLE, RC_PCR_CHANGED,
    RC_POLICY_CC, RC_POLICY_FAIL, RC_REFERENCE_H0, RC_REFERENCE_S0, RC_RESERVED_BITS,
    RC_SESSION_HANDLES, RC_SIZE, RC_SYMMETRIC, RC_TAG, RC_VALUE, RH_NULL, RS_PW, SE_HMAC,
    SE_POLICY, SE_TRIAL, ST_AUTH_SECRET, ST_VERIFIED, in_handle, in_parameter, in_session,
};
use crate::commands;
use crate::crypto::{DIGEST, hash, hmac, mac, random};
use crate::da::{Da, Guard};
use crate::hash::hierarchy;
use crate::keys::{Entity, Keys, trimmed};
use crate::pcr::Pcrs;
use crate::wire::{end, push_buffer, take, take_slice};

/// Sessions that can be loaded at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_LOADED_MIN`).
pub(crate) const SLOTS: usize = 3;
/// The least `nonceCaller` that `TPM2_StartAuthSession` takes (Part 3 11.1).
const LEAST_NONCE: usize = 16;
const CONTINUE: u8 = 0x01;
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

#[derive(Debug)]
struct Session {
    /// Its length is the session's nonce size.
    nonce_tpm: Vec<u8>,
    /// Nothing for an HMAC session.
    policy: Option<Policy>,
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

/// An authorization that has been checked and not yet acknowledged.
pub(crate) enum Authorization {
    Password,
    Hmac {
        slot: usize,
        nonce_caller: Vec<u8>,
        /// Made before the command runs, so that a failing random source changes nothing.
        next_nonce: Vec<u8>,
        attributes: u8,
        /// The caller sent an HMAC, so the response carries one.
        with_hmac: bool,
        /// The HMAC key of the command, which is also that of the response (Part 3 5.9).
        key: Vec<u8>,
    },
}

impl Authorization {
    /// For a command that changed the `authValue` that authorized it: the response HMAC uses the new one (Part 3 24.6 and
    /// 24.8), and is left out only if it and the command's HMAC are both empty.
    pub(crate) fn rekey(&mut self, auth: &[u8]) {
        if let Self::Hmac { key, with_hmac, .. } = self {
            auth.clone_into(key);
            *with_hmac |= !auth.is_empty();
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

/// The authorization area: `authorizationSize` and exactly one block for each of the `wanted` handles that need
/// authorization, in their order. Audit and encryption sessions are not implemented.
fn blocks<'a>(from: &mut &'a [u8], wanted: usize) -> Result<Vec<Block<'a>>, u32> {
    let size = take(from).map(u32::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    // At least a handle, an empty nonce, the attributes and an empty value (Part 3 5.5).
    let mut area = usize::try_from(size)
        .ok()
        .filter(|n| *n >= 9)
        .and_then(|n| take_slice(from, n))
        .ok_or(RC_AUTHSIZE)?;
    let mut blocks: Vec<Block<'a>> = Vec::with_capacity(wanted);
    while blocks.len() < wanted && !area.is_empty() {
        let block = Block {
            handle: u32::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
            nonce: sized(&mut area)?,
            attributes: u8::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
            hmac: sized(&mut area)?,
        };
        // Only the password session may stand twice (Part 4 `RetrieveSessionData`).
        if block.handle != RS_PW && blocks.iter().any(|b| b.handle == block.handle) {
            return Err(in_session(RC_HANDLE, 2));
        }
        blocks.push(block);
    }
    if !area.is_empty() {
        Err(RC_AUTHSIZE)
    } else if blocks.len() < wanted {
        Err(RC_AUTH_MISSING)
    } else {
        Ok(blocks)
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

impl Sessions {
    /// Checks the authorization of a command on the `entities` of its handles that need it; `from` is left at the
    /// parameters. `cpHash` takes the entities' Names one after the other.
    pub(crate) fn authorize(
        &self,
        from: &mut &[u8],
        code: u32,
        entities: &[Entity],
        pcr_counter: u32,
        da: &mut Da,
    ) -> Result<Vec<Authorization>, u32> {
        let blocks = blocks(from, entities.len())?;
        let names: Vec<u8> = entities.iter().flat_map(|e| e.name.clone()).collect();
        (1..)
            .zip(blocks.iter().zip(entities))
            .map(|(n, (block, entity))| {
                self.check(block, n, code, entity, &names, from, pcr_counter, da)
            })
            .collect()
    }

    /// Checks session `n`, which authorizes `entity`.
    #[expect(clippy::too_many_arguments)]
    fn check(
        &self,
        block: &Block<'_>,
        n: u32,
        code: u32,
        entity: &Entity,
        names: &[u8],
        parameters: &[u8],
        pcr_counter: u32,
        da: &mut Da,
    ) -> Result<Authorization, u32> {
        // Bits 3 and 4 are reserved (Part 2 `TPMA_SESSION`).
        if block.attributes & 0x18 != 0 {
            return Err(in_session(RC_RESERVED_BITS, n));
        }
        // continueSession is the only attribute implemented; a password allows no other.
        let allowed = block.attributes & !CONTINUE == 0;
        let admin = code == CC_OBJECT_CHANGE_AUTH;
        let without_policy = || auth_value(entity, admin, n);

        if block.handle == RS_PW {
            if !block.nonce.is_empty() {
                return Err(in_session(RC_NONCE, n));
            }
            if !allowed {
                return Err(in_session(RC_ATTRIBUTES, n));
            }
            // Before the value or userWithAuth is looked at (Part 3 5.6).
            da.admit(entity.guard)?;
            // Trailing zeros are not part of an authValue.
            if without_policy()? != trimmed(block.hmac) {
                return Err(da.failed(entity.guard, n));
            }
            return Ok(Authorization::Password);
        }

        let kind = block.handle.to_be_bytes()[0];
        if !HT_SESSIONS.contains(&kind) {
            return Err(in_session(RC_HANDLE, n));
        }
        let (slot, session) = self.loaded(block.handle).ok_or(RC_REFERENCE_S0 + n - 1)?;
        // The handle's type has to be the session's (Part 3 5.5).
        if (kind == HT_POLICY_SESSION) != session.policy.is_some() {
            return Err(in_session(RC_HANDLE, n));
        }
        // A trial session computes a digest and authorizes nothing (Part 3 11.1).
        if session.policy.is_some_and(|p| p.trial) || !allowed {
            return Err(in_session(RC_ATTRIBUTES, n));
        }
        let nonce_tpm = session.nonce_tpm.as_slice();
        if block.nonce.len() > nonce_tpm.len() {
            return Err(in_session(RC_NONCE, n));
        }
        // A policy session that asked for no authValue neither meets the lockout nor counts (Part 4 `CheckAuthSession`).
        let uses_auth = session
            .policy
            .is_none_or(|p| p.auth_value != AuthValue::Unused);
        if uses_auth {
            da.admit(entity.guard)?;
        }
        let guard = if uses_auth {
            entity.guard
        } else {
            Guard::Exempt
        };
        // The password of a policy that asked for one, which stands where the HMAC would.
        let mut password = None;
        let key = match session.policy {
            None => without_policy()?,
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
                let other = |bound| bound != hash(&[&code.to_be_bytes(), names, parameters]);
                if policy.cp_hash.is_some_and(other) {
                    return Err(in_session(RC_POLICY_FAIL, n));
                }
                match policy.auth_value {
                    AuthValue::Unused => &[],
                    AuthValue::Hmac => entity.auth.as_slice(),
                    AuthValue::Password => {
                        password = Some(entity.auth.as_slice());
                        &[]
                    }
                }
            }
        };
        if password.is_some_and(|wanted| wanted != trimmed(block.hmac)) {
            return Err(da.failed(guard, n));
        }
        // An empty HMAC stands for the right one only when the key would be empty.
        let with_hmac = password.is_none() && (!block.hmac.is_empty() || !key.is_empty());
        if with_hmac {
            // cpHash, then nonceNewer, nonceOlder and the attributes.
            let cp = hash(&[&code.to_be_bytes(), names, parameters]);
            mac(key, &[&cp, block.nonce, nonce_tpm, &[block.attributes]])?
                .verify_slice(block.hmac)
                .map_err(|_| da.failed(guard, n))?;
        }
        Ok(Authorization::Hmac {
            slot,
            nonce_caller: block.nonce.to_vec(),
            next_nonce: nonce(nonce_tpm.len())?,
            attributes: block.attributes,
            with_hmac,
            key: key.to_vec(),
        })
    }

    /// The session block of a successful response, and the session's new state.
    pub(crate) fn acknowledge(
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

    /// `TPM2_StartAuthSession` for an unbound, unsalted HMAC, policy or trial session with SHA-256 and no parameter
    /// encryption. Returns the response's handle and `nonceTPM`.
    pub(crate) fn start(&mut self, mut command: &[u8]) -> Result<Vec<u8>, u32> {
        // tpmKey and bind. Salted and bound sessions are not implemented, so only the null handle is taken.
        for n in 1..=2 {
            let handle = take(&mut command).map(u32::from_be_bytes);
            if handle.ok_or(in_handle(RC_INSUFFICIENT, n))? != RH_NULL {
                return Err(in_handle(RC_VALUE, n));
            }
        }
        let size = take(&mut command).map(u16::from_be_bytes);
        let size = usize::from(size.ok_or(in_parameter(RC_INSUFFICIENT, 1))?);
        let caller = take_slice(&mut command, size).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if !(LEAST_NONCE..=DIGEST).contains(&caller.len()) {
            return Err(in_parameter(RC_SIZE, 1));
        }
        // encryptedSalt is empty when tpmKey is the null handle.
        if u16::from_be_bytes(take(&mut command).ok_or(in_parameter(RC_INSUFFICIENT, 2))?) != 0 {
            return Err(in_parameter(RC_VALUE, 2));
        }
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
        if u16::from_be_bytes(take(&mut command).ok_or(in_parameter(RC_INSUFFICIENT, 4))?)
            != ALG_NULL
        {
            return Err(in_parameter(RC_SYMMETRIC, 4));
        }
        if u16::from_be_bytes(take(&mut command).ok_or(in_parameter(RC_INSUFFICIENT, 5))?)
            != ALG_SHA256
        {
            return Err(in_parameter(RC_HASH, 5));
        }
        end(command)?;

        let nonce = nonce(caller.len())?;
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
        *session = Some(Session {
            nonce_tpm: nonce,
            policy,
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
