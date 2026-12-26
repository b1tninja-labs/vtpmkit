//! Authorization: the password session, and HMAC and policy sessions that are unbound and unsalted.
//!
//! Basis: Library Rev 01.59 Part 1 18.7 and 18.8 (`cpHash`, `rpHash`), 19.6 (nonces, the HMAC, its omission with an empty
//! key, termination), Part 3 5.5, 5.6, 11.1 (`TPM2_StartAuthSession`) and 28.4 (`TPM2_FlushContext`).
//!
//! An unbound, unsalted session has an empty `sessionKey`, so the HMAC key is the entity's `authValue`. For a PCR, the
//! owner hierarchy or a key made with no password that is empty too: the HMAC then ties an authorization to its command,
//! parameters and nonces, proves knowledge of no secret, and may be left out (19.6.15).
//!
//! Policy sessions (Part 1 19.7, Part 3 23.17 and 23.19): the only assertion is `TPM2_PolicyAuthValue`, which puts the
//! `authValue` into the HMAC key; without it the key is empty. A policy session authorizes only an entity that has a
//! policy (here a signing key) whose `authPolicy` equals the session's digest, and after a use that keeps it loaded it
//! is as new. A trial session authorizes nothing. No assertion sets a time, `cpHash`, command code, locality or PCR
//! counter, so none of them is checked.

use hmac::Mac;

use crate::codes::{
    ALG_NULL, ALG_SHA256, CC_POLICY_AUTH_VALUE, HMAC_SESSION_FIRST, HT_POLICY_SESSION, HT_SESSIONS,
    POLICY_SESSION_FIRST, RC_ATTRIBUTES, RC_AUTH_UNAVAILABLE, RC_AUTHSIZE, RC_BAD_AUTH, RC_FAILURE,
    RC_HANDLE, RC_HASH, RC_INSUFFICIENT, RC_NONCE, RC_POLICY_FAIL, RC_REFERENCE_H0,
    RC_REFERENCE_S0, RC_RESERVED_BITS, RC_SESSION_HANDLES, RC_SIZE, RC_SYMMETRIC, RC_VALUE,
    RH_NULL, RS_PW, SE_HMAC, SE_POLICY, SE_TRIAL, in_handle, in_parameter, in_session,
};
use crate::crypto::{DIGEST, hash, hmac, mac, random};
use crate::keys::{Entity, trimmed};
use crate::wire::{end, push_buffer, take, take_slice};

/// Sessions that can be loaded at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_LOADED_MIN`).
const SLOTS: usize = 3;
/// The least `nonceCaller` that `TPM2_StartAuthSession` takes (Part 3 11.1).
const LEAST_NONCE: usize = 16;
const CONTINUE: u8 = 0x01;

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
struct Policy {
    trial: bool,
    digest: [u8; DIGEST],
    /// `isAuthValueNeeded`, set by `TPM2_PolicyAuthValue`.
    auth_value: bool,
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

/// The authorization area of a command with one handle to authorize: `authorizationSize` and exactly one block.
/// Audit and encryption sessions are not implemented.
fn block<'a>(from: &mut &'a [u8]) -> Result<Block<'a>, u32> {
    let size = take(from).map(u32::from_be_bytes).ok_or(RC_AUTHSIZE)?;
    // At least a handle, an empty nonce, the attributes and an empty value (Part 3 5.5).
    let mut area = usize::try_from(size)
        .ok()
        .filter(|n| *n >= 9)
        .and_then(|n| take_slice(from, n))
        .ok_or(RC_AUTHSIZE)?;
    let block = Block {
        handle: u32::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
        nonce: sized(&mut area)?,
        attributes: u8::from_be_bytes(take(&mut area).ok_or(RC_AUTHSIZE)?),
        hmac: sized(&mut area)?,
    };
    if area.is_empty() {
        Ok(block)
    } else {
        Err(RC_AUTHSIZE)
    }
}

impl Sessions {
    /// Checks the authorization of a command on `entity`; `from` is left at the parameters.
    pub(crate) fn authorize(
        &self,
        from: &mut &[u8],
        code: u32,
        entity: &Entity,
    ) -> Result<Authorization, u32> {
        let block = block(from)?;
        // Bits 3 and 4 are reserved (Part 2 `TPMA_SESSION`).
        if block.attributes & 0x18 != 0 {
            return Err(in_session(RC_RESERVED_BITS, 1));
        }
        // continueSession is the only attribute implemented; a password allows no other.
        let allowed = block.attributes & !CONTINUE == 0;
        // With userWithAuth CLEAR the authValue alone authorizes nothing (Part 3 5.6).
        let without_policy = || {
            if entity.user_with_auth {
                Ok(entity.auth.as_slice())
            } else {
                Err(in_session(RC_POLICY_FAIL, 1))
            }
        };

        if block.handle == RS_PW {
            if !block.nonce.is_empty() {
                return Err(in_session(RC_NONCE, 1));
            }
            if !allowed {
                return Err(in_session(RC_ATTRIBUTES, 1));
            }
            // Trailing zeros are not part of an authValue.
            if without_policy()? != trimmed(block.hmac) {
                return Err(in_session(RC_BAD_AUTH, 1));
            }
            return Ok(Authorization::Password);
        }

        let kind = block.handle.to_be_bytes()[0];
        if !HT_SESSIONS.contains(&kind) {
            return Err(in_session(RC_HANDLE, 1));
        }
        let (slot, session) = self.loaded(block.handle).ok_or(RC_REFERENCE_S0)?;
        // The handle's type has to be the session's (Part 3 5.5).
        if (kind == HT_POLICY_SESSION) != session.policy.is_some() {
            return Err(in_session(RC_HANDLE, 1));
        }
        // A trial session computes a digest and authorizes nothing (Part 3 11.1).
        if session.policy.is_some_and(|p| p.trial) || !allowed {
            return Err(in_session(RC_ATTRIBUTES, 1));
        }
        let nonce_tpm = session.nonce_tpm.as_slice();
        if block.nonce.len() > nonce_tpm.len() {
            return Err(in_session(RC_NONCE, 1));
        }
        let key = match session.policy {
            None => without_policy()?,
            Some(policy) => {
                let wanted = entity.policy.as_deref().ok_or(RC_AUTH_UNAVAILABLE)?;
                // An empty authPolicy is no digest's equal.
                if wanted != policy.digest {
                    return Err(in_session(RC_POLICY_FAIL, 1));
                }
                if policy.auth_value {
                    entity.auth.as_slice()
                } else {
                    &[]
                }
            }
        };
        // An empty HMAC stands for the right one only when the key would be empty.
        let with_hmac = !block.hmac.is_empty() || !key.is_empty();
        if with_hmac {
            // cpHash, then nonceNewer, nonceOlder and the attributes.
            let cp = hash(&[&code.to_be_bytes(), &entity.name, from]);
            mac(key, &[&cp, block.nonce, nonce_tpm, &[block.attributes]])?
                .verify_slice(block.hmac)
                .map_err(|_| in_session(RC_BAD_AUTH, 1))?;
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
                    *policy = Policy {
                        trial: policy.trial,
                        ..Policy::default()
                    };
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

    /// The policy or trial session that is the one handle of a policy command, which has no parameters.
    fn policy(&mut self, mut command: &[u8]) -> Result<&mut Policy, u32> {
        let handle = take(&mut command).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        if handle.to_be_bytes()[0] != HT_POLICY_SESSION {
            return Err(in_handle(RC_VALUE, 1));
        }
        let (slot, _) = self.loaded(handle).ok_or(RC_REFERENCE_H0)?;
        let session = self.slots.get_mut(slot).and_then(Option::as_mut);
        let policy = session.and_then(|session| session.policy.as_mut());
        // An HMAC session under a policy session's handle.
        let policy = policy.ok_or(in_handle(RC_HANDLE, 1))?;
        end(command)?;
        Ok(policy)
    }

    /// `TPM2_PolicyAuthValue` (Part 3 23.17).
    pub(crate) fn policy_auth_value(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy(command)?;
        policy.digest = hash(&[&policy.digest, &CC_POLICY_AUTH_VALUE.to_be_bytes()]);
        policy.auth_value = true;
        Ok(Vec::new())
    }

    /// `TPM2_PolicyGetDigest` (Part 3 23.19).
    pub(crate) fn policy_get_digest(&mut self, command: &[u8]) -> Result<Vec<u8>, u32> {
        let policy = self.policy(command)?;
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
