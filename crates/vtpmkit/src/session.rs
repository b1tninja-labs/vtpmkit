//! Authorization: the password session, and HMAC sessions that are unbound and unsalted.
//!
//! Basis: Library Rev 01.59 Part 1 18.7 and 18.8 (`cpHash`, `rpHash`), 19.6 (nonces, the HMAC, its omission with an empty
//! key, termination), Part 3 5.5, 5.6, 11.1 (`TPM2_StartAuthSession`) and 28.4 (`TPM2_FlushContext`).
//!
//! Every entity this device authorizes is a PCR, whose `authValue` is empty (PTP 1.05 4.6), and an unbound, unsalted
//! session has an empty `sessionKey`. The HMAC key is therefore empty: the HMAC ties an authorization to its command,
//! parameters and nonces, and proves knowledge of no secret.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::codes::{
    ALG_NULL, ALG_SHA256, HMAC_SESSION_FIRST, HT_SESSIONS, RC_ATTRIBUTES, RC_AUTHSIZE, RC_BAD_AUTH,
    RC_FAILURE, RC_HANDLE, RC_HASH, RC_INSUFFICIENT, RC_NONCE, RC_REFERENCE_S0, RC_SESSION_HANDLES,
    RC_SIZE, RC_SYMMETRIC, RC_VALUE, RH_NULL, RS_PW, SE_HMAC, in_handle, in_parameter, in_session,
};
use crate::wire::{end, take, take_slice};

/// Sessions that can be loaded at once: the profile's minimum (PTP 1.05 4.1, `TPM_PT_HR_LOADED_MIN`).
const SLOTS: usize = 3;
const DIGEST: usize = 32;
/// The least `nonceCaller` that `TPM2_StartAuthSession` takes (Part 3 11.1).
const LEAST_NONCE: usize = 16;
const CONTINUE: u8 = 0x01;

#[derive(Debug, Default)]
pub(crate) struct Sessions {
    /// The `nonceTPM` of each loaded session; its length is the session's nonce size.
    slots: [Option<Vec<u8>>; SLOTS],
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
    },
}

/// The fields of one session block in a command.
struct Block<'a> {
    handle: u32,
    nonce: &'a [u8],
    attributes: u8,
    hmac: &'a [u8],
}

fn random(n: usize) -> Result<Vec<u8>, u32> {
    let mut out = vec![0; n];
    getrandom::fill(&mut out).map_err(|_| RC_FAILURE)?;
    Ok(out)
}

fn hash(parts: &[&[u8]]) -> [u8; DIGEST] {
    parts
        .iter()
        .fold(Sha256::new(), Digest::chain_update)
        .finalize()
        .into()
}

/// HMAC-SHA256 under the empty key.
fn mac(parts: &[&[u8]]) -> Result<Hmac<Sha256>, u32> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&[]).map_err(|_| RC_FAILURE)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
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
    /// Checks the authorization of a command on one entity named `name`; `from` is left at the parameters.
    pub(crate) fn authorize(
        &self,
        from: &mut &[u8],
        code: u32,
        name: &[u8],
    ) -> Result<Authorization, u32> {
        let block = block(from)?;
        // continueSession is the only attribute implemented; a password allows no other.
        let allowed = block.attributes & !CONTINUE == 0;

        if block.handle == RS_PW {
            if !block.nonce.is_empty() {
                return Err(in_session(RC_NONCE, 1));
            }
            if !allowed {
                return Err(in_session(RC_ATTRIBUTES, 1));
            }
            // Trailing zeros are not part of an authValue.
            if block.hmac.iter().any(|b| *b != 0) {
                return Err(in_session(RC_BAD_AUTH, 1));
            }
            return Ok(Authorization::Password);
        }

        if !HT_SESSIONS.contains(&block.handle.to_be_bytes()[0]) {
            return Err(in_session(RC_HANDLE, 1));
        }
        let (slot, nonce_tpm) = self.loaded(block.handle).ok_or(RC_REFERENCE_S0)?;
        if !allowed {
            return Err(in_session(RC_ATTRIBUTES, 1));
        }
        if block.nonce.len() > nonce_tpm.len() {
            return Err(in_session(RC_NONCE, 1));
        }
        let with_hmac = !block.hmac.is_empty();
        if with_hmac {
            // cpHash, then nonceNewer, nonceOlder and the attributes.
            let cp = hash(&[&code.to_be_bytes(), name, from]);
            mac(&[&cp, block.nonce, nonce_tpm, &[block.attributes]])?
                .verify_slice(block.hmac)
                .map_err(|_| in_session(RC_BAD_AUTH, 1))?;
        }
        Ok(Authorization::Hmac {
            slot,
            nonce_caller: block.nonce.to_vec(),
            next_nonce: random(nonce_tpm.len())?,
            attributes: block.attributes,
            with_hmac,
        })
    }

    /// The session block of a successful response with no parameters, and the session's new state.
    pub(crate) fn acknowledge(
        &mut self,
        authorization: Authorization,
        code: u32,
    ) -> Result<Vec<u8>, u32> {
        let Authorization::Hmac {
            slot,
            nonce_caller,
            next_nonce,
            attributes,
            with_hmac,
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
            let rp = hash(&[&0u32.to_be_bytes(), &code.to_be_bytes()]);
            let tag = mac(&[&rp, &next_nonce, &nonce_caller, &[attributes]])?
                .finalize()
                .into_bytes();
            out.extend_from_slice(&32u16.to_be_bytes());
            out.extend_from_slice(&tag);
        } else {
            out.extend_from_slice(&0u16.to_be_bytes());
        }
        if let Some(session) = self.slots.get_mut(slot) {
            *session = (attributes & CONTINUE != 0).then_some(next_nonce);
        }
        Ok(out)
    }

    /// The slot and `nonceTPM` of a loaded HMAC session.
    fn loaded(&self, handle: u32) -> Option<(usize, &[u8])> {
        let slot = usize::try_from(handle.checked_sub(HMAC_SESSION_FIRST)?).ok()?;
        self.slots.get(slot)?.as_deref().map(|nonce| (slot, nonce))
    }

    /// `TPM2_StartAuthSession` for an unbound, unsalted HMAC session with SHA-256 and no parameter encryption. Returns
    /// the response's handle and `nonceTPM`.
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
        if kind != SE_HMAC {
            return Err(in_parameter(RC_VALUE, 3));
        }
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

        let nonce = random(caller.len())?;
        let (slot, session) = (HMAC_SESSION_FIRST..)
            .zip(self.slots.iter_mut())
            .find(|(_, session)| session.is_none())
            .ok_or(RC_SESSION_HANDLES)?;
        let mut out = slot.to_be_bytes().to_vec();
        out.extend_from_slice(
            &u16::try_from(nonce.len())
                .map_err(|_| RC_FAILURE)?
                .to_be_bytes(),
        );
        out.extend_from_slice(&nonce);
        *session = Some(nonce);
        Ok(out)
    }

    /// `TPM2_FlushContext` of a session. There are no objects to flush.
    pub(crate) fn flush(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut parameters).map(u32::from_be_bytes);
        let handle = handle.ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        end(parameters)?;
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
        Ok(Vec::new())
    }
}
