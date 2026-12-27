//! `TPM2_LoadExternal` of a public key and `TPM2_VerifySignature` with its `TPMT_TK_VERIFIED`.
//!
//! Basis: Library Rev 01.59 Part 3 12.3 and 20.1 with their detailed actions; Part 2 `TPMA_OBJECT`, `TPMT_SIGNATURE`,
//! `TPMS_SIGNATURE_ECC` and 10.7.4 `TPMT_TK_VERIFIED`; Part 4 code `ObjectLoad`, `SchemeChecks`, `CryptValidateKeys`,
//! `CryptEccValidateSignature`, `TicketComputeVerified`, `ObjectSetLoadedAttributes` and `IsAuthValueAvailable`.
//!
//! Only the public area of an ECC P-256 signing key is taken: `sign` SET, `decrypt` CLEAR, `nameAlg` SHA-256. A private
//! part is refused, although the library allows one in the null hierarchy. Every private key this device signs with is
//! one it generated or derived itself; taking a caller's would need the sensitive area's own checks and would add a second
//! way to a signature, which nothing here needs. With another hierarchy the answer is `TPM_RC_HIERARCHY`, as the library
//! has it; with the null hierarchy it is `TPM_RC_SIZE` for `inPrivate`, the device taking none but the Empty Buffer.
//!
//! `digest` is 32 octets: a longer one, which the library would cut to the order of the curve, is `TPM_RC_SIZE`.
//!
//! An external key has no `authValue` or `authPolicy` that can be used, so no command that needs authorization takes it
//! (`TPM_RC_AUTH_UNAVAILABLE`), `TPM2_Sign` among them.
//!
//! Anyone may load a key of their own into a hierarchy and get its ticket for what that key signed: the ticket says only
//! that the key with that Name signed the digest, and `TPM2_PolicyAuthorize` asks for the Name. Its HMAC starts with `TPM_ST_VERIFIED`, so it is not the HMAC of a
//! hash-check or creation ticket under the same proof.

use hmac::{Hmac, Mac};
use p256::EncodedPoint;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use sha2::Sha256;

use super::{DECRYPT, Keys, Kind, Object, RESTRICTED, SIGN, name_of};
use crate::codes::{
    ALG_ECC, ALG_ECDSA, ALG_NULL, ALG_SHA256, ECC_NIST_P256, RC_ATTRIBUTES, RC_CURVE, RC_ECC_POINT,
    RC_HASH, RC_HIERARCHY, RC_INSUFFICIENT, RC_KDF, RC_KEY, RC_REFERENCE_H0, RC_RESERVED_BITS,
    RC_SCHEME, RC_SIGNATURE, RC_SIZE, RC_SYMMETRIC, RC_TYPE, RH_NULL, ST_VERIFIED, in_handle,
    in_parameter,
};
use crate::crypto::{DIGEST, mac};
use crate::da::Guard;
use crate::hash::hierarchy;
use crate::wire::{buffer, end, push_buffer, take};

/// The bits of `TPMA_OBJECT` that are reserved.
const RESERVED: u32 = !0x000F_0CF6;

/// What is kept of a public area that is loaded on its own.
struct External<'a> {
    key: VerifyingKey,
    policy: &'a [u8],
}

/// Reads the `TPMT_PUBLIC` of `inPublic`, parameter 2.
fn public(mut from: &[u8]) -> Result<External<'_>, u32> {
    let short = in_parameter(RC_INSUFFICIENT, 2);
    let bad = |code| in_parameter(code, 2);
    let word = |from: &mut &[u8]| take(from).map(u16::from_be_bytes).ok_or(short);
    if word(&mut from)? != ALG_ECC {
        return Err(bad(RC_TYPE));
    }
    // TPM_ALG_NULL, for an object with no Name, is not taken either.
    if word(&mut from)? != ALG_SHA256 {
        return Err(bad(RC_HASH));
    }
    let attributes = u32::from_be_bytes(take(&mut from).ok_or(short)?);
    if attributes & RESERVED != 0 {
        return Err(bad(RC_RESERVED_BITS));
    }
    let policy = buffer(&mut from).ok_or(short)?;
    if !policy.is_empty() && policy.len() != DIGEST {
        return Err(bad(RC_SIZE));
    }
    if word(&mut from)? != ALG_NULL {
        return Err(bad(RC_SYMMETRIC));
    }
    let schemed = match word(&mut from)? {
        ALG_NULL => false,
        ALG_ECDSA => {
            if word(&mut from)? != ALG_SHA256 {
                return Err(bad(RC_HASH));
            }
            true
        }
        _ => return Err(bad(RC_SCHEME)),
    };
    if word(&mut from)? != ECC_NIST_P256 {
        return Err(bad(RC_CURVE));
    }
    if word(&mut from)? != ALG_NULL {
        return Err(bad(RC_KDF));
    }
    let x = buffer(&mut from).ok_or(short)?;
    let y = buffer(&mut from).ok_or(short)?;
    if !from.is_empty() {
        return Err(bad(RC_SIZE));
    }
    if attributes & (SIGN | DECRYPT) != SIGN {
        return Err(bad(RC_ATTRIBUTES));
    }
    // A restricted signing key names its scheme (Part 4 `SchemeChecks`).
    if attributes & RESTRICTED != 0 && !schemed {
        return Err(bad(RC_SCHEME));
    }
    let (Ok(x), Ok(y)) = (<[u8; DIGEST]>::try_from(x), <[u8; DIGEST]>::try_from(y)) else {
        return Err(bad(RC_KEY));
    };
    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    let key = VerifyingKey::from_encoded_point(&point).map_err(|_| bad(RC_ECC_POINT))?;
    Ok(External { key, policy })
}

/// One of `r` and `s`: a `TPM2B_ECC_PARAMETER`, whose leading zeros may have been left out.
fn scalar(from: &mut &[u8]) -> Result<[u8; DIGEST], u32> {
    let octets = buffer(from).ok_or(in_parameter(RC_INSUFFICIENT, 2))?;
    let mut out = [0; DIGEST];
    let at = DIGEST
        .checked_sub(octets.len())
        .ok_or(in_parameter(RC_SIZE, 2))?;
    out[at..].copy_from_slice(octets);
    Ok(out)
}

/// `r` and `s`.
type Scalars = ([u8; DIGEST], [u8; DIGEST]);

/// Reads `TPMT_SIGNATURE` into `r` and `s`. Part 3 20.1 allows no null signature here.
fn signature(from: &mut &[u8]) -> Result<Scalars, u32> {
    let mut word = || {
        take(from)
            .map(u16::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, 2))
    };
    match word()? {
        // The only scheme and hash that are verified.
        ALG_ECDSA if word()? == ALG_SHA256 => Ok((scalar(from)?, scalar(from)?)),
        _ => Err(in_parameter(RC_SCHEME, 2)),
    }
}

/// The HMAC of a `TPMT_TK_VERIFIED` (Part 2 10.7.4).
fn ticket(proof: &[u8], digest: &[u8], name: &[u8]) -> Result<Hmac<Sha256>, u32> {
    mac(proof, &[&ST_VERIFIED.to_be_bytes(), digest, name])
}

impl Keys {
    /// Whether a handle names a loaded object that has no private part, and so no authorization.
    pub(crate) fn is_public_only(&self, handle: u32) -> bool {
        matches!(
            self.object(handle),
            Some(Object {
                kind: Kind::External(_),
                ..
            })
        )
    }

    /// Whether this device made `proof` as the `TPMT_TK_VERIFIED` of `hierarchy` for `digest` and the key `name`. The
    /// null hierarchy has no such ticket. The two must together be of a length that splits only one way: `digest` as
    /// long as the digest of the algorithm that `name` starts with, which the caller has checked.
    pub(crate) fn verified(
        &self,
        hierarchy: u32,
        digest: &[u8],
        name: &[u8],
        proof: &[u8],
    ) -> Result<bool, u32> {
        let Some(secret) = self.made(hierarchy) else {
            return Ok(false);
        };
        Ok(ticket(&secret, digest, name)?.verify_slice(proof).is_ok())
    }

    /// `TPM2_LoadExternal`: `inPrivate`, `inPublic` and `hierarchy`. Returns the response handle and `name`.
    pub(crate) fn load_external(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let private = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        let octets = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 2))?;
        let hierarchy = hierarchy(&mut parameters, 3)?;
        end(parameters)?;
        if !private.is_empty() {
            return Err(if hierarchy == RH_NULL {
                in_parameter(RC_SIZE, 1)
            } else {
                in_parameter(RC_HIERARCHY, 3)
            });
        }
        let External { key, policy } = public(octets)?;
        let name = name_of(&[octets]);
        let handle = self.load_into_slot(Object {
            public: octets.to_vec(),
            // An external object's Qualified Name is its Name (Part 3 12.3).
            qualified_name: name.clone(),
            name: name.clone(),
            auth: Vec::new(),
            policy: policy.to_vec(),
            secrets: super::Secrets::default(),
            user_with_auth: false,
            hierarchy,
            // It has no authorization to guess.
            guard: Guard::Exempt,
            kind: Kind::External(Box::new(key)),
        })?;
        let mut out = handle.to_be_bytes().to_vec();
        push_buffer(&mut out, &name);
        Ok(out)
    }

    /// `TPM2_VerifySignature`: a handle, `digest` and `signature`. It needs no authorization.
    pub(crate) fn verify_signature(&mut self, mut from: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut from)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        self.entity(handle)?;
        let digest = buffer(&mut from).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        // Also what keeps digest and Name apart in the ticket's HMAC.
        if digest.len() != DIGEST {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let (r, s) = signature(&mut from)?;
        end(from)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let key = match &object.kind {
            Kind::Signing { key, .. } => key.verifying_key(),
            Kind::External(key) => key.as_ref(),
            // The HMAC of an HMAC key is not verified here, and only an ECDSA signature gets this far.
            Kind::Hmac(_) => return Err(in_parameter(RC_SCHEME, 2)),
            Kind::Storage(..) | Kind::Agreement(_) | Kind::Sealed | Kind::Sequence(_) => {
                return Err(in_handle(RC_ATTRIBUTES, 1));
            }
        };
        let bad = in_parameter(RC_SIGNATURE, 2);
        // Refuses zero and what is not below the order of the curve.
        let signature = Signature::from_scalars(r, s).map_err(|_| bad)?;
        key.verify_prehash(digest, &signature).map_err(|_| bad)?;
        let (hierarchy, name) = (object.hierarchy, object.name.clone());
        let proof = if hierarchy == RH_NULL {
            Vec::new()
        } else {
            let made = ticket(&self.proof(hierarchy)?, digest, &name)?;
            made.finalize().into_bytes().to_vec()
        };
        let mut out = ST_VERIFIED.to_be_bytes().to_vec();
        out.extend_from_slice(&hierarchy.to_be_bytes());
        push_buffer(&mut out, &proof);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use sha2::Digest;

    use super::*;
    use crate::codes::{RH_ENDORSEMENT, RH_OWNER, RH_PLATFORM};
    use crate::crypto::hmac;

    /// What the HMAC of a verified ticket covers, and under which proof: a command shows only that the device agrees
    /// with itself.
    #[test]
    fn a_verified_ticket_is_the_hmac_of_tag_digest_and_name() {
        let random = SystemRandom::new();
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &random)
                .unwrap();
        let point = pair.public_key().as_ref();
        let signed = pair.sign(&random, b"message").unwrap();
        let (r, s) = signed.as_ref().split_at(32);
        let digest = Sha256::digest(b"message");

        let mut area = Vec::new();
        for word in [ALG_ECC, ALG_SHA256, 0x0004, 0x0000, 0, ALG_NULL, ALG_NULL] {
            area.extend_from_slice(&word.to_be_bytes());
        }
        area.extend_from_slice(&[0, 3, 0, 0x10]);
        push_buffer(&mut area, &point[1..33]);
        push_buffer(&mut area, &point[33..]);

        for hierarchy in [RH_OWNER, RH_PLATFORM, RH_ENDORSEMENT] {
            let mut keys = Keys::default();
            let mut load = Vec::new();
            push_buffer(&mut load, &[]);
            push_buffer(&mut load, &area);
            load.extend_from_slice(&hierarchy.to_be_bytes());
            let handle = keys.load_external(&load).unwrap()[..4].to_vec();

            let mut verify = handle;
            push_buffer(&mut verify, &digest);
            verify.extend_from_slice(&[0, 0x18, 0, 0x0B]);
            push_buffer(&mut verify, r);
            push_buffer(&mut verify, s);
            let reply = keys.verify_signature(&verify).unwrap();

            let proof = keys.proof(hierarchy).unwrap();
            let name = name_of(&[&area]);
            let expected = hmac(&proof, &[&[0x80, 0x22], &digest, &name]).unwrap();
            assert_eq!(reply[..2], [0x80, 0x22]);
            assert_eq!(reply[2..6], hierarchy.to_be_bytes());
            assert_eq!(reply[6..8], [0, 32]);
            assert_eq!(reply[8..], expected);
        }
    }
}
