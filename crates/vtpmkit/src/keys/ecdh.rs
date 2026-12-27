//! `TPM2_ECDH_KeyGen`, `TPM2_ECDH_ZGen` and the salt of a session, on the curve P-256.
//!
//! Basis: Library Rev 01.59 Part 3 14.4 and 14.5 with their detailed actions; Part 1 C.7.2 and C.7.3; Part 2 Tables 178
//! and 179 (`TPMS_ECC_POINT`, `TPM2B_ECC_POINT`); Part 4 code `CryptEccPointMultiply` and `s_commandAttributes`.
//!
//! `ZGen` returns the whole point `[d]Q`, both coordinates of 32 octets; no KDF is run on it, which is the caller's part.
//! The cofactor of P-256 is one, so a point that is on the curve and not at infinity has the order of the curve, and its
//! product with a private key is never at infinity. A point that is not on the curve, a coordinate not below the field
//! prime among them, is `TPM_RC_ECC_POINT` and no arithmetic is done with the private key.
//!
//! `KeyGen` needs no authorization and takes any loaded ECC key, whatever its attributes, as Part 3 14.4 and Part 1
//! C.7.2 have it: only the public point is used. The ephemeral private key is random and is not kept.
//!
//! The salt of `TPM2_StartAuthSession` (Part 1 C.6.1, C.6.2 and 11.4.10.3; Part 3 11.1 with its actions; Part 4 code
//! `CryptSecretDecrypt`): `encryptedSalt` is the caller's ephemeral point, a `TPMS_ECC_POINT`, and the salt is
//! `KDFe(nameAlg of tpmKey, Z, "SECRET", x of that point, x of tpmKey, 256)`. The key needs `decrypt` and nothing else,
//! so a storage parent serves as well as a key-agreement key, whatever scheme that names (the code ignores the scheme of
//! an ECC key, though the text of 11.1 names OAEP or null). No authorization is asked and nothing of `Z` is returned.

use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};

use super::{Keys, Kind, Output};
use crate::codes::{
    RC_ATTRIBUTES, RC_ECC_POINT, RC_FAILURE, RC_HANDLE, RC_INSUFFICIENT, RC_KEY, RC_REFERENCE_H0,
    RC_SIZE, RC_VALUE, in_handle, in_parameter,
};
use crate::crypto::{DIGEST, kdfe, random};
use crate::wire::{buffer, end, push_buffer, take};

/// The coordinates of a point.
type Coordinates = ([u8; DIGEST], [u8; DIGEST]);

/// The public key at those coordinates, if they are a point of the curve.
fn on_curve((x, y): Coordinates) -> Option<PublicKey> {
    let point = EncodedPoint::from_affine_coordinates(&x.into(), &y.into(), false);
    PublicKey::from_encoded_point(&point).into()
}

/// The coordinates of a public key, which is never the point at infinity.
fn coordinates(point: &PublicKey) -> Option<Coordinates> {
    let encoded = point.to_encoded_point(false);
    Some(((*encoded.x()?).into(), (*encoded.y()?).into()))
}

/// `[scalar]point`; nothing for the point at infinity.
fn multiply(scalar: &SecretKey, point: &PublicKey) -> Option<Coordinates> {
    let product = (point.to_projective() * *scalar.to_nonzero_scalar()).to_affine();
    coordinates(&PublicKey::from_affine(product).ok()?)
}

/// Appends a `TPM2B_ECC_POINT`.
fn push_point(out: &mut Vec<u8>, (x, y): &Coordinates) {
    let mut point = Vec::new();
    push_buffer(&mut point, x);
    push_buffer(&mut point, y);
    push_buffer(out, &point);
}

/// One `TPM2B_ECC_PARAMETER` of a point, whose leading zeros may have been left out.
fn coordinate(from: &mut &[u8]) -> Option<[u8; DIGEST]> {
    padded(buffer(from)?)
}

/// A coordinate with its leading zeros, if it is not too long.
fn padded(octets: &[u8]) -> Option<[u8; DIGEST]> {
    let mut out = [0; DIGEST];
    let at = DIGEST.checked_sub(octets.len())?;
    out.get_mut(at..)?.copy_from_slice(octets);
    Some(out)
}

/// A `TPM2B_ECC_POINT` as parameter 1. Its size has to be that of the two coordinates in it (Part 2 Table 179).
fn point(from: &mut &[u8]) -> Result<Coordinates, u32> {
    let mut area = buffer(from).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
    let size = in_parameter(RC_SIZE, 1);
    let x = coordinate(&mut area).ok_or(size)?;
    let y = coordinate(&mut area).ok_or(size)?;
    if area.is_empty() {
        Ok((x, y))
    } else {
        Err(size)
    }
}

/// The public point of an ECC key's `TPMT_PUBLIC`, which ends with its two coordinates of 32 octets.
fn public_point(public: &[u8]) -> Option<PublicKey> {
    let mut tail = public.get(public.len().checked_sub(2 * (2 + DIGEST))?..)?;
    on_curve((coordinate(&mut tail)?, coordinate(&mut tail)?))
}

/// A fresh private key.
fn ephemeral() -> Result<SecretKey, u32> {
    loop {
        // Fails only for zero or a value not below the order of the curve.
        if let Ok(key) = SecretKey::from_slice(&random::<DIGEST>()?) {
            return Ok(key);
        }
    }
}

impl Keys {
    /// `TPM2_ECDH_ZGen` (Part 3 14.5): `inPoint`. Returns `outPoint`. The handle has been authorized.
    pub(crate) fn ecdh_z_gen(&self, handle: u32, mut parameters: &[u8]) -> Result<Output, u32> {
        let wanted = point(&mut parameters)?;
        end(parameters)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let key = match &object.kind {
            Kind::Agreement(key) => key,
            // Restricted, or without `decrypt`.
            Kind::Storage(..) | Kind::Signing { .. } => return Err(in_handle(RC_ATTRIBUTES, 1)),
            // Not an ECC key.
            _ => return Err(in_handle(RC_KEY, 1)),
        };
        let theirs = on_curve(wanted).ok_or(in_parameter(RC_ECC_POINT, 1))?;
        let mut out = Vec::new();
        push_point(&mut out, &multiply(key, &theirs).ok_or(RC_FAILURE)?);
        Ok(Output {
            handle: None,
            parameters: out,
        })
    }

    /// `TPM2_ECDH_KeyGen` (Part 3 14.4): a handle and no parameters. Returns `zPoint` and `pubPoint`.
    pub(crate) fn ecdh_key_gen(&self, mut from: &[u8]) -> Result<Vec<u8>, u32> {
        let handle = take(&mut from)
            .map(u32::from_be_bytes)
            .ok_or(in_handle(RC_INSUFFICIENT, 1))?;
        self.entity(handle)?;
        end(from)?;
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        let ecc = matches!(
            object.kind,
            Kind::Storage(..) | Kind::Signing { .. } | Kind::Agreement(_) | Kind::External(_)
        );
        let theirs = ecc.then(|| public_point(&object.public)).flatten();
        let theirs = theirs.ok_or(in_handle(RC_KEY, 1))?;
        let ours = ephemeral()?;
        let mut out = Vec::new();
        push_point(&mut out, &multiply(&ours, &theirs).ok_or(RC_FAILURE)?);
        push_point(
            &mut out,
            &coordinates(&ours.public_key()).ok_or(RC_FAILURE)?,
        );
        Ok(out)
    }

    /// The salt that `encrypted`, the `encryptedSalt` of `TPM2_StartAuthSession`, holds for `tpmKey`, which `handle`
    /// names. The checks are in the order of the Part 3 11.1 actions.
    pub(crate) fn salt(&self, handle: u32, encrypted: &[u8]) -> Result<[u8; DIGEST], u32> {
        let object = self.object(handle).ok_or(RC_REFERENCE_H0)?;
        // Every way that the salt is not to be had from the point is said alike.
        let bad = in_parameter(RC_VALUE, 2);
        let key = match &object.kind {
            // Not an asymmetric key.
            Kind::Hmac(_) | Kind::Sealed | Kind::Sequence(_) => {
                return Err(in_handle(RC_KEY, 1));
            }
            _ if encrypted.is_empty() => return Err(bad),
            // Only the public part is loaded.
            Kind::External(_) => return Err(in_handle(RC_HANDLE, 1)),
            Kind::Signing { .. } => return Err(in_handle(RC_ATTRIBUTES, 1)),
            Kind::Storage(_, key) | Kind::Agreement(key) => key,
        };
        let mut from = encrypted;
        let x = buffer(&mut from).ok_or(bad)?;
        let y = buffer(&mut from).ok_or(bad)?;
        if !from.is_empty() {
            return Err(bad);
        }
        let theirs = padded(x).zip(padded(y)).and_then(on_curve).ok_or(bad)?;
        let (z, _) = multiply(key, &theirs).ok_or(RC_FAILURE)?;
        let (ours, _) = coordinates(&key.public_key()).ok_or(RC_FAILURE)?;
        // PartyUInfo is the octets as they were sent (Part 4 code), PartyVInfo those of the public area.
        Ok(kdfe(&z, &[b"SECRET\0", x, &ours]))
    }
}

/// RFC 5903 8.1: the initiator's private key, the responder's public key and the point they share.
const PRIVATE: &str = "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433";
const PEER: [&str; 2] = [
    "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
    "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
];
const SHARED: [&str; 2] = [
    "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE",
    "522BDE0AF0D8585B8DEF9C183B5AE38F50235206A8674ECB5D98EDB20EB153A2",
];

/// 32 octets from hexadecimal; zeros for what is not.
fn octets(hex: &str) -> [u8; DIGEST] {
    std::array::from_fn(|i| {
        let pair = hex.get(2 * i..2 * i + 2);
        pair.and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .unwrap_or_default()
    })
}

/// The self test of ECDH: the multiplication that the commands do gives the published point, and a point off the curve
/// is refused.
pub(crate) fn known_answer() -> bool {
    let Ok(private) = SecretKey::from_slice(&octets(PRIVATE)) else {
        return false;
    };
    let (x, mut y) = (octets(PEER[0]), octets(PEER[1]));
    let Some(peer) = on_curve((x, y)) else {
        return false;
    };
    let shared = (octets(SHARED[0]), octets(SHARED[1]));
    y[31] ^= 1;
    multiply(&private, &peer) == Some(shared) && on_curve((x, y)).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codes::RH_OWNER;

    /// A caller cannot supply a private key, so the published one is put into a slot here and the command is run on it.
    #[test]
    fn z_gen_gives_the_shared_point_of_rfc_5903() {
        let mut keys = Keys::default();
        let handle = keys.agreement_key(octets(PRIVATE), RH_OWNER);
        let mut parameters = Vec::new();
        push_point(&mut parameters, &(octets(PEER[0]), octets(PEER[1])));
        let out = keys.ecdh_z_gen(handle, &parameters).map(|o| o.parameters);
        let mut expected = Vec::new();
        push_point(&mut expected, &(octets(SHARED[0]), octets(SHARED[1])));
        assert_eq!(out, Ok(expected));
    }
}
