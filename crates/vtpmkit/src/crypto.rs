//! The primitives: random octets, SHA-256, its HMAC, `KDFa`, `KDFe` and CFB over AES-128.
//!
//! Basis: Library Rev 01.59 Part 1 11.4.10.2 (`KDFa`: counter, label with its terminating zero, `contextU`, `contextV`,
//! the number of bits), 11.4.10.3 (`KDFe`) and 22.4 (CFB). `tests/crypto.rs` compares `KDFa` and CFB with `tpmkit`'s.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::codes::RC_FAILURE;

/// Octets in a SHA-256 digest.
pub(crate) const DIGEST: usize = 32;

pub(crate) fn random<const N: usize>() -> Result<[u8; N], u32> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|_| RC_FAILURE)?;
    Ok(out)
}

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; DIGEST] {
    parts
        .iter()
        .fold(Sha256::new(), Digest::chain_update)
        .finalize()
        .into()
}

/// An HMAC-SHA256 that has taken in `parts`.
pub(crate) fn mac(key: &[u8], parts: &[&[u8]]) -> Result<Hmac<Sha256>, u32> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| RC_FAILURE)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
}

pub(crate) fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; DIGEST], u32> {
    Ok(mac(key, parts)?.finalize().into_bytes().into())
}

/// `KDFa` with SHA-256 for `N` octets. `label` is given without its zero.
pub(crate) fn kdfa<const N: usize>(
    key: &[u8],
    label: &str,
    u: &[u8],
    v: &[u8],
) -> Result<[u8; N], u32> {
    let mut out = [0; N];
    kdfa_fill(key, label, u, v, &mut out)?;
    Ok(out)
}

/// `KDFa` for as many octets as `out` holds. Every block names the whole number of bits.
pub(crate) fn kdfa_fill(
    key: &[u8],
    label: &str,
    u: &[u8],
    v: &[u8],
    out: &mut [u8],
) -> Result<(), u32> {
    let bits = u32::try_from(out.len() * 8).map_err(|_| RC_FAILURE)?;
    for (counter, chunk) in (1u32..).zip(out.chunks_mut(DIGEST)) {
        let block = hmac(
            key,
            &[
                &counter.to_be_bytes(),
                label.as_bytes(),
                &[0],
                u,
                v,
                &bits.to_be_bytes(),
            ],
        )?;
        chunk.copy_from_slice(block.get(..chunk.len()).ok_or(RC_FAILURE)?);
    }
    Ok(())
}

/// One digest of `KDFe` with SHA-256: the counter, which is one, `Z` and then `OtherInfo`, whose parts are `Use` with its
/// terminating zero, `PartyUInfo` and `PartyVInfo` without their sizes.
pub(crate) fn kdfe(z: &[u8], other_info: &[&[u8]]) -> [u8; DIGEST] {
    let first = Sha256::new()
        .chain_update(1u32.to_be_bytes())
        .chain_update(z);
    let all = other_info.iter().fold(first, Digest::chain_update);
    all.finalize().into()
}

/// CFB with a 128-bit segment, in place.
pub(crate) fn cfb(key: [u8; 16], iv: [u8; 16], data: &mut [u8], encrypt: bool) {
    let cipher = Aes128::new(&key.into());
    let mut feedback = iv;
    for chunk in data.chunks_mut(16) {
        let mut stream = feedback.into();
        cipher.encrypt_block(&mut stream);
        for ((octet, key), next) in chunk.iter_mut().zip(stream).zip(feedback.iter_mut()) {
            // The ciphertext octet is what feeds back, in either direction.
            let before = *octet;
            *octet ^= key;
            *next = if encrypt { *octet } else { before };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::kdfe;

    /// RFC 7518 Appendix C: the Concat KDF of SP 800-56A, whose inner loop `KDFe` is. Its `OtherInfo` is made otherwise
    /// than the TPM's, so it is given whole.
    #[test]
    fn kdfe_gives_the_derived_key_of_rfc_7518() {
        let z = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
            110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        let other_info: [&[u8]; 4] = [
            b"\0\0\0\x07A128GCM",
            b"\0\0\0\x05Alice",
            b"\0\0\0\x03Bob",
            &[0, 0, 0, 128],
        ];
        let derived = [
            86, 170, 141, 234, 248, 35, 109, 32, 92, 34, 40, 205, 113, 167, 16, 26,
        ];
        assert_eq!(kdfe(&z, &other_info)[..16], derived);
    }
}
