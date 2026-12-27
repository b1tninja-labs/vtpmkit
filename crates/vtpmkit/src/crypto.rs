//! The primitives: random octets, SHA-256, its HMAC, `KDFa` and CFB over AES-128.
//!
//! Basis: Library Rev 01.59 Part 1 11.4.10.2 (`KDFa`: counter, label with its terminating zero, `contextU`, `contextV`,
//! the number of bits) and 22.4 (CFB). `tests/crypto.rs` compares the two constructions with `tpmkit`'s.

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
