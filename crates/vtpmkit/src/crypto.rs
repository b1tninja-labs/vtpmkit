//! The primitives: random octets, SHA-256, its HMAC, `KDFa` and CFB over AES-128.
//!
//! Basis: Library Rev 01.59 Part 1 11.4.10.2 (`KDFa`: counter, label with its terminating zero, `contextU`, `contextV`,
//! the number of bits) and 22.4 (CFB). The unit tests compare the two constructions with `tpmkit`'s.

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

/// `KDFa` with SHA-256 for one block or less: `N` is at most the digest size. `label` is given without its zero.
pub(crate) fn kdfa<const N: usize>(
    key: &[u8],
    label: &str,
    u: &[u8],
    v: &[u8],
) -> Result<[u8; N], u32> {
    let bits = u32::try_from(N * 8).map_err(|_| RC_FAILURE)?;
    let block = hmac(
        key,
        &[
            &1u32.to_be_bytes(),
            label.as_bytes(),
            &[0],
            u,
            v,
            &bits.to_be_bytes(),
        ],
    )?;
    block.first_chunk().copied().ok_or(RC_FAILURE)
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
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit};
    use tpmkit::constants::Alg;
    use tpmkit::crypto::{AES_BLOCK_SIZE, Crypto, CryptoError, cfb128_decrypt, cfb128_encrypt};

    /// `tpmkit`'s constructions over the same hash and cipher: the constructions are what is compared.
    struct Backend;

    impl Crypto for Backend {
        fn digest_size(&self, _: Alg) -> Result<usize, CryptoError> {
            Ok(super::DIGEST)
        }

        fn hash(&self, _: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
            out.copy_from_slice(&super::hash(parts));
            Ok(())
        }

        fn hmac(
            &self,
            _: Alg,
            key: &[u8],
            parts: &[&[u8]],
            out: &mut [u8],
        ) -> Result<(), CryptoError> {
            out.copy_from_slice(&super::hmac(key, parts).map_err(|_| CryptoError::Backend)?);
            Ok(())
        }

        fn aes_encrypt_block(
            &self,
            key: &[u8],
            block: &mut [u8; AES_BLOCK_SIZE],
        ) -> Result<(), CryptoError> {
            let cipher = Aes128::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;
            cipher.encrypt_block(block.into());
            Ok(())
        }

        fn random(&mut self, _: &mut [u8]) -> Result<(), CryptoError> {
            Err(CryptoError::RandomFailed)
        }
    }

    #[test]
    fn kdfa_agrees_with_tpmkit() {
        let mut theirs = [0; 16];
        tpmkit::crypto::kdfa(
            &Backend,
            Alg::SHA256,
            b"seed",
            b"STORAGE",
            b"u",
            b"v",
            128,
            &mut theirs,
        )
        .unwrap();
        assert_eq!(
            super::kdfa::<16>(b"seed", "STORAGE", b"u", b"v").unwrap(),
            theirs
        );
    }

    #[test]
    fn cfb_agrees_with_tpmkit_both_ways() {
        let (key, iv) = ([1; 16], [2; 16]);
        let plain: Vec<u8> = (0..50).collect();
        let mut ours = plain.clone();
        super::cfb(key, iv, &mut ours, true);
        let mut theirs = plain.clone();
        cfb128_encrypt(&Backend, &key, &iv, &mut theirs).unwrap();
        assert_eq!(ours, theirs);
        super::cfb(key, iv, &mut ours, false);
        cfb128_decrypt(&Backend, &key, &iv, &mut theirs).unwrap();
        assert_eq!((ours, theirs), (plain.clone(), plain));
    }
}
