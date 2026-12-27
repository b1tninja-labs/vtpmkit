//! The device's `KDFa` and CFB against `tpmkit`'s. They are private, so the source file is compiled in here; it is not a
//! unit test because the published package cannot depend on `tpmkit`.

/// What `crypto.rs` takes from the rest of the crate.
mod codes {
    pub(crate) const RC_FAILURE: u32 = 0x101;
}

#[allow(dead_code)]
#[path = "../src/crypto.rs"]
mod crypto;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use tpmkit::constants::Alg;
use tpmkit::crypto::{AES_BLOCK_SIZE, Crypto, CryptoError, cfb128_decrypt, cfb128_encrypt};

/// `tpmkit`'s constructions over the same hash and cipher: the constructions are what is compared.
struct Backend;

impl Crypto for Backend {
    fn digest_size(&self, _: Alg) -> Result<usize, CryptoError> {
        Ok(crypto::DIGEST)
    }

    fn hash(&self, _: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        out.copy_from_slice(&crypto::hash(parts));
        Ok(())
    }

    fn hmac(&self, _: Alg, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        out.copy_from_slice(&crypto::hmac(key, parts).map_err(|_| CryptoError::Backend)?);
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
        crypto::kdfa::<16>(b"seed", "STORAGE", b"u", b"v").unwrap(),
        theirs
    );
}

#[test]
fn cfb_agrees_with_tpmkit_both_ways() {
    let (key, iv) = ([1; 16], [2; 16]);
    let plain: Vec<u8> = (0..50).collect();
    let mut ours = plain.clone();
    crypto::cfb(key, iv, &mut ours, true);
    let mut theirs = plain.clone();
    cfb128_encrypt(&Backend, &key, &iv, &mut theirs).unwrap();
    assert_eq!(ours, theirs);
    crypto::cfb(key, iv, &mut ours, false);
    cfb128_decrypt(&Backend, &key, &iv, &mut theirs).unwrap();
    assert_eq!((ours, theirs), (plain.clone(), plain));
}

#[test]
fn kdfa_of_several_blocks_agrees_with_tpmkit() {
    for length in [33, 64, 100] {
        let mut theirs = vec![0; length];
        let bits = u32::try_from(length * 8).unwrap();
        tpmkit::crypto::kdfa(
            &Backend,
            Alg::SHA256,
            b"seed",
            b"XOR",
            b"u",
            b"v",
            bits,
            &mut theirs,
        )
        .unwrap();
        let mut ours = vec![0; length];
        crypto::kdfa_fill(b"seed", "XOR", b"u", b"v", &mut ours).unwrap();
        assert_eq!(ours, theirs, "{length}");
    }
}
