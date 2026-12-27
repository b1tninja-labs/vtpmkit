//! `TPM2_TestParms` and `TPM2_StirRandom`.
//!
//! Basis: Library Rev 01.59 Part 3 30.3 and 16.2; Part 2 `TPMT_PUBLIC_PARMS` (Table 199), `TPMT_SYM_DEF_OBJECT`
//! (Table 141), `TPM2B_SENSITIVE_DATA` and the response codes of the interface types.
//!
//! `TestParms` takes what `keys.rs` takes in a template and nothing else: HMAC with SHA-256 for a keyedHash key, and
//! for ECC the curve P-256 with no KDF, either with AES-128-CFB and no scheme (a storage key) or with no symmetric
//! algorithm and ECDSA or ECDH with SHA-256 or no scheme.
//!
//! The device draws its random octets from the operating system, which takes nothing from here. What `StirRandom` is
//! given is hashed into a pool that `GetRandom` mixes into its answer; nonces and keys do not pass through it.

use sha2::{Digest, Sha384};

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDH, ALG_ECDSA, ALG_KEYEDHASH, ALG_NULL, ALG_SHA256,
    ECC_NIST_P256, RC_CURVE, RC_HASH, RC_INSUFFICIENT, RC_KDF, RC_MODE, RC_SCHEME, RC_SIZE,
    RC_SYMMETRIC, RC_TYPE, RC_VALUE, in_parameter,
};
use crate::keys::{Shape, keyed_hash_scheme};
use crate::wire::{buffer, end, take};

/// The longest `inData` of `TPM2_StirRandom` (Part 3 16.2).
const MOST_STIR: usize = 128;

/// `TPM2_TestParms`.
pub(crate) fn test_parms(mut from: &[u8]) -> Result<Vec<u8>, u32> {
    let bad = |code| in_parameter(code, 1);
    let word = |from: &mut &[u8]| {
        take(from)
            .map(u16::from_be_bytes)
            .ok_or(bad(RC_INSUFFICIENT))
    };
    match word(&mut from)? {
        // No scheme is what a sealed data object names.
        ALG_KEYEDHASH => match from.strip_prefix(&ALG_NULL.to_be_bytes()) {
            Some(rest) => from = rest,
            None => keyed_hash_scheme(&mut from, Shape::Hmac, 1)?,
        },
        ALG_ECC => {
            let storage = match word(&mut from)? {
                ALG_NULL => false,
                ALG_AES => {
                    if word(&mut from)? != 128 {
                        return Err(bad(RC_VALUE));
                    }
                    if word(&mut from)? != ALG_CFB {
                        return Err(bad(RC_MODE));
                    }
                    true
                }
                _ => return Err(bad(RC_SYMMETRIC)),
            };
            match word(&mut from)? {
                ALG_NULL => {}
                ALG_ECDSA | ALG_ECDH if !storage => {
                    if word(&mut from)? != ALG_SHA256 {
                        return Err(bad(RC_HASH));
                    }
                }
                _ => return Err(bad(RC_SCHEME)),
            }
            if word(&mut from)? != ECC_NIST_P256 {
                return Err(bad(RC_CURVE));
            }
            if word(&mut from)? != ALG_NULL {
                return Err(bad(RC_KDF));
            }
        }
        _ => return Err(bad(RC_TYPE)),
    }
    end(from)?;
    Ok(Vec::new())
}

/// What `TPM2_StirRandom` has been given, as a digest; all zero until it is used.
pub(crate) struct Stirred([u8; 48]);

impl Default for Stirred {
    fn default() -> Self {
        Self([0; 48])
    }
}

/// Says nothing of the pool.
impl std::fmt::Debug for Stirred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stirred")
    }
}

impl Stirred {
    /// `TPM2_StirRandom`.
    pub(crate) fn stir(&mut self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let data = buffer(&mut parameters).ok_or(in_parameter(RC_INSUFFICIENT, 1))?;
        if data.len() > MOST_STIR {
            return Err(in_parameter(RC_SIZE, 1));
        }
        end(parameters)?;
        self.0 = Sha384::new()
            .chain_update(self.0)
            .chain_update(data)
            .finalize()
            .into();
        Ok(Vec::new())
    }

    /// The operating system's octets with the pool mixed in, which leaves them as unpredictable as they were.
    pub(crate) fn mix(&self, mut drawn: [u8; 48]) -> [u8; 48] {
        for (octet, pool) in drawn.iter_mut().zip(self.0) {
            *octet ^= pool;
        }
        drawn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_stirred_in_changes_what_comes_out() {
        let drawn = [0x5A; 48];
        let mut stirred = Stirred::default();
        assert_eq!(stirred.mix(drawn), drawn);
        stirred.stir(&[0, 1, 7]).unwrap();
        let once = stirred.mix(drawn);
        assert_ne!(once, drawn);
        // The same again is not undone, and other data gives something else.
        stirred.stir(&[0, 1, 7]).unwrap();
        assert!(stirred.mix(drawn) != once && stirred.mix(drawn) != drawn);
        let mut other = Stirred::default();
        other.stir(&[0, 1, 8]).unwrap();
        assert_ne!(other.mix(drawn), once);
    }
}
