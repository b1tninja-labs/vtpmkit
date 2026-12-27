//! Session-based parameter encryption: what a session's `symmetric` names, which commands have a parameter that can be
//! encrypted, and the two methods.
//!
//! Basis: Library Rev 01.59 Part 1 11.4.7.3 (XOR obfuscation), 11.4.10.2 (`KDFa`), 21.1 to 21.3; Part 2 `TPMT_SYM_DEF`
//! and `TPMA_ALGORITHM`; Part 3 5.7 and 11.1; Part 4 code `s_commandAttributes` (`DECRYPT_2`, `ENCRYPT_2`),
//! `CryptParameterEncryption` and `CryptParameterDecryption`.
//!
//! Only the data of the first parameter is encrypted, never its size. The `KDFa` takes the hash of the session, SHA-256;
//! the hash that an XOR definition names is checked and not used, as in the Part 4 code.

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_NULL, ALG_SHA256, ALG_SHA384, ALG_XOR, CC_CREATE, CC_CREATE_PRIMARY,
    CC_ECDH_KEY_GEN, CC_ECDH_Z_GEN, CC_EVENT_SEQUENCE_COMPLETE, CC_GET_RANDOM, CC_GET_TEST_RESULT,
    CC_HASH, CC_HASH_SEQUENCE_START, CC_HIERARCHY_CHANGE_AUTH, CC_HMAC, CC_HMAC_START, CC_LOAD,
    CC_LOAD_EXTERNAL, CC_NV_DEFINE_SPACE, CC_NV_EXTEND, CC_NV_READ, CC_NV_READ_PUBLIC, CC_NV_WRITE,
    CC_OBJECT_CHANGE_AUTH, CC_PCR_EVENT, CC_POLICY_AUTHORIZE, CC_POLICY_GET_DIGEST, CC_POLICY_PCR,
    CC_POLICY_SECRET, CC_READ_PUBLIC, CC_SEQUENCE_COMPLETE, CC_SEQUENCE_UPDATE, CC_SIGN,
    CC_START_AUTH_SESSION, CC_STIR_RANDOM, CC_UNSEAL, CC_VERIFY_SIGNATURE, RC_HASH,
    RC_INSUFFICIENT, RC_MODE, RC_SYMMETRIC, RC_VALUE, in_parameter,
};
use crate::crypto::{cfb, kdfa, kdfa_fill};
use crate::wire::take;

/// The encryption a session was started with.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Symmetric {
    Aes128Cfb,
    Xor,
}

impl Symmetric {
    /// Reads a `TPMT_SYM_DEF`, parameter `n`; nothing for `TPM_ALG_NULL`.
    pub(crate) fn parse(from: &mut &[u8], n: u32) -> Result<Option<Self>, u32> {
        let mut word = || {
            take(from)
                .map(u16::from_be_bytes)
                .ok_or(in_parameter(RC_INSUFFICIENT, n))
        };
        match word()? {
            ALG_NULL => Ok(None),
            ALG_XOR => match word()? {
                ALG_SHA256 | ALG_SHA384 => Ok(Some(Self::Xor)),
                _ => Err(in_parameter(RC_HASH, n)),
            },
            ALG_AES => {
                if word()? != 128 {
                    return Err(in_parameter(RC_VALUE, n));
                }
                if word()? != ALG_CFB {
                    return Err(in_parameter(RC_MODE, n));
                }
                Ok(Some(Self::Aes128Cfb))
            }
            _ => Err(in_parameter(RC_SYMMETRIC, n)),
        }
    }

    /// Encrypts or decrypts `data` in place. `value` is `sessionValue`; `newer` and `older` are the nonces in the order
    /// of the direction: the caller's then the device's for a command, the other way for a response.
    pub(crate) fn apply(
        self,
        value: &[u8],
        newer: &[u8],
        older: &[u8],
        data: &mut [u8],
        encrypt: bool,
    ) -> Result<(), u32> {
        match self {
            Self::Aes128Cfb => {
                let derived = kdfa::<32>(value, "CFB", newer, older)?;
                let (mut key, mut iv) = ([0; 16], [0; 16]);
                key.copy_from_slice(&derived[..16]);
                iv.copy_from_slice(&derived[16..]);
                cfb(key, iv, data, encrypt);
            }
            Self::Xor => {
                let mut mask = vec![0; data.len()];
                kdfa_fill(value, "XOR", newer, older, &mut mask)?;
                for (octet, mask) in data.iter_mut().zip(mask) {
                    *octet ^= mask;
                }
            }
        }
        Ok(())
    }
}

/// Whether the first parameter of a command, and of its response, is a sized buffer: what `decrypt` and `encrypt`
/// need. Of the implemented commands only; one that is not named has neither.
pub(crate) const fn sized(code: u32) -> (bool, bool) {
    match code {
        CC_CREATE_PRIMARY
        | CC_CREATE
        | CC_LOAD
        | CC_LOAD_EXTERNAL
        | CC_ECDH_Z_GEN
        | CC_HMAC
        | CC_HASH
        | CC_SEQUENCE_COMPLETE
        | CC_OBJECT_CHANGE_AUTH
        | CC_POLICY_SECRET
        | CC_START_AUTH_SESSION => (true, true),
        CC_HIERARCHY_CHANGE_AUTH
        | CC_NV_DEFINE_SPACE
        | CC_NV_WRITE
        | CC_NV_EXTEND
        | CC_PCR_EVENT
        | CC_STIR_RANDOM
        | CC_HMAC_START
        | CC_SEQUENCE_UPDATE
        | CC_EVENT_SEQUENCE_COMPLETE
        | CC_HASH_SEQUENCE_START
        | CC_SIGN
        | CC_VERIFY_SIGNATURE
        | CC_POLICY_AUTHORIZE
        | CC_POLICY_PCR => (true, false),
        CC_NV_READ | CC_NV_READ_PUBLIC | CC_READ_PUBLIC | CC_GET_RANDOM | CC_POLICY_GET_DIGEST
        | CC_UNSEAL | CC_GET_TEST_RESULT | CC_ECDH_KEY_GEN => (false, true),
        _ => (false, false),
    }
}

/// The data of the `TPM2B` that a parameter area starts with, if it holds all of it.
pub(crate) fn first(parameters: &mut [u8]) -> Option<&mut [u8]> {
    let (size, rest) = parameters.split_first_chunk_mut()?;
    rest.get_mut(..usize::from(u16::from_be_bytes(*size)))
}

#[cfg(test)]
mod tests {
    use super::sized;
    use crate::commands::COMMANDS;

    /// `DECRYPT_2` and `ENCRYPT_2` of `s_commandAttributes` for the commands of the table.
    #[test]
    fn the_sized_parameters_are_those_of_the_part_4_table() {
        const DECRYPT: &[u32] = &[
            0x129, 0x12A, 0x131, 0x136, 0x137, 0x13C, 0x13E, 0x146, 0x150, 0x151, 0x153, 0x154,
            0x155, 0x157, 0x15B, 0x15C, 0x15D, 0x167, 0x16A, 0x176, 0x177, 0x17D, 0x17F, 0x185,
            0x186,
        ];
        const ENCRYPT: &[u32] = &[
            0x131, 0x13E, 0x14E, 0x150, 0x151, 0x153, 0x154, 0x155, 0x157, 0x15E, 0x163, 0x167,
            0x169, 0x173, 0x176, 0x17B, 0x17C, 0x17D, 0x189,
        ];
        for command in COMMANDS {
            let code = command.code;
            let expected = (DECRYPT.contains(&code), ENCRYPT.contains(&code));
            assert_eq!(sized(code), expected, "{code:#x}");
        }
    }
}
