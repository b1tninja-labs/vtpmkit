//! The PCRs: one SHA-256 bank of 24, `TPM2_PCR_Read` and `TPM2_PCR_Extend`.
//!
//! Basis: Library Rev 01.59 Part 3 22.1, 22.2 and 22.4, and Part 2 Tables 45, 79, 93, 109, 110 and 111; the count, reset
//! values, extendable and uncounted PCRs are those of PC Client PTP 1.05 4.6 and Tables 6 and 7, taken at locality 0.

use sha2::{Digest, Sha256};

use crate::codes::{
    ALG_SHA256, RC_HASH, RC_INSUFFICIENT, RC_LOCALITY, RC_SIZE, RC_VALUE, in_parameter,
};
use crate::wire::{end, length, take, take_slice};

/// PCRs in the bank.
pub(crate) const COUNT: u32 = 24;
/// Octets of a PCR selection: one bit for each of the 24.
const SELECT: usize = 3;
/// Most digests a `TPML_DIGEST` holds, so most PCRs one read returns (Part 2 Table 109).
const MOST_READ: usize = 8;

type Value = [u8; 32];

#[derive(Debug)]
pub(crate) struct Pcrs {
    values: [Value; COUNT as usize],
    update_counter: u32,
}

impl Default for Pcrs {
    /// The values after `TPM2_Startup(CLEAR)` with no H-CRTM, at locality 0 (PTP 1.05 Table 7).
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|i| {
                if (17..=22).contains(&i) {
                    [0xFF; 32]
                } else {
                    [0; 32]
                }
            }),
            update_counter: 0,
        }
    }
}

impl Pcrs {
    /// `TPM2_PCR_Extend` on an authorized handle already known to be a PCR or `TPM_RH_NULL` (`None`).
    pub(crate) fn extend(&mut self, pcr: Option<u32>, mut parameters: &[u8]) -> Result<(), u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = u32::from_be_bytes(take(&mut parameters).ok_or(short)?);
        // One bank, so at most one digest.
        if count > 1 {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let mut digest = None;
        if count == 1 {
            if u16::from_be_bytes(take(&mut parameters).ok_or(short)?) != ALG_SHA256 {
                return Err(in_parameter(RC_HASH, 1));
            }
            digest = Some(take::<32>(&mut parameters).ok_or(short)?);
        }
        end(parameters)?;

        let Some(index) = pcr else { return Ok(()) };
        // PTP 1.05 Table 6: not extendable from locality 0.
        if (17..=22).contains(&index) {
            return Err(RC_LOCALITY);
        }
        let (Some(digest), Some(value)) = (digest, self.values.get_mut(index as usize)) else {
            return Ok(());
        };
        *value = Sha256::new()
            .chain_update(*value)
            .chain_update(digest)
            .finalize()
            .into();
        // PTP 1.05 Table 6, TPM_PT_PCR_NO_INCREMENT.
        if !matches!(index, 16 | 21..=23) {
            self.update_counter = self.update_counter.wrapping_add(1);
        }
        Ok(())
    }

    /// `TPM2_PCR_Read`.
    pub(crate) fn read(&self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = u32::from_be_bytes(take(&mut parameters).ok_or(short)?);
        if count > 1 {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let mut asked = None;
        if count == 1 {
            if u16::from_be_bytes(take(&mut parameters).ok_or(short)?) != ALG_SHA256 {
                return Err(in_parameter(RC_HASH, 1));
            }
            let [size] = take(&mut parameters).ok_or(short)?;
            if usize::from(size) != SELECT {
                return Err(in_parameter(RC_VALUE, 1));
            }
            asked = Some(take_slice(&mut parameters, SELECT).ok_or(short)?);
        }
        end(parameters)?;

        // Ascending PCR order, until the digest list is full; the selection says which were returned.
        let mut given = [0u8; SELECT];
        let mut values = Vec::new();
        for (i, value) in self.values.iter().enumerate() {
            let bit = 1 << (i % 8);
            let wanted = asked.is_some_and(|a| a.get(i / 8).is_some_and(|b| b & bit != 0));
            if wanted && values.len() < MOST_READ {
                if let Some(octet) = given.get_mut(i / 8) {
                    *octet |= bit;
                }
                values.push(value);
            }
        }

        let mut out = self.update_counter.to_be_bytes().to_vec();
        out.extend_from_slice(&count.to_be_bytes());
        if asked.is_some() {
            out.extend_from_slice(&ALG_SHA256.to_be_bytes());
            out.push(3);
            out.extend_from_slice(&given);
        }
        out.extend_from_slice(&length(values.len()).to_be_bytes());
        for value in values {
            out.extend_from_slice(&32u16.to_be_bytes());
            out.extend_from_slice(value);
        }
        Ok(out)
    }
}
