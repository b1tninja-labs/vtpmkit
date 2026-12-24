//! The PCRs: a SHA-256 and a SHA-384 bank of 24 each, `TPM2_PCR_Read` and `TPM2_PCR_Extend`.
//!
//! Basis: Library Rev 01.59 Part 3 22.1, 22.2 and 22.4, and Part 2 Tables 45, 79, 93, 109, 110 and 111; the count, reset
//! values, extendable and uncounted PCRs are those of PC Client PTP 1.05 4.6 and Tables 6 and 7, taken at locality 0.

use sha2::{Digest, Sha256, Sha384};

use crate::codes::{
    ALG_SHA256, ALG_SHA384, RC_HASH, RC_INSUFFICIENT, RC_LOCALITY, RC_SIZE, RC_VALUE, in_parameter,
};
use crate::wire::{end, length, take, take_slice};

/// PCRs in the bank.
pub(crate) const COUNT: u32 = 24;
/// Octets of a PCR selection: one bit for each of the 24.
const SELECT: usize = 3;
/// Most digests a `TPML_DIGEST` holds, so most PCRs one read returns (Part 2 Table 109).
const MOST_READ: usize = 8;

/// The banks, which PTP 1.05 4.6 requires to be these two at least.
#[derive(Debug, Clone, Copy)]
enum Bank {
    Sha256,
    Sha384,
}

impl Bank {
    const COUNT: usize = 2;

    const fn from_alg(alg: u16) -> Option<Self> {
        match alg {
            ALG_SHA256 => Some(Self::Sha256),
            ALG_SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }

    const fn alg(self) -> u16 {
        match self {
            Self::Sha256 => ALG_SHA256,
            Self::Sha384 => ALG_SHA384,
        }
    }

    const fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn extend(self, value: &[u8], digest: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::new()
                .chain_update(value)
                .chain_update(digest)
                .finalize()
                .to_vec(),
            Self::Sha384 => Sha384::new()
                .chain_update(value)
                .chain_update(digest)
                .finalize()
                .to_vec(),
        }
    }

    /// The values after `TPM2_Startup(CLEAR)` with no H-CRTM, at locality 0 (PTP 1.05 Table 7).
    fn initial(self) -> [Vec<u8>; COUNT as usize] {
        std::array::from_fn(|i| {
            let octet = if (17..=22).contains(&i) { 0xFF } else { 0 };
            vec![octet; self.size()]
        })
    }
}

#[derive(Debug)]
pub(crate) struct Pcrs {
    /// Indexed by `Bank`; each value is as long as the bank's digest.
    banks: [[Vec<u8>; COUNT as usize]; Bank::COUNT],
    update_counter: u32,
}

impl Default for Pcrs {
    fn default() -> Self {
        Self {
            banks: [Bank::Sha256.initial(), Bank::Sha384.initial()],
            update_counter: 0,
        }
    }
}

impl Pcrs {
    /// `TPM2_PCR_Extend` on an authorized handle already known to be a PCR or `TPM_RH_NULL` (`None`).
    pub(crate) fn extend(&mut self, pcr: Option<u32>, mut parameters: &[u8]) -> Result<(), u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = usize::try_from(u32::from_be_bytes(take(&mut parameters).ok_or(short)?));
        // At most one digest for each bank; two for one bank are allowed (Part 3 22.2 NOTE 3).
        let count = count
            .ok()
            .filter(|n| *n <= Bank::COUNT)
            .ok_or(in_parameter(RC_SIZE, 1))?;
        // All of the list is read before anything changes.
        let mut digests = Vec::with_capacity(count);
        for _ in 0..count {
            let alg = u16::from_be_bytes(take(&mut parameters).ok_or(short)?);
            let bank = Bank::from_alg(alg).ok_or(in_parameter(RC_HASH, 1))?;
            digests.push((bank, take_slice(&mut parameters, bank.size()).ok_or(short)?));
        }
        end(parameters)?;

        let Some(index) = pcr else { return Ok(()) };
        // PTP 1.05 Table 6: not extendable from locality 0.
        if (17..=22).contains(&index) {
            return Err(RC_LOCALITY);
        }
        let mut changed = [false; Bank::COUNT];
        for (bank, digest) in digests {
            let value = self
                .banks
                .get_mut(bank as usize)
                .and_then(|b| b.get_mut(index as usize));
            let (Some(value), Some(changed)) = (value, changed.get_mut(bank as usize)) else {
                continue;
            };
            *value = bank.extend(value, digest);
            *changed = true;
        }
        // PTP 1.05 Table 6, TPM_PT_PCR_NO_INCREMENT. Once for each bank that changed (Part 3 22.1 NOTE 2).
        if !matches!(index, 16 | 21..=23) {
            for _ in changed.into_iter().filter(|c| *c) {
                self.update_counter = self.update_counter.wrapping_add(1);
            }
        }
        Ok(())
    }

    /// `TPM2_PCR_Read`.
    pub(crate) fn read(&self, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let count = usize::try_from(u32::from_be_bytes(take(&mut parameters).ok_or(short)?));
        let count = count
            .ok()
            .filter(|n| *n <= Bank::COUNT)
            .ok_or(in_parameter(RC_SIZE, 1))?;
        let mut asked = Vec::with_capacity(count);
        for _ in 0..count {
            let alg = u16::from_be_bytes(take(&mut parameters).ok_or(short)?);
            let bank = Bank::from_alg(alg).ok_or(in_parameter(RC_HASH, 1))?;
            let [size] = take(&mut parameters).ok_or(short)?;
            if usize::from(size) != SELECT {
                return Err(in_parameter(RC_VALUE, 1));
            }
            asked.push((bank, take::<SELECT>(&mut parameters).ok_or(short)?));
        }
        end(parameters)?;

        // Each selection in order, in ascending PCR order, until the digest list is full. Every selection is returned,
        // with the bits of what was (Part 3 22.4).
        let mut selections = length(count).to_be_bytes().to_vec();
        let mut values = Vec::new();
        for (bank, wanted) in asked {
            let mut given = [0u8; SELECT];
            let held = self.banks.get(bank as usize).into_iter().flatten();
            for (i, value) in held.enumerate() {
                let bit = 1 << (i % 8);
                if wanted.get(i / 8).is_some_and(|b| b & bit != 0) && values.len() < MOST_READ {
                    if let Some(octet) = given.get_mut(i / 8) {
                        *octet |= bit;
                    }
                    values.push(value);
                }
            }
            selections.extend_from_slice(&bank.alg().to_be_bytes());
            selections.push(3);
            selections.extend_from_slice(&given);
        }

        let mut out = self.update_counter.to_be_bytes().to_vec();
        out.extend_from_slice(&selections);
        out.extend_from_slice(&length(values.len()).to_be_bytes());
        for value in values {
            let size = u16::try_from(value.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&size.to_be_bytes());
            out.extend_from_slice(value);
        }
        Ok(out)
    }
}
