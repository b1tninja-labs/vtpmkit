//! The PCRs: a SHA-256 and a SHA-384 bank of 24 each, `TPM2_PCR_Read`, `TPM2_PCR_Extend`, `TPM2_PCR_Event`,
//! `TPM2_PCR_Reset` and what `TPM2_Startup` restores.
//!
//! Basis: Library Rev 01.59 Part 3 9.3, 9.4, 22.1, 22.2, 22.3, 22.4 and 22.8, and Part 2 Tables 45, 79, 93, 109, 110 and 111;
//! the count, reset values, extendable, uncounted, resettable and saved PCRs are those of PC Client PTP 1.05 4.6 and
//! Tables 6 and 7, taken at locality 0.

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
/// The most event data: what a `TPM2B_EVENT` holds (Part 2 Table 85).
const MOST_EVENT: usize = 1024;

/// The banks as a `TPML_PCR_SELECTION` lists them, every PCR selected (Part 2 Table 111).
pub(crate) fn allocation() -> [[u8; 6]; Bank::COUNT] {
    [Bank::Sha256, Bank::Sha384].map(|bank| {
        let [high, low] = bank.alg().to_be_bytes();
        [high, low, 3, 0xFF, 0xFF, 0xFF]
    })
}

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

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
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

/// PTP 1.05 Table 6: PCR 17 to 22 are not extendable from locality 0.
fn extendable(index: u32) -> Result<(), u32> {
    if (17..=22).contains(&index) {
        Err(RC_LOCALITY)
    } else {
        Ok(())
    }
}

/// Whether a change to this PCR advances the update counter (PTP 1.05 Table 6, `TPM_PT_PCR_NO_INCREMENT`).
pub(crate) const fn counted(index: u32) -> bool {
    !matches!(index, 16 | 21..=23)
}

/// Whether `TPM2_Shutdown(STATE)` preserves this PCR for TPM Resume (PTP 1.05 Table 6, `TPM_PT_PCR_SAVE`).
pub(crate) const fn state_saved(index: u32) -> bool {
    index < 16
}

/// Whether `TPM2_PCR_Reset` takes this PCR from locality 0 (PTP 1.05 Table 6).
pub(crate) const fn resettable(index: u32) -> bool {
    matches!(index, 16 | 23)
}

#[derive(Debug, Clone)]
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
        extendable(index)?;
        for (bank, digest) in digests {
            self.apply(index, bank, digest);
        }
        Ok(())
    }

    /// `TPM2_PCR_Event` on an authorized handle already known to be a PCR or `TPM_RH_NULL` (`None`): the digest of the
    /// data for each bank, extended into the PCR. Returns the `TPML_DIGEST_VALUES`, with every bank for a null handle
    /// too.
    pub(crate) fn event(
        &mut self,
        pcr: Option<u32>,
        mut parameters: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let short = in_parameter(RC_INSUFFICIENT, 1);
        let size = usize::from(u16::from_be_bytes(take(&mut parameters).ok_or(short)?));
        if size > MOST_EVENT {
            return Err(in_parameter(RC_SIZE, 1));
        }
        let data = take_slice(&mut parameters, size).ok_or(short)?;
        end(parameters)?;
        self.extend_event(
            pcr,
            &[Bank::Sha256, Bank::Sha384].map(|bank| bank.digest(data)),
        )
    }

    /// Extends an event's digests, one for each bank in `Bank` order, into the PCR, if there is one, and returns them as
    /// a `TPML_DIGEST_VALUES`. Nothing changes if the PCR cannot be extended.
    pub(crate) fn extend_event(
        &mut self,
        pcr: Option<u32>,
        digests: &[Vec<u8>; Bank::COUNT],
    ) -> Result<Vec<u8>, u32> {
        if let Some(index) = pcr {
            extendable(index)?;
        }
        let mut out = length(Bank::COUNT).to_be_bytes().to_vec();
        for (bank, digest) in [Bank::Sha256, Bank::Sha384].into_iter().zip(digests) {
            if let Some(index) = pcr {
                self.apply(index, bank, digest);
            }
            out.extend_from_slice(&bank.alg().to_be_bytes());
            out.extend_from_slice(digest);
        }
        Ok(out)
    }

    /// One digest into one bank of a PCR.
    fn apply(&mut self, index: u32, bank: Bank, digest: &[u8]) {
        let value = self
            .banks
            .get_mut(bank as usize)
            .and_then(|b| b.get_mut(index as usize));
        let Some(value) = value else { return };
        *value = bank.extend(value, digest);
        // Once for each extend, so two digests for one bank count twice (Part 3 code, `TPM2_PCR_Extend`).
        if counted(index) {
            self.update_counter = self.update_counter.wrapping_add(1);
        }
    }

    /// Advances the update counter with no PCR changing, as `TPM2_Clear` does (Part 3 24.6).
    pub(crate) fn advance_counter(&mut self) {
        self.update_counter = self.update_counter.wrapping_add(1);
    }

    /// `TPM2_PCR_Reset` on an authorized handle already known to be a PCR.
    pub(crate) fn reset(&mut self, index: u32, parameters: &[u8]) -> Result<(), u32> {
        end(parameters)?;
        // PTP 1.05 Table 6: from locality 0 only these two can be reset.
        if !resettable(index) {
            return Err(RC_LOCALITY);
        }
        for bank in &mut self.banks {
            if let Some(value) = usize::try_from(index).ok().and_then(|i| bank.get_mut(i)) {
                value.fill(0);
            }
        }
        // Once, however many banks (Part 3 22.1). Both PCRs above are uncounted, so today it never does.
        if counted(index) {
            self.update_counter = self.update_counter.wrapping_add(1);
        }
        Ok(())
    }

    /// The PCRs after a TPM Restart (`resume` false) or Resume from the state `self` that was saved.
    ///
    /// The counter carries on from the saved value and advances once for each counted PCR that is set to its initial
    /// value, as the reference code's `PCRStartup` does; Part 3 does not settle that against once for the command.
    pub(crate) fn started_from(&self, resume: bool) -> Self {
        let mut next = Self {
            update_counter: self.update_counter,
            ..Self::default()
        };
        for (index, i) in (0..COUNT).zip(0..) {
            if resume && state_saved(index) {
                for (to, from) in next.banks.iter_mut().zip(&self.banks) {
                    if let (Some(to), Some(from)) = (to.get_mut(i), from.get(i)) {
                        to.clone_from(from);
                    }
                }
            } else if counted(index) {
                next.update_counter = next.update_counter.wrapping_add(1);
            }
        }
        next
    }

    /// Whether what a `TPM2_Shutdown(STATE)` saved as `saved` is still what it would save now. Every saved PCR is a
    /// counted one, so the counter alone tells.
    pub(crate) fn unchanged_since(&self, saved: &Self) -> bool {
        self.update_counter == saved.update_counter
    }

    /// The `pcrUpdateCounter`, which `TPM2_PolicyPCR` keeps in its session.
    pub(crate) fn update_counter(&self) -> u32 {
        self.update_counter
    }

    /// The PCRs that one bit map selects in one bank, with their indexes, in ascending order.
    fn selected(
        &self,
        bank: Bank,
        wanted: [u8; SELECT],
    ) -> impl Iterator<Item = (usize, &Vec<u8>)> {
        let held = self.banks.get(bank as usize).into_iter().flatten();
        held.enumerate()
            .filter(move |(i, _)| wanted.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0))
    }

    /// The SHA-256 digest of the PCRs that a `TPML_PCR_SELECTION` selects: selection by selection, each in ascending
    /// PCR order (Part 1 17.5). The list is parameter `n` of the command and is all that is left of it.
    pub(crate) fn digest(&self, selection: &[u8], n: u32) -> Result<[u8; 32], u32> {
        let mut hash = Sha256::new();
        for (bank, wanted) in selections(selection, n)? {
            for (_, value) in self.selected(bank, wanted) {
                hash.update(value);
            }
        }
        Ok(hash.finalize().into())
    }

    /// `TPM2_PCR_Read`.
    pub(crate) fn read(&self, parameters: &[u8]) -> Result<Vec<u8>, u32> {
        let asked = selections(parameters, 1)?;
        let count = asked.len();

        // Each selection in order, in ascending PCR order, until the digest list is full. Every selection is returned,
        // with the bits of what was (Part 3 22.4).
        let mut selections = length(count).to_be_bytes().to_vec();
        let mut values = Vec::new();
        for (bank, wanted) in asked {
            let mut given = [0u8; SELECT];
            for (i, value) in self.selected(bank, wanted) {
                if values.len() < MOST_READ {
                    if let Some(octet) = given.get_mut(i / 8) {
                        *octet |= 1 << (i % 8);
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

/// A `TPML_PCR_SELECTION` that ends a command, as parameter `n`. Every bit is of an implemented PCR.
fn selections(mut list: &[u8], n: u32) -> Result<Vec<(Bank, [u8; SELECT])>, u32> {
    let short = in_parameter(RC_INSUFFICIENT, n);
    let count = usize::try_from(u32::from_be_bytes(take(&mut list).ok_or(short)?));
    let count = count
        .ok()
        .filter(|count| *count <= Bank::COUNT)
        .ok_or(in_parameter(RC_SIZE, n))?;
    let mut asked = Vec::with_capacity(count);
    for _ in 0..count {
        let alg = u16::from_be_bytes(take(&mut list).ok_or(short)?);
        let bank = Bank::from_alg(alg).ok_or(in_parameter(RC_HASH, n))?;
        let [size] = take(&mut list).ok_or(short)?;
        if usize::from(size) != SELECT {
            return Err(in_parameter(RC_VALUE, n));
        }
        asked.push((bank, take::<SELECT>(&mut list).ok_or(short)?));
    }
    end(list)?;
    Ok(asked)
}
