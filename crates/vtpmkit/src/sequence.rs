//! Hash, event and HMAC sequences: `TPM2_HashSequenceStart`, `TPM2_SequenceUpdate`, `TPM2_SequenceComplete` and
//! `TPM2_EventSequenceComplete`. `TPM2_HMAC_Start`, which needs a key, is in `keys.rs`.
//!
//! Basis: Library Rev 01.59 Part 1 32.4, Part 3 17.4 to 17.7 with their detailed actions; Part 4 `AllocateSequenceSlot`,
//! `ObjectCreateHashSequence`, `ObjectCreateEventSequence` and `TicketIsSafe`; errata 1.8 2.8.
//!
//! A sequence takes one of the slots of the loaded objects (`keys.rs`). Its Name is empty, only its `authValue`
//! authorizes it, `TPM2_FlushContext` or a `TPM2_Startup` abandons it and a successful completion flushes it.
//!
//! An HMAC sequence holds the state of its key's HMAC, so it goes on after the key is flushed, evicted or cleared. Its
//! completion gives no ticket, whatever the hierarchy named (Part 3 17.6).
//!
//! A hash-check ticket is safe only if the first buffer the sequence was given, by an update or by the completion, has at
//! least the four octets of `TPM_GENERATED_VALUE` and does not start with them. So unlike `TPM2_Hash`, data shorter than
//! that gets no ticket, and neither does a sequence whose first update is empty.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};

use crate::codes::{
    ALG_NULL, ALG_SHA256, ALG_SHA384, RC_HASH, RC_INSUFFICIENT, RC_MODE, RC_SIZE, RH_NULL,
    TPM_GENERATED_VALUE, in_handle, in_parameter,
};
use crate::hash;
use crate::keys::{Keys, trimmed};
use crate::pcr::Pcrs;
use crate::wire::{end, push_buffer, take, take_slice};

/// The longest `authValue`: a `TPM2B_AUTH` holds the largest digest implemented, SHA-384.
pub(crate) const MOST_AUTH: usize = 48;
/// `MAX_DIGEST_BUFFER`, as for `TPM2_Hash`.
pub(crate) const MOST_DATA: usize = 1024;

/// The state of a sequence.
pub(crate) enum Sequence {
    Hash {
        state: State,
        /// Whether a ticket is safe, once the first buffer has been seen.
        safe: Option<bool>,
    },
    /// One digest for each PCR bank.
    Event {
        sha256: Sha256,
        sha384: Sha384,
    },
    Hmac(Box<Hmac<Sha256>>),
}

/// A running digest.
#[derive(Clone)]
pub(crate) enum State {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl State {
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(hash) => hash.update(data),
            Self::Sha384(hash) => hash.update(data),
        }
    }

    const fn alg(&self) -> u16 {
        match self {
            Self::Sha256(_) => ALG_SHA256,
            Self::Sha384(_) => ALG_SHA384,
        }
    }

    fn finalize(self) -> Vec<u8> {
        match self {
            Self::Sha256(hash) => hash.finalize().to_vec(),
            Self::Sha384(hash) => hash.finalize().to_vec(),
        }
    }
}

/// `TicketIsSafe`: enough octets to tell, and not those that start what a TPM makes itself.
fn safe_to_sign(first: &[u8]) -> bool {
    let generated = TPM_GENERATED_VALUE.to_be_bytes();
    first.len() >= generated.len() && !first.starts_with(&generated)
}

/// A `TPM2B` of at most `most` octets, as parameter `n`.
pub(crate) fn limited<'a>(from: &mut &'a [u8], most: usize, n: u32) -> Result<&'a [u8], u32> {
    let short = in_parameter(RC_INSUFFICIENT, n);
    let size = usize::from(take(from).map(u16::from_be_bytes).ok_or(short)?);
    if size > most {
        return Err(in_parameter(RC_SIZE, n));
    }
    take_slice(from, size).ok_or(short)
}

/// `TPM2_HashSequenceStart`: the response is the new handle. `TPM_ALG_NULL` starts an event sequence.
pub(crate) fn start(keys: &mut Keys, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
    let auth = limited(&mut parameters, MOST_AUTH, 1)?;
    let alg = take(&mut parameters).map(u16::from_be_bytes);
    let sequence = match alg.ok_or(in_parameter(RC_INSUFFICIENT, 2))? {
        ALG_SHA256 => Sequence::Hash {
            state: State::Sha256(Sha256::new()),
            safe: None,
        },
        ALG_SHA384 => Sequence::Hash {
            state: State::Sha384(Sha384::new()),
            safe: None,
        },
        ALG_NULL => Sequence::Event {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
        },
        _ => return Err(in_parameter(RC_HASH, 2)),
    };
    end(parameters)?;
    let handle = keys.start_sequence(trimmed(auth), sequence)?;
    Ok(handle.to_be_bytes().to_vec())
}

/// `TPM2_SequenceUpdate` on an authorized handle already known to name a loaded object.
pub(crate) fn update(keys: &mut Keys, handle: u32, mut parameters: &[u8]) -> Result<(), u32> {
    let data = limited(&mut parameters, MOST_DATA, 1)?;
    end(parameters)?;
    match keys.sequence(handle, 1)? {
        Sequence::Hash { state, safe } => {
            safe.get_or_insert_with(|| safe_to_sign(data));
            state.update(data);
        }
        Sequence::Event { sha256, sha384 } => {
            sha256.update(data);
            sha384.update(data);
        }
        Sequence::Hmac(mac) => mac.update(data),
    }
    Ok(())
}

/// `TPM2_SequenceComplete`: `result` and `validation`. The sequence is flushed only on success.
pub(crate) fn complete(
    keys: &mut Keys,
    handle: u32,
    mut parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let data = limited(&mut parameters, MOST_DATA, 1)?;
    let hierarchy = hash::hierarchy(&mut parameters, 2)?;
    end(parameters)?;
    let mut out = Vec::new();
    match keys.sequence(handle, 1)? {
        Sequence::Hash { state, safe } => {
            let safe = safe.unwrap_or_else(|| safe_to_sign(data));
            let mut state = state.clone();
            let alg = state.alg();
            state.update(data);
            let digest = state.finalize();
            push_buffer(&mut out, &digest);
            hash::validation(&mut out, keys, hierarchy, safe, alg, &digest)?;
        }
        Sequence::Hmac(mac) => {
            let mut mac = mac.clone();
            mac.update(data);
            push_buffer(&mut out, &mac.finalize().into_bytes());
            // The null ticket.
            hash::validation(&mut out, keys, RH_NULL, false, ALG_SHA256, &[])?;
        }
        Sequence::Event { .. } => return Err(in_handle(RC_MODE, 1)),
    }
    keys.flush(handle)?;
    Ok(out)
}

/// `TPM2_EventSequenceComplete`: the digest for each bank, extended into the PCR unless its handle was `TPM_RH_NULL`
/// (`None`). The sequence is flushed only on success.
pub(crate) fn event_complete(
    keys: &mut Keys,
    pcrs: &mut Pcrs,
    pcr: Option<u32>,
    handle: u32,
    mut parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let data = limited(&mut parameters, MOST_DATA, 1)?;
    end(parameters)?;
    let Sequence::Event { sha256, sha384 } = keys.sequence(handle, 2)? else {
        return Err(in_handle(RC_MODE, 2));
    };
    let digests = [
        sha256.clone().chain_update(data).finalize().to_vec(),
        sha384.clone().chain_update(data).finalize().to_vec(),
    ];
    let out = pcrs.extend_event(pcr, &digests)?;
    keys.flush(handle)?;
    Ok(out)
}
