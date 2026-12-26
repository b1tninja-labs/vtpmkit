//! `TPM2_Hash` and the hash-check ticket that `TPM2_Sign` verifies.
//!
//! Basis: Library Rev 01.59 Part 3 15.4 with its detailed actions, 20.2; Part 4 `TicketIsSafe`, `TicketComputeHashCheck`
//! and `HierarchyGetProof`; Part 2 `TPM_GENERATED`, `TPMI_ALG_HASH`, `TPMI_RH_HIERARCHY` and `TPMT_TK_HASHCHECK`.
//!
//! The ticket's HMAC is over the tag, the hash algorithm and the digest, as the Part 4 code computes it. Part 2 10.7.6
//! leaves the algorithm out. Only the device that made a ticket checks it, so the stricter of the two is taken.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384};

use crate::codes::{
    ALG_SHA256, ALG_SHA384, RC_HASH, RC_INSUFFICIENT, RC_SIZE, RC_VALUE, RH_ENDORSEMENT, RH_NULL,
    RH_OWNER, RH_PLATFORM, ST_HASHCHECK, TPM_GENERATED_VALUE, in_parameter,
};
use crate::crypto::mac;
use crate::keys::Keys;
use crate::wire::{end, push_buffer, take, take_slice};

/// `MAX_DIGEST_BUFFER`: the least that Part 2 10.4.8 allows.
const MAX_DATA: usize = 1024;

/// The HMAC of a `TPMT_TK_HASHCHECK`, ready to be finished or verified.
pub(crate) fn ticket(proof: &[u8], alg: u16, digest: &[u8]) -> Result<Hmac<Sha256>, u32> {
    mac(
        proof,
        &[&ST_HASHCHECK.to_be_bytes(), &alg.to_be_bytes(), digest],
    )
}

/// `TPM2_Hash`: `outHash` and `validation`.
pub(crate) fn command(keys: &mut Keys, mut parameters: &[u8]) -> Result<Vec<u8>, u32> {
    let short = |n| in_parameter(RC_INSUFFICIENT, n);
    let size = take(&mut parameters).map(u16::from_be_bytes);
    let size = usize::from(size.ok_or(short(1))?);
    if size > MAX_DATA {
        return Err(in_parameter(RC_SIZE, 1));
    }
    let data = take_slice(&mut parameters, size).ok_or(short(1))?;
    let alg = take(&mut parameters).map(u16::from_be_bytes);
    let alg = alg.ok_or(short(2))?;
    let digest = match alg {
        ALG_SHA256 => Sha256::digest(data).to_vec(),
        ALG_SHA384 => Sha384::digest(data).to_vec(),
        _ => return Err(in_parameter(RC_HASH, 2)),
    };
    let hierarchy = hierarchy(&mut parameters, 3)?;
    end(parameters)?;

    // No ticket for what could pass for a structure the TPM made itself. Data too short to start with the value gets one,
    // as in the Part 3 actions.
    let safe = !data.starts_with(&TPM_GENERATED_VALUE.to_be_bytes());
    let mut out = Vec::new();
    push_buffer(&mut out, &digest);
    validation(&mut out, keys, hierarchy, safe, alg, &digest)?;
    Ok(out)
}

/// A `TPMI_RH_HIERARCHY+`, as parameter `n`.
pub(crate) fn hierarchy(from: &mut &[u8], n: u32) -> Result<u32, u32> {
    let hierarchy = take(from).map(u32::from_be_bytes);
    let hierarchy = hierarchy.ok_or(in_parameter(RC_INSUFFICIENT, n))?;
    if [RH_OWNER, RH_PLATFORM, RH_ENDORSEMENT, RH_NULL].contains(&hierarchy) {
        Ok(hierarchy)
    } else {
        Err(in_parameter(RC_VALUE, n))
    }
}

/// Appends the `TPMT_TK_HASHCHECK`: the null ticket for the null hierarchy and for data that is not safe to sign.
pub(crate) fn validation(
    out: &mut Vec<u8>,
    keys: &mut Keys,
    hierarchy: u32,
    safe: bool,
    alg: u16,
    digest: &[u8],
) -> Result<(), u32> {
    let (hierarchy, proof) = if hierarchy == RH_NULL || !safe {
        (RH_NULL, Vec::new())
    } else {
        let mac = ticket(&keys.proof(hierarchy)?, alg, digest)?;
        (hierarchy, mac.finalize().into_bytes().to_vec())
    };
    out.extend_from_slice(&ST_HASHCHECK.to_be_bytes());
    out.extend_from_slice(&hierarchy.to_be_bytes());
    push_buffer(out, &proof);
    Ok(())
}

#[cfg(test)]
mod tests {
    use hmac::Mac;

    use super::ticket;

    /// The algorithm is in the ticket: no command can show this, as the two digests differ in length.
    #[test]
    fn a_ticket_is_bound_to_its_algorithm() {
        let made = |alg| {
            ticket(b"proof", alg, &[7; 32])
                .unwrap()
                .finalize()
                .into_bytes()
        };
        assert_ne!(made(0x000B), made(0x000C));
    }
}
