//! `TPM2_GetCapability`: the algorithms, handles, commands, PCR allocation and TPM properties of this device.
//!
//! Basis: Library Rev 01.59 Part 3 30.2 with its detailed actions; Part 2 Tables 22, 23, 27, 30 and 100 to 113; Part 4
//! code `AlgorithmCapGetImplemented`, `CommandCapGetCCList`, `PCRCapGetAllocation`, `TPMCapGetProperties` and the
//! handle listings.
//!
//! Only what the device really has is listed. The other capabilities are refused with `TPM_RC_VALUE`.

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDSA, ALG_HMAC, ALG_KEYEDHASH, ALG_SHA256, ALG_SHA384, ALG_XOR,
    CAP_ALGS, CAP_COMMANDS, CAP_HANDLES, CAP_PCRS, CAP_TPM_PROPERTIES, HT_LOADED_SESSION,
    HT_NV_INDEX, HT_PCR, HT_PERMANENT, HT_PERSISTENT, HT_SAVED_SESSION, HT_TRANSIENT, RC_HANDLE,
    RC_INSUFFICIENT, RC_VALUE, RH_ENDORSEMENT, RH_LOCKOUT, RH_NULL, RH_OWNER, RH_PLATFORM, RS_PW,
    in_parameter,
};
use crate::commands::COMMANDS;
use crate::da::Da;
use crate::hierarchy::Hierarchies;
use crate::keys::Keys;
use crate::nv::Nv;
use crate::pcr;
use crate::session::Sessions;
use crate::wire::{end, length, take};

/// The algorithms that a command takes by identifier, in identifier order, with their `TPMA_ALGORITHM`: asymmetric 1,
/// symmetric 2, hash 4, object 8, signing `0x100`, encrypting `0x200`, method `0x400`.
const ALGORITHMS: [(u16, u32); 9] = [
    (ALG_HMAC, 0x104),
    (ALG_AES, 0x002),
    (ALG_KEYEDHASH, 0x30C),
    (ALG_XOR, 0x006),
    (ALG_SHA256, 0x004),
    (ALG_SHA384, 0x004),
    (ALG_ECDSA, 0x501),
    (ALG_ECC, 0x009),
    (ALG_CFB, 0x202),
];

/// The permanent handles that some command here takes, in order. The endorsement hierarchy only names tickets
/// and external keys.
const PERMANENT: [u32; 6] = [
    RH_OWNER,
    RH_NULL,
    RS_PW,
    RH_LOCKOUT,
    RH_ENDORSEMENT,
    RH_PLATFORM,
];

/// The properties of the first fixed group this device reports, in tag order (`PT_FIXED + n`, Part 2 Table 23).
///
/// The revision values are those of the baseline it is written against (Part 2 Table 6 with errata 1.8), which is not a
/// claim of conformance. The manufacturer is `SIM0`, which the TCG TPM Vendor ID Registry 1.08 4.2 sets aside for
/// simulators, with no protections implied. The vendor strings spell out that the device is virtual.
const PROPERTIES: [(u32, u32); 10] = [
    (0x100, 0x322E_3000),                   // FAMILY_INDICATOR, "2.0"
    (0x101, 0),                             // LEVEL
    (0x102, 159),                           // REVISION
    (0x103, 32),                            // DAY_OF_YEAR
    (0x104, 2026),                          // YEAR
    (0x105, u32::from_be_bytes(*b"SIM0")),  // MANUFACTURER
    (0x106, u32::from_be_bytes(*b"vtpm")),  // VENDOR_STRING_1
    (0x107, u32::from_be_bytes(*b"kit ")),  // VENDOR_STRING_2
    (0x108, u32::from_be_bytes(*b"virt")),  // VENDOR_STRING_3
    (0x109, u32::from_be_bytes(*b"ual\0")), // VENDOR_STRING_4
];

/// `TPMA_PERMANENT.inLockout`.
const IN_LOCKOUT: u32 = 1 << 9;

/// What the handle listings and the variable properties are read from.
pub(crate) struct Loaded<'a> {
    pub(crate) keys: &'a Keys,
    pub(crate) sessions: &'a Sessions,
    pub(crate) nv: &'a Nv,
    pub(crate) hierarchies: &'a Hierarchies,
    pub(crate) da: &'a Da,
}

/// The properties of the variable group, in tag order (`PT_VAR + n`): `PERMANENT`, then those of dictionary attack
/// protection. There is no endorsement seed, so `tpmGeneratedEPS` stays clear.
fn variable(loaded: &Loaded<'_>) -> [(u32, u32); 5] {
    let lockout = if loaded.da.in_lockout() {
        IN_LOCKOUT
    } else {
        0
    };
    let [failed, max, interval, recovery] = loaded.da.properties();
    [
        (0x200, loaded.hierarchies.attributes() | lockout),
        (0x20E, failed),
        (0x20F, max),
        (0x210, interval),
        (0x211, recovery),
    ]
}

/// The first `count` of `found`, and whether there are more.
fn page<T>(found: impl IntoIterator<Item = T>, count: u32) -> (bool, Vec<T>) {
    let mut found = found.into_iter();
    let limit = usize::try_from(count).unwrap_or(usize::MAX);
    let chosen = found.by_ref().take(limit).collect();
    (found.next().is_some(), chosen)
}

/// `moreData`, the capability and a list: its count, then its entries.
fn answer<T>(
    capability: u32,
    (more, list): (bool, Vec<T>),
    put: impl Fn(&mut Vec<u8>, T),
) -> Vec<u8> {
    let mut out = vec![u8::from(more)];
    out.extend_from_slice(&capability.to_be_bytes());
    out.extend_from_slice(&length(list.len()).to_be_bytes());
    for entry in list {
        put(&mut out, entry);
    }
    out
}

fn word(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

/// The handles of the type in the top octet of `first`, from `first` up.
fn handles(first: u32, loaded: &Loaded<'_>) -> Result<Vec<u32>, u32> {
    let kind = first.to_be_bytes()[0];
    let mut found: Vec<u32> = match kind {
        HT_PCR => (0..pcr::COUNT).collect(),
        HT_NV_INDEX => loaded.nv.handles(),
        // Loaded sessions of both types, in the order of their context slots, from the slot `first` names.
        HT_LOADED_SESSION => {
            let slot = first & 0x00FF_FFFF;
            let sessions = loaded.sessions.handles();
            return Ok(sessions.filter(|h| h & 0x00FF_FFFF >= slot).collect());
        }
        // No context is ever saved.
        HT_SAVED_SESSION => Vec::new(),
        HT_PERSISTENT => loaded.keys.persistent_handles(),
        HT_TRANSIENT => loaded.keys.handles(),
        HT_PERMANENT => PERMANENT.to_vec(),
        _ => return Err(in_parameter(RC_HANDLE, 2)),
    };
    found.retain(|handle| *handle >= first);
    found.sort_unstable();
    Ok(found)
}

/// `TPM2_GetCapability`: the capability, the first property wanted and how many.
pub(crate) fn command(mut parameters: &[u8], loaded: &Loaded<'_>) -> Result<Vec<u8>, u32> {
    let mut next = |n| {
        take(&mut parameters)
            .map(u32::from_be_bytes)
            .ok_or(in_parameter(RC_INSUFFICIENT, n))
    };
    let (capability, first, count) = (next(1)?, next(2)?, next(3)?);
    end(parameters)?;
    Ok(match capability {
        CAP_ALGS => {
            let found = ALGORITHMS
                .iter()
                .filter(|(alg, _)| u32::from(*alg) >= first);
            answer(capability, page(found, count), |out, (alg, attributes)| {
                out.extend_from_slice(&alg.to_be_bytes());
                word(out, *attributes);
            })
        }
        CAP_HANDLES => answer(capability, page(handles(first, loaded)?, count), word),
        CAP_COMMANDS => {
            let found = COMMANDS.iter().filter(|command| command.code >= first);
            answer(capability, page(found, count), |out, command| {
                word(out, command.cca());
            })
        }
        // The whole allocation or, for a count of zero, none of it.
        CAP_PCRS => {
            if first != 0 {
                return Err(in_parameter(RC_VALUE, 2));
            }
            let banks = pcr::allocation();
            let list = if count == 0 {
                (true, Vec::new())
            } else {
                (false, banks.to_vec())
            };
            answer(capability, list, |out, selection| {
                out.extend_from_slice(&selection);
            })
        }
        CAP_TPM_PROPERTIES => {
            // A tag below the fixed group starts at it.
            let first = first.max(PROPERTIES[0].0);
            // Only the group of `first` is returned: groups are 256 tags wide.
            let found = PROPERTIES
                .into_iter()
                .chain(variable(loaded))
                .filter(|(tag, _)| *tag >= first && *tag >> 8 == first >> 8);
            answer(capability, page(found, count), |out, (tag, value)| {
                word(out, tag);
                word(out, value);
            })
        }
        _ => return Err(in_parameter(RC_VALUE, 1)),
    })
}
