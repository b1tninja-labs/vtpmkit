//! `TPM2_GetCapability`: the algorithms, handles, commands, PCR allocation and TPM properties of this device.
//!
//! Basis: Library Rev 01.59 Part 3 30.2 with its detailed actions; Part 2 Tables 22 to 24, 27, 30, 35 and 100 to 115;
//! Part 4 code `AlgorithmCapGetImplemented`, `CommandCapGetCCList`, `PCRCapGetAllocation`, `PCRCapGetProperties`,
//! `PCRGetProperty`, `CryptCapGetECCCurve`, `TPMCapGetProperties` and the handle listings; PC Client PTP 1.05 Table 1
//! and Table 6.
//!
//! Only what the device really has is listed: a TPM property that describes something absent here (contexts, a clock,
//! audit, a platform profile, a limit on command size) is left out, though PTP 1.05 asks a PC Client TPM for all of
//! them. The PP and audit commands, policies and ACT are refused with `TPM_RC_VALUE`.

use crate::codes::{
    ALG_AES, ALG_CFB, ALG_ECC, ALG_ECDH, ALG_ECDSA, ALG_HMAC, ALG_KEYEDHASH, ALG_SHA256,
    ALG_SHA384, ALG_XOR, CAP_ALGS, CAP_COMMANDS, CAP_ECC_CURVES, CAP_HANDLES, CAP_PCR_PROPERTIES,
    CAP_PCRS, CAP_TPM_PROPERTIES, ECC_NIST_P256, HT_LOADED_SESSION, HT_NV_INDEX, HT_PCR,
    HT_PERMANENT, HT_PERSISTENT, HT_SAVED_SESSION, HT_TRANSIENT, RC_HANDLE, RC_INSUFFICIENT,
    RC_VALUE, RH_ENDORSEMENT, RH_LOCKOUT, RH_NULL, RH_OWNER, RH_PLATFORM, RS_PW, in_parameter,
};
use crate::commands::COMMANDS;
use crate::da::Da;
use crate::hierarchy::Hierarchies;
use crate::keys::{self, Keys};
use crate::nv::{self, Nv};
use crate::pcr;
use crate::sequence;
use crate::session::{self, Sessions};
use crate::wire::{end, length, take};

/// The algorithms that a command takes by identifier, in identifier order, with their `TPMA_ALGORITHM`: asymmetric 1,
/// symmetric 2, hash 4, object 8, signing `0x100`, encrypting `0x200`, method `0x400`.
pub(crate) const ALGORITHMS: [(u16, u32); 10] = [
    (ALG_HMAC, 0x104),
    (ALG_AES, 0x002),
    (ALG_KEYEDHASH, 0x30C),
    (ALG_XOR, 0x006),
    (ALG_SHA256, 0x004),
    (ALG_SHA384, 0x004),
    (ALG_ECDSA, 0x501),
    (ALG_ECDH, 0x401),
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

/// The curves that the device has.
const CURVES: [u16; 1] = [ECC_NIST_P256];

/// A number from the package version.
const fn version(digits: &str) -> u32 {
    match u32::from_str_radix(digits, 10) {
        Ok(n) => n,
        Err(_) => 0,
    }
}

/// The properties of the first fixed group this device reports, in tag order (`PT_FIXED + n`, Part 2 Table 23).
///
/// The revision values are those of the baseline it is written against (Part 2 Table 6 with errata 1.8), which is not a
/// claim of conformance. The manufacturer is `SIM0`, which the TCG TPM Vendor ID Registry 1.08 4.2 sets aside for
/// simulators, with no protections implied. The vendor strings spell out that the device is virtual, and the firmware
/// version is that of this package. The counts are the device's own limits: sessions cannot be saved, so no more can be
/// active than loaded, which is fewer than PTP 1.05 asks.
fn fixed() -> [(u32, u32); 27] {
    let objects = length(keys::SLOTS);
    let persistent = length(keys::PERSISTENT);
    let sessions = length(session::SLOTS);
    let commands = length(COMMANDS.len());
    let major = version(env!("CARGO_PKG_VERSION_MAJOR"));
    let minor = version(env!("CARGO_PKG_VERSION_MINOR"));
    let patch = version(env!("CARGO_PKG_VERSION_PATCH"));
    [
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
        (0x10B, major << 16 | minor),           // FIRMWARE_VERSION_1
        (0x10C, patch),                         // FIRMWARE_VERSION_2
        (0x10D, length(sequence::MOST_DATA)),   // INPUT_BUFFER
        (0x10E, objects),                       // HR_TRANSIENT_MIN
        (0x10F, persistent),                    // HR_PERSISTENT_MIN
        (0x110, sessions),                      // HR_LOADED_MIN
        (0x111, sessions),                      // ACTIVE_SESSIONS_MAX
        (0x112, pcr::COUNT),                    // PCR_COUNT
        (0x113, 3),                             // PCR_SELECT_MIN
        (0x116, length(nv::INDEXES)),           // NV_COUNTERS_MAX
        (0x117, u32::from(nv::LARGEST)),        // NV_INDEX_MAX
        (0x120, 48),                            // MAX_DIGEST
        (0x129, commands),                      // TOTAL_COMMANDS
        (0x12A, commands),                      // LIBRARY_COMMANDS
        (0x12B, 0),                             // VENDOR_COMMANDS
        (0x12C, length(nv::BUFFER)),            // NV_BUFFER_MAX
        (0x12D, 0),                             // MODES: not designed for FIPS 140-2
    ]
}

/// The PCR properties (Part 2 Table 24) and the PCRs that have each, at locality 0, which is the only locality here.
/// Nothing resets a PCR by D-RTM, and none has a policy or an `authValue` of its own, whose properties are left out as
/// that table says.
fn pcr_properties() -> [(u32, [u8; 3]); 4] {
    let select = |has: fn(u32) -> bool| {
        let mut bits = [0; 3];
        for index in (0..pcr::COUNT).filter(|index| has(*index)) {
            if let Some(octet) = bits.get_mut(index as usize / 8) {
                *octet |= 1 << (index % 8);
            }
        }
        bits
    };
    [
        (0x00, select(pcr::state_saved)),             // SAVE
        (0x02, select(pcr::resettable)),              // RESET_L0
        (0x11, select(|index| !pcr::counted(index))), // NO_INCREMENT
        (0x12, [0; 3]),                               // DRTM_RESET
    ]
}

/// `TPMA_PERMANENT.inLockout`.
const IN_LOCKOUT: u32 = 1 << 9;
/// `TPMA_STARTUP_CLEAR`: `phEnable`, `shEnable`, `ehEnable` and `phEnableNV`.
const ENABLES: u32 = 0xF;

/// What the handle listings and the variable properties are read from.
pub(crate) struct Loaded<'a> {
    pub(crate) keys: &'a Keys,
    pub(crate) sessions: &'a Sessions,
    pub(crate) nv: &'a Nv,
    pub(crate) hierarchies: &'a Hierarchies,
    pub(crate) da: &'a Da,
    /// The last `TPM2_Startup` followed a `TPM2_Shutdown`.
    pub(crate) orderly: bool,
}

/// The properties of the variable group, in tag order (`PT_VAR + n`). There is no endorsement seed, so
/// `tpmGeneratedEPS` stays clear. No hierarchy can be disabled, so the four enables are set. The number of further
/// counters (`PT_VAR + 11`) is left out: Part 2 counts orderly ones, which there are none of, and the Part 4 code any.
fn variable(loaded: &Loaded<'_>) -> [(u32, u32); 17] {
    let lockout = if loaded.da.in_lockout() {
        IN_LOCKOUT
    } else {
        0
    };
    let [failed, max, interval, recovery] = loaded.da.properties();
    let sessions = loaded.sessions.handles().count();
    let free_sessions = length(session::SLOTS - sessions);
    let persistent = loaded.keys.persistent_handles().len();
    let orderly = u32::from(loaded.orderly) << 31;
    [
        (0x200, loaded.hierarchies.attributes() | lockout),
        (0x201, ENABLES | orderly),                 // STARTUP_CLEAR
        (0x202, length(loaded.nv.handles().len())), // HR_NV_INDEX
        (0x203, length(sessions)),                  // HR_LOADED
        (0x204, free_sessions),                     // HR_LOADED_AVAIL
        (0x205, length(sessions)),                  // HR_ACTIVE
        (0x206, free_sessions),                     // HR_ACTIVE_AVAIL
        (0x207, length(keys::SLOTS - loaded.keys.handles().len())), // HR_TRANSIENT_AVAIL
        (0x208, length(persistent)),                // HR_PERSISTENT
        (0x209, length(keys::PERSISTENT - persistent)), // HR_PERSISTENT_AVAIL
        (0x20A, length(loaded.nv.counters())),      // NV_COUNTERS
        (0x20D, length(CURVES.len())),              // LOADED_CURVES
        (0x20E, failed),
        (0x20F, max),
        (0x210, interval),
        (0x211, recovery),
        (0x212, 0), // NV_WRITE_RECOVERY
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
            let fixed = fixed();
            let first = first.max(fixed[0].0);
            // Only the group of `first` is returned: groups are 256 tags wide.
            let found = fixed
                .into_iter()
                .chain(variable(loaded))
                .filter(|(tag, _)| *tag >= first && *tag >> 8 == first >> 8);
            answer(capability, page(found, count), |out, (tag, value)| {
                word(out, tag);
                word(out, value);
            })
        }
        CAP_PCR_PROPERTIES => {
            let found = pcr_properties()
                .into_iter()
                .filter(|(tag, _)| *tag >= first);
            answer(capability, page(found, count), |out, (tag, select)| {
                word(out, tag);
                out.push(3);
                out.extend_from_slice(&select);
            })
        }
        CAP_ECC_CURVES => {
            let found = CURVES
                .into_iter()
                .filter(|curve| u32::from(*curve) >= first);
            answer(capability, page(found, count), |out, curve| {
                out.extend_from_slice(&curve.to_be_bytes());
            })
        }
        _ => return Err(in_parameter(RC_VALUE, 1)),
    })
}
