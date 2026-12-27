//! `TPM2_GetCapability`: what the device lists is what it has.
//!
//! `tpmkit` builds the commands and splits the responses. The `TPMA_CC` and `TPMA_ALGORITHM` words are written here as
//! constants from the TCG TPM 2.0 Library Rev 01.59 reference code tables. Nothing is a result about any other TPM.

use tpmkit::constants::{
    Capability, CommandCode, PermanentHandle, ResponseClass, ResponseCode, SessionType, StartupType,
};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;

/// Every command the device implements, as `TPM_CAP_COMMANDS` names it. A new command needs its `TPMA_CC` here.
const COMMANDS: [u32; 59] = [
    0x0440_0120, // EvictControl
    0x0440_0122, // NV_UndefineSpace
    0x02C0_0126, // Clear
    0x0240_0127, // ClearControl
    0x0240_0129, // HierarchyChangeAuth
    0x0240_012A, // NV_DefineSpace
    0x1200_0131, // CreatePrimary
    0x0240_0132, // NV_GlobalWriteLock
    0x0440_0134, // NV_Increment
    0x0440_0135, // NV_SetBits
    0x0440_0136, // NV_Extend
    0x0440_0137, // NV_Write
    0x0440_0138, // NV_WriteLock
    0x0240_0139, // DictionaryAttackLockReset
    0x0240_013A, // DictionaryAttackParameters
    0x0240_013C, // PCR_Event
    0x0240_013D, // PCR_Reset
    0x0300_013E, // SequenceComplete
    0x0040_0142, // IncrementalSelfTest
    0x0040_0143, // SelfTest
    0x0040_0144, // Startup
    0x0040_0145, // Shutdown
    0x0040_0146, // StirRandom
    0x0400_014E, // NV_Read
    0x0440_014F, // NV_ReadLock
    0x0400_0150, // ObjectChangeAuth
    0x0400_0151, // PolicySecret
    0x0200_0153, // Create
    0x0200_0154, // ECDH_ZGen
    0x0200_0155, // HMAC
    0x1200_0157, // Load
    0x1200_015B, // HMAC_Start
    0x0200_015C, // SequenceUpdate
    0x0200_015D, // Sign
    0x0200_015E, // Unseal
    0x0200_0163, // ECDH_KeyGen
    0x0000_0165, // FlushContext
    0x1000_0167, // LoadExternal
    0x0200_0169, // NV_ReadPublic
    0x0200_016A, // PolicyAuthorize
    0x0200_016B, // PolicyAuthValue
    0x0200_016C, // PolicyCommandCode
    0x0200_0171, // PolicyOR
    0x0200_0173, // ReadPublic
    0x1400_0176, // StartAuthSession
    0x0200_0177, // VerifySignature
    0x0000_017A, // GetCapability
    0x0000_017B, // GetRandom
    0x0000_017C, // GetTestResult
    0x0000_017D, // Hash
    0x0000_017E, // PCR_Read
    0x0200_017F, // PolicyPCR
    0x0200_0180, // PolicyRestart
    0x0240_0182, // PCR_Extend
    0x0540_0185, // EventSequenceComplete
    0x1000_0186, // HashSequenceStart
    0x0200_0189, // PolicyGetDigest
    0x0000_018A, // TestParms
    0x0200_018C, // PolicyPassword
];

fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    password: bool,
    parameters: &[u8],
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
    let limits = FramingLimits::unbounded();
    let auth = [AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }];
    let (tag, auth) = if password {
        (SessionsTag::Sessions, &auth[..])
    } else {
        (SessionsTag::NoSessions, &auth[..0])
    };
    let mut command = [0; 512];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let response_handles =
        usize::from(code == CommandCode::START_AUTH_SESSION || code == CommandCode::CREATE_PRIMARY);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok((s.handles.iter().collect(), s.parameters.to_vec())),
        Response::Error(e) => Err(e.code),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, CommandCode::STARTUP, &[], false, &clear).unwrap();
    device
}

fn ask(
    device: &mut Device,
    capability: u32,
    first: u32,
    count: u32,
) -> Result<Vec<u8>, ResponseCode> {
    let parameters: Vec<u8> = [capability, first, count]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let code = CommandCode::GET_CAPABILITY;
    exchange(device, code, &[], false, &parameters).map(|(_, p)| p)
}

/// `moreData` and the entries of a reply that succeeded.
fn list<T>(
    device: &mut Device,
    capability: Capability,
    first: u32,
    count: u32,
    entry: impl Fn(&mut Reader<'_>) -> T,
) -> (bool, Vec<T>) {
    let reply = ask(device, capability.0, first, count).unwrap();
    let mut r = Reader::new(&reply);
    let more = r.u8().unwrap();
    assert!(more < 2, "moreData is YES or NO");
    assert_eq!(r.u32().unwrap(), capability.0);
    let n = r.u32().unwrap();
    let entries = (0..n).map(|_| entry(&mut r)).collect();
    r.finish().unwrap();
    (more == 1, entries)
}

fn commands(device: &mut Device, first: u32, count: u32) -> (bool, Vec<u32>) {
    list(device, Capability::COMMANDS, first, count, |r| {
        r.u32().unwrap()
    })
}

fn handles(device: &mut Device, first: u32, count: u32) -> (bool, Vec<u32>) {
    list(device, Capability::HANDLES, first, count, |r| {
        r.u32().unwrap()
    })
}

fn all(device: &mut Device, first: u32) -> Vec<u32> {
    let (more, found) = handles(device, first, 100);
    assert!(!more);
    found
}

fn algorithms(device: &mut Device, first: u32, count: u32) -> (bool, Vec<(u16, u32)>) {
    list(device, Capability::ALGS, first, count, |r| {
        (r.u16().unwrap(), r.u32().unwrap())
    })
}

fn parameter(code: u8, number: u8) -> ResponseClass {
    ResponseClass::Parameter { code, number }
}

#[test]
fn the_commands_are_listed_with_their_attributes() {
    let mut device = started();
    assert_eq!(commands(&mut device, 0, 1000), (false, COMMANDS.to_vec()));
    // From a command code, or the next one above it.
    for first in [0x142, 0x13F] {
        assert_eq!(
            commands(&mut device, first, 2),
            (true, COMMANDS[18..20].to_vec()),
            "{first:#x}"
        );
    }
    assert_eq!(commands(&mut device, 0x18C, 1), (false, vec![COMMANDS[58]]));
    assert_eq!(commands(&mut device, 0x18D, 9), (false, Vec::new()));
    assert_eq!(commands(&mut device, 0, 0), (true, Vec::new()));
}

/// A command the device takes has to be in the list, and the other way about.
#[test]
fn a_command_is_taken_if_and_only_if_it_is_listed() {
    let listed: Vec<u32> = commands(&mut started(), 0, 1000)
        .1
        .iter()
        .map(|cca| cca & 0xFFFF)
        .collect();
    assert_ne!(listed, [] as [u32; 0]);
    // The whole range of TPM_CC, well past the last the library defines, and the vendor bit.
    for code in (0..0x1000).chain(0x2000_0000..0x2000_1000) {
        let mut command = vec![0x80, 0x01, 0, 0, 0, 10];
        command.extend_from_slice(&u32::to_be_bytes(code));
        let reply = started().execute(&command);
        let refused = reply[6..10] == [0, 0, 0x01, 0x43];
        assert_eq!(refused, !listed.contains(&code), "command {code:#x}");
    }
}

#[test]
fn the_algorithms_are_those_a_command_takes() {
    let mut device = started();
    let expected = [
        (0x0005, 0x104), // HMAC
        (0x0006, 0x002), // AES
        (0x0008, 0x30C), // KEYEDHASH
        (0x000A, 0x006), // XOR
        (0x000B, 0x004), // SHA256
        (0x000C, 0x004), // SHA384
        (0x0018, 0x501), // ECDSA
        (0x0019, 0x401), // ECDH
        (0x0023, 0x009), // ECC
        (0x0043, 0x202), // CFB
    ];
    assert_eq!(algorithms(&mut device, 0, 100), (false, expected.to_vec()));
    assert_eq!(
        algorithms(&mut device, 0x000C, 2),
        (true, expected[5..7].to_vec())
    );
    assert_eq!(
        algorithms(&mut device, 0x0009, 1),
        (true, expected[3..4].to_vec())
    );
    assert_eq!(algorithms(&mut device, 0, 0), (true, Vec::new()));
    // Past the last, and a property that would be SHA256 if it were cut to 16 bits.
    for first in [0x0044, 0x0001_000B] {
        assert_eq!(algorithms(&mut device, first, 9), (false, Vec::new()));
    }
}

#[test]
fn the_pcr_allocation_is_both_banks_whole() {
    let mut device = started();
    let bank = |r: &mut Reader<'_>| {
        let alg = r.u16().unwrap();
        assert_eq!(r.u8().unwrap(), 3);
        (alg, r.bytes(3).unwrap().to_vec())
    };
    let expected = vec![(0x000B, vec![0xFF; 3]), (0x000C, vec![0xFF; 3])];
    for count in [1, 100] {
        assert_eq!(
            list(&mut device, Capability::PCRS, 0, count, bank),
            (false, expected.clone())
        );
    }
    assert_eq!(
        list(&mut device, Capability::PCRS, 0, 0, bank),
        (true, Vec::new())
    );
    let refused = ask(&mut device, Capability::PCRS.0, 1, 1).unwrap_err();
    assert_eq!(refused.decode(), parameter(4, 2));
}

#[test]
fn the_pcr_and_permanent_handles_are_fixed() {
    let mut device = started();
    assert_eq!(all(&mut device, 0), (0..24).collect::<Vec<_>>());
    assert_eq!(handles(&mut device, 22, 1), (true, vec![22]));
    assert_eq!(all(&mut device, 22), [22, 23]);
    assert_eq!(all(&mut device, 24), Vec::<u32>::new());
    assert_eq!(handles(&mut device, 0, 0), (true, Vec::new()));
    let permanent = [
        0x4000_0001,
        0x4000_0007,
        0x4000_0009,
        0x4000_000A,
        0x4000_000B,
        0x4000_000C,
    ];
    assert_eq!(all(&mut device, 0x4000_0000), permanent);
    assert_eq!(all(&mut device, 0x4000_0008), permanent[2..]);
}

fn start_session(device: &mut Device, kind: SessionType) -> u32 {
    let mut p = vec![0, 16];
    p.extend_from_slice(&[7; 16]);
    // No salt, the type, no symmetric algorithm, SHA-256.
    p.extend_from_slice(&[0, 0, kind.0, 0, 0x10, 0, 0x0B]);
    let null = PermanentHandle::NULL.0;
    let code = CommandCode::START_AUTH_SESSION;
    exchange(device, code, &[null, null], false, &p).unwrap().0[0]
}

fn flush(device: &mut Device, handle: u32) {
    let code = CommandCode::FLUSH_CONTEXT;
    exchange(device, code, &[], false, &handle.to_be_bytes()).unwrap();
}

#[test]
fn loaded_sessions_are_listed_in_slot_order_with_their_types() {
    let mut device = started();
    assert_eq!(all(&mut device, 0x0200_0000), Vec::<u32>::new());
    let policy = start_session(&mut device, SessionType::POLICY);
    let hmac = start_session(&mut device, SessionType::HMAC);
    let trial = start_session(&mut device, SessionType::TRIAL);
    assert_eq!(
        [policy, hmac, trial],
        [0x0300_0000, 0x0200_0001, 0x0300_0002]
    );
    assert_eq!(all(&mut device, 0x0200_0000), [policy, hmac, trial]);
    // The property's low octets name the slot to start at.
    assert_eq!(handles(&mut device, 0x0200_0001, 1), (true, vec![hmac]));
    assert_eq!(all(&mut device, 0x0200_0002), [trial]);
    // Saved contexts: there are none.
    assert_eq!(all(&mut device, 0x0300_0000), Vec::<u32>::new());
    flush(&mut device, hmac);
    assert_eq!(all(&mut device, 0x0200_0000), [policy, trial]);
}

/// A storage primary under the owner.
fn create_primary(device: &mut Device) -> u32 {
    let mut template = vec![0, 0x23, 0, 0x0B, 0, 0x03, 0x04, 0x72, 0, 0];
    // AES, 128, CFB; no scheme; P-256; no KDF; an empty point.
    template.extend_from_slice(&[0, 6, 0, 128, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10, 0, 0, 0, 0]);
    let mut p = vec![0, 4, 0, 0, 0, 0, 0];
    p.push(u8::try_from(template.len()).unwrap());
    p.extend_from_slice(&template);
    p.extend_from_slice(&[0; 6]);
    let code = CommandCode::CREATE_PRIMARY;
    exchange(device, code, &[OWNER], true, &p).unwrap().0[0]
}

#[test]
fn loaded_objects_are_listed_until_flushed() {
    let mut device = started();
    assert_eq!(all(&mut device, 0x8000_0000), Vec::<u32>::new());
    let first = create_primary(&mut device);
    let second = create_primary(&mut device);
    assert_eq!(all(&mut device, 0x8000_0000), [first, second]);
    assert_eq!(handles(&mut device, 0x8000_0000, 1), (true, vec![first]));
    assert_eq!(all(&mut device, first + 1), [second]);
    flush(&mut device, first);
    assert_eq!(all(&mut device, 0x8000_0000), [second]);
    // Loaded objects are not persistent ones.
    assert_eq!(all(&mut device, 0x8100_0000), Vec::<u32>::new());
}

#[test]
fn nv_indexes_are_listed_in_handle_order() {
    let mut device = started();
    assert_eq!(all(&mut device, 0x0100_0000), Vec::<u32>::new());
    for handle in [0x0100_0009_u32, 0x0100_0002] {
        // An empty auth, then TPMS_NV_PUBLIC: owner read and write, no policy, eight octets.
        let mut p = vec![0, 0, 0, 14];
        p.extend_from_slice(&handle.to_be_bytes());
        p.extend_from_slice(&[0, 0x0B, 0, 0x02, 0, 0x02, 0, 0, 0, 8]);
        let code = CommandCode::NV_DEFINE_SPACE;
        exchange(&mut device, code, &[OWNER], true, &p).unwrap();
    }
    assert_eq!(all(&mut device, 0x0100_0000), [0x0100_0002, 0x0100_0009]);
    assert_eq!(
        handles(&mut device, 0x0100_0000, 1),
        (true, vec![0x0100_0002])
    );
    assert_eq!(all(&mut device, 0x0100_0003), [0x0100_0009]);
}

#[test]
fn a_handle_type_or_capability_that_does_not_exist_here_is_refused() {
    let mut device = started();
    for kind in [0x04, 0x41, 0x90, 0xFF_u32] {
        let refused = ask(&mut device, Capability::HANDLES.0, kind << 24, 1).unwrap_err();
        assert_eq!(refused.base_name(), Some("TPM_RC_HANDLE"), "{kind:#x}");
        assert_eq!(refused.decode(), parameter(0x0B, 2), "{kind:#x}");
    }
    // PP and audit commands, policies, ACT, and past them.
    for capability in [3, 4, 9, 10, 11, 0x100] {
        let refused = ask(&mut device, capability, 0, 1).unwrap_err();
        assert_eq!(refused.decode(), parameter(4, 1), "{capability}");
    }
}

fn properties(device: &mut Device, first: u32) -> Vec<(u32, u32)> {
    let entry = |r: &mut Reader<'_>| (r.u32().unwrap(), r.u32().unwrap());
    let (more, found) = list(device, Capability::TPM_PROPERTIES, first, 100, entry);
    assert!(!more);
    found
}

#[test]
fn the_fixed_properties_are_the_limits_of_this_device() {
    let number = |text: &str| text.parse::<u32>().unwrap();
    let major = number(env!("CARGO_PKG_VERSION_MAJOR"));
    let firmware = major << 16 | number(env!("CARGO_PKG_VERSION_MINOR"));
    let commands = u32::try_from(COMMANDS.len()).unwrap();
    // Tag numbers as the Part 4 defines give them.
    let expected = [
        (0x10B, firmware),
        (0x10C, number(env!("CARGO_PKG_VERSION_PATCH"))),
        (0x10D, 1024), // INPUT_BUFFER
        (0x10E, 3),    // HR_TRANSIENT_MIN
        (0x10F, 7),    // HR_PERSISTENT_MIN
        (0x110, 3),    // HR_LOADED_MIN
        (0x111, 3),    // ACTIVE_SESSIONS_MAX
        (0x112, 24),   // PCR_COUNT
        (0x113, 3),    // PCR_SELECT_MIN
        (0x116, 8),    // NV_COUNTERS_MAX
        (0x117, 2048), // NV_INDEX_MAX
        (0x120, 48),   // MAX_DIGEST
        (0x129, commands),
        (0x12A, commands),
        (0x12B, 0),    // VENDOR_COMMANDS
        (0x12C, 1024), // NV_BUFFER_MAX
        (0x12D, 0),    // MODES
    ];
    assert_eq!(properties(&mut started(), 0x10A), expected);
}

fn variable(device: &mut Device) -> Vec<(u32, u32)> {
    properties(device, 0x200)
}

fn value(device: &mut Device, tag: u32) -> u32 {
    let found = variable(device);
    found.iter().find(|(t, _)| *t == tag).unwrap().1
}

#[test]
fn the_variable_properties_count_what_is_there() {
    let mut device = started();
    let tags: Vec<u32> = variable(&mut device).iter().map(|(tag, _)| *tag).collect();
    let expected = [
        0x200, 0x201, 0x202, 0x203, 0x204, 0x205, 0x206, 0x207, 0x208, 0x209,
    ];
    assert_eq!(tags[..10], expected);
    assert_eq!(
        tags[10..],
        [0x20A, 0x20D, 0x20E, 0x20F, 0x210, 0x211, 0x212]
    );
    let counts = |device: &mut Device| {
        [
            0x202, 0x203, 0x204, 0x205, 0x206, 0x207, 0x208, 0x209, 0x20A,
        ]
        .map(|t| value(device, t))
    };
    assert_eq!(counts(&mut device), [0, 0, 3, 0, 3, 3, 0, 7, 0]);
    assert_eq!(value(&mut device, 0x20D), 1);
    assert_eq!(value(&mut device, 0x212), 0);

    start_session(&mut device, SessionType::HMAC);
    let object = create_primary(&mut device);
    let mut evict = object.to_be_bytes().to_vec();
    evict.extend_from_slice(&0x8100_0001_u32.to_be_bytes());
    let persistent = 0x8100_0001_u32.to_be_bytes();
    let code = CommandCode::EVICT_CONTROL;
    exchange(&mut device, code, &[OWNER, object], true, &persistent).unwrap();
    // An ordinary index and a counter (TPM_NT 1 in bits 4 to 7).
    for (handle, kind) in [(0x0100_0001_u32, 0), (0x0100_0002, 0x10)] {
        let mut p = vec![0, 0, 0, 14];
        p.extend_from_slice(&handle.to_be_bytes());
        p.extend_from_slice(&[0, 0x0B, 0, 0x02, 0, 0x02 | kind, 0, 0, 0, 8]);
        let code = CommandCode::NV_DEFINE_SPACE;
        exchange(&mut device, code, &[OWNER], true, &p).unwrap();
    }
    assert_eq!(counts(&mut device), [2, 1, 2, 1, 2, 2, 1, 6, 1]);
}

/// `TPMA_STARTUP_CLEAR`: the four enables, and `orderly` in bit 31.
#[test]
fn a_startup_says_whether_a_shutdown_came_before_it() {
    let mut device = started();
    assert_eq!(value(&mut device, 0x201), 0xF);
    let clear = StartupType::CLEAR.0.to_be_bytes();
    for orderly in [true, false] {
        if orderly {
            exchange(&mut device, CommandCode::SHUTDOWN, &[], false, &clear).unwrap();
        }
        device.tpm_init();
        exchange(&mut device, CommandCode::STARTUP, &[], false, &clear).unwrap();
        let expected = if orderly { 0x8000_000F } else { 0xF };
        assert_eq!(value(&mut device, 0x201), expected);
    }
}

#[test]
fn the_pcr_properties_are_those_of_locality_0() {
    let mut device = started();
    let entry = |r: &mut Reader<'_>| {
        let tag = r.u32().unwrap();
        assert_eq!(r.u8().unwrap(), 3);
        (tag, r.bytes(3).unwrap().to_vec())
    };
    let ask = |device: &mut Device, first, count| {
        list(device, Capability::PCR_PROPERTIES, first, count, entry)
    };
    let expected = vec![
        (0x00, vec![0xFF, 0xFF, 0]), // SAVE: 0 to 15
        (0x02, vec![0, 0, 0x81]),    // RESET_L0: 16 and 23
        (0x11, vec![0, 0, 0xE1]),    // NO_INCREMENT: 16 and 21 to 23
        (0x12, vec![0, 0, 0]),       // DRTM_RESET: none
    ];
    assert_eq!(ask(&mut device, 0, 100), (false, expected.clone()));
    // A property that is not listed gives the next one.
    assert_eq!(ask(&mut device, 1, 1), (true, expected[1..2].to_vec()));
    assert_eq!(ask(&mut device, 0x13, 9), (false, Vec::new()));
}

#[test]
fn the_one_curve_is_p256() {
    let mut device = started();
    let curve = |r: &mut Reader<'_>| r.u16().unwrap();
    let mut ask = |first, count| list(&mut device, Capability::ECC_CURVES, first, count, curve);
    assert_eq!(ask(0, 100), (false, vec![3]));
    assert_eq!(ask(3, 1), (false, vec![3]));
    assert_eq!(ask(0, 0), (true, Vec::new()));
    assert_eq!(ask(4, 9), (false, Vec::new()));
    assert_eq!(ask(0x1_0000, 9), (false, Vec::new()));
}
