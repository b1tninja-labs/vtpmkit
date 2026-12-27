//! NV locks and the attributes that a TPM Reset or Restart acts on, with `tpmkit` building the commands.
//!
//! Basis: Library Rev 01.59 Part 2 `TPMA_NV`, Part 3 31.11, 31.12 and 31.14, Part 1 37.2.4; `TPMS_NV_PUBLIC` and the
//! Names are laid out here from Part 2. Nothing is a result about any other TPM.

use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const PLATFORM: u32 = 0x4000_000C;
const INDEX: u32 = 0x0100_0001;

const PPWRITE_NOT_TAKEN: u32 = 1;
const OWNERWRITE: u32 = 1 << 1;
const AUTHWRITE: u32 = 1 << 2;
const COUNTER: u32 = 0x1 << 4;
const BITS: u32 = 0x2 << 4;
const EXTEND: u32 = 0x4 << 4;
const WRITELOCKED: u32 = 1 << 11;
const WRITEDEFINE: u32 = 1 << 13;
const WRITE_STCLEAR: u32 = 1 << 14;
const GLOBALLOCK: u32 = 1 << 15;
const OWNERREAD: u32 = 1 << 17;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const ORDERLY: u32 = 1 << 26;
const CLEAR_STCLEAR: u32 = 1 << 27;
const READLOCKED: u32 = 1 << 28;
const WRITTEN: u32 = 1 << 29;
const PLATFORMCREATE: u32 = 1 << 30;
const READ_STCLEAR: u32 = 1 << 31;
const BY_OWNER: u32 = OWNERWRITE | OWNERREAD;

const LOCKED: u32 = 0x148;
/// `TPM_RC_ATTRIBUTES` of the second handle.
const NOT_LOCKABLE: u32 = 0x282;

fn sized(contents: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(contents.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(contents);
    out
}

fn public(handle: u32, attributes: u32, size: u16) -> Vec<u8> {
    let mut p = handle.to_be_bytes().to_vec();
    p.extend_from_slice(&[0, 0x0B]);
    p.extend_from_slice(&attributes.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&size.to_be_bytes());
    p
}

/// A command with a password session for its first handle, if it has a password.
fn send(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    password: Option<&[u8]>,
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let limits = FramingLimits::unbounded();
    let auth: Vec<AuthorizationCommand<'_>> = password
        .into_iter()
        .map(|hmac| AuthorizationCommand {
            session_handle: PermanentHandle::RS_PW.0,
            nonce: &[],
            attributes: 0,
            hmac,
        })
        .collect();
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = [0; 2048];
    let n = build_command(&mut command, tag, code, handles, &auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 0, &limits).unwrap() {
        Response::Success(s) => Ok(s.parameters.to_vec()),
        Response::Error(e) => Err(e.code.0),
    }
}

fn startup(device: &mut Device, kind: StartupType) -> Result<(), u32> {
    let kind = kind.0.to_be_bytes();
    send(device, CommandCode::STARTUP, &[], None, &kind).map(|_| ())
}

fn shutdown(device: &mut Device) {
    let state = StartupType::STATE.0.to_be_bytes();
    send(device, CommandCode::SHUTDOWN, &[], None, &state).unwrap();
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Cycle {
    Reset,
    Restart,
    Resume,
}

fn cycle(device: &mut Device, kind: Cycle) {
    if kind != Cycle::Reset {
        shutdown(device);
    }
    device.tpm_init();
    let kind = if kind == Cycle::Resume {
        StartupType::STATE
    } else {
        StartupType::CLEAR
    };
    startup(device, kind).unwrap();
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR).unwrap();
    device
}

fn define(device: &mut Device, handle: u32, attributes: u32, size: u16) -> Result<(), u32> {
    let by = if attributes & PLATFORMCREATE == 0 {
        OWNER
    } else {
        PLATFORM
    };
    let parameters = [sized(b"pin"), sized(&public(handle, attributes, size))].concat();
    let code = CommandCode::NV_DEFINE_SPACE;
    send(device, code, &[by], Some(b""), &parameters).map(|_| ())
}

/// An owner-authorized command on an index.
fn owner(
    device: &mut Device,
    code: CommandCode,
    handle: u32,
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    send(device, code, &[OWNER, handle], Some(b""), parameters)
}

fn write(device: &mut Device, handle: u32, data: &[u8]) -> Result<(), u32> {
    let parameters = [sized(data), vec![0, 0]].concat();
    owner(device, CommandCode::NV_WRITE, handle, &parameters).map(|_| ())
}

fn read(device: &mut Device, handle: u32, size: u16) -> Result<Vec<u8>, u32> {
    let parameters = [size.to_be_bytes(), [0, 0]].concat();
    let reply = owner(device, CommandCode::NV_READ, handle, &parameters)?;
    Ok(reply[2..].to_vec())
}

fn write_lock(device: &mut Device, handle: u32) -> Result<(), u32> {
    owner(device, CommandCode::NV_WRITE_LOCK, handle, &[]).map(|_| ())
}

fn read_lock(device: &mut Device, handle: u32) -> Result<(), u32> {
    owner(device, CommandCode::NV_READ_LOCK, handle, &[]).map(|_| ())
}

fn global_lock(device: &mut Device, by: u32) -> Result<(), u32> {
    let code = CommandCode::NV_GLOBAL_WRITE_LOCK;
    send(device, code, &[by], Some(b""), &[]).map(|_| ())
}

/// The attributes of an index, having checked that its Name is that of its public area.
fn attributes(device: &mut Device, handle: u32) -> u32 {
    let code = CommandCode::NV_READ_PUBLIC;
    let reply = send(device, code, &[handle], None, &[]).unwrap();
    let mut r = Reader::new(&reply);
    let mut take = || {
        let n = usize::from(r.u16().unwrap());
        r.bytes(n).unwrap().to_vec()
    };
    let (area, name) = (take(), take());
    assert_eq!(name, [&[0, 0x0B][..], &Sha256::digest(&area)].concat());
    u32::from_be_bytes(area[6..10].try_into().unwrap())
}

#[test]
fn a_write_lock_needs_an_attribute_that_allows_it() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | GLOBALLOCK | READ_STCLEAR, 8).unwrap();
    assert_eq!(write_lock(&mut device, INDEX), Err(NOT_LOCKABLE));
    assert_eq!(
        attributes(&mut device, INDEX),
        BY_OWNER | GLOBALLOCK | READ_STCLEAR
    );
    write(&mut device, INDEX, b"x").unwrap();
    // Locked by another means, it is no error to lock it.
    global_lock(&mut device, OWNER).unwrap();
    write_lock(&mut device, INDEX).unwrap();
}

#[test]
fn a_locked_index_takes_no_update_of_any_type() {
    for (kind, size, code, parameters) in [
        (
            0,
            8,
            CommandCode::NV_WRITE,
            [sized(b"x"), vec![0, 0]].concat(),
        ),
        (COUNTER, 8, CommandCode::NV_INCREMENT, Vec::new()),
        (BITS, 8, CommandCode::NV_SET_BITS, vec![1; 8]),
        (EXTEND, 32, CommandCode::NV_EXTEND, sized(b"x")),
    ] {
        let mut device = started();
        let given = BY_OWNER | WRITE_STCLEAR | kind;
        define(&mut device, INDEX, given, size).unwrap();
        owner(&mut device, code, INDEX, &parameters).unwrap();
        let held = read(&mut device, INDEX, size).unwrap();
        write_lock(&mut device, INDEX).unwrap();
        assert_eq!(
            attributes(&mut device, INDEX),
            given | WRITTEN | WRITELOCKED
        );
        assert_eq!(owner(&mut device, code, INDEX, &parameters), Err(LOCKED));
        // Another type's command says the lock first too.
        let other = if kind == COUNTER {
            owner(&mut device, CommandCode::NV_SET_BITS, INDEX, &[0; 8])
        } else {
            owner(&mut device, CommandCode::NV_INCREMENT, INDEX, &[])
        };
        assert_eq!(other, Err(LOCKED));
        assert_eq!(read(&mut device, INDEX, size).unwrap(), held);
        write_lock(&mut device, INDEX).unwrap();
    }
}

#[test]
fn how_long_a_write_lock_holds() {
    use Cycle::{Reset, Restart, Resume};
    // The attributes, whether the index is written, and whether the lock outlasts a Reset or Restart.
    for (given, written, stays) in [
        (WRITE_STCLEAR, true, false),
        (WRITE_STCLEAR, false, false),
        (WRITEDEFINE, true, true),
        (WRITEDEFINE, false, false),
        (WRITEDEFINE | WRITE_STCLEAR, true, true),
        (WRITE_STCLEAR | GLOBALLOCK, true, false),
    ] {
        for kind in [Reset, Restart, Resume] {
            let mut device = started();
            define(&mut device, INDEX, BY_OWNER | given, 8).unwrap();
            if written {
                write(&mut device, INDEX, b"x").unwrap();
            }
            write_lock(&mut device, INDEX).unwrap();
            cycle(&mut device, kind);
            let locked = stays || kind == Resume;
            let now = attributes(&mut device, INDEX);
            assert_eq!(
                now & WRITELOCKED != 0,
                locked,
                "{given:#x} {written} {kind:?}"
            );
            let expected = if locked { Err(LOCKED) } else { Ok(()) };
            assert_eq!(write(&mut device, INDEX, b"y"), expected);
        }
    }
}

#[test]
fn a_read_lock_holds_until_a_reset_or_restart() {
    for kind in [Cycle::Reset, Cycle::Restart, Cycle::Resume] {
        let mut device = started();
        let given = BY_OWNER | READ_STCLEAR;
        define(&mut device, INDEX, given, 4).unwrap();
        define(&mut device, INDEX + 1, BY_OWNER, 4).unwrap();
        assert_eq!(read_lock(&mut device, INDEX + 1), Err(NOT_LOCKABLE));
        // An index not yet written may be locked, and then says so to the owner before saying it is unwritten.
        read_lock(&mut device, INDEX).unwrap();
        assert_eq!(attributes(&mut device, INDEX), given | READLOCKED);
        assert_eq!(read(&mut device, INDEX, 4), Err(LOCKED));
        read_lock(&mut device, INDEX).unwrap();
        write(&mut device, INDEX, b"data").unwrap();
        assert_eq!(read(&mut device, INDEX, 4), Err(LOCKED));
        cycle(&mut device, kind);
        if kind == Cycle::Resume {
            assert_eq!(read(&mut device, INDEX, 4), Err(LOCKED));
        } else {
            assert_eq!(attributes(&mut device, INDEX), given | WRITTEN);
            assert_eq!(read(&mut device, INDEX, 4).unwrap(), b"data");
        }
    }
}

#[test]
fn a_lock_is_authorized_as_its_direction_is() {
    let mut device = started();
    let locks = WRITE_STCLEAR | READ_STCLEAR | NO_DA;
    define(&mut device, INDEX, OWNERWRITE | AUTHREAD | locks, 8).unwrap();
    define(&mut device, INDEX + 1, AUTHWRITE | OWNERREAD | locks, 8).unwrap();
    // NV_AUTHORIZATION of the owner, AUTH_UNAVAILABLE of the index.
    assert_eq!(read_lock(&mut device, INDEX), Err(0x149));
    assert_eq!(write_lock(&mut device, INDEX + 1), Err(0x149));
    for (code, index) in [
        (CommandCode::NV_WRITE_LOCK, INDEX),
        (CommandCode::NV_READ_LOCK, INDEX + 1),
    ] {
        let refused = send(&mut device, code, &[index, index], Some(b"pin"), &[]);
        assert_eq!(refused, Err(0x12F));
    }
    for (code, index, bit) in [
        (CommandCode::NV_READ_LOCK, INDEX, READLOCKED),
        (CommandCode::NV_WRITE_LOCK, INDEX + 1, WRITELOCKED),
    ] {
        // TPM_RC_BAD_AUTH of the first session.
        let refused = send(&mut device, code, &[index, index], Some(b"pim"), &[]);
        assert_eq!(refused, Err(0x9A2));
        assert_eq!(attributes(&mut device, index) & bit, 0);
        let refused = send(&mut device, code, &[index, index], None, &[]);
        assert_eq!(refused, Err(0x125));
        send(&mut device, code, &[index, index], Some(b"pin"), &[]).unwrap();
        assert_ne!(attributes(&mut device, index) & bit, 0);
    }
}

#[test]
fn the_global_lock_takes_every_index_that_asks_for_it() {
    let mut device = started();
    let platforms = BY_OWNER | GLOBALLOCK | PLATFORMCREATE;
    define(&mut device, INDEX, BY_OWNER | GLOBALLOCK, 8).unwrap();
    define(&mut device, INDEX + 1, BY_OWNER | WRITEDEFINE, 8).unwrap();
    define(&mut device, INDEX + 2, platforms, 8).unwrap();
    define(&mut device, INDEX + 3, BY_OWNER | GLOBALLOCK | ORDERLY, 8).unwrap();
    assert_eq!(global_lock(&mut device, 0x4000_000A), Err(0x184));
    let code = CommandCode::NV_GLOBAL_WRITE_LOCK;
    assert_eq!(
        send(&mut device, code, &[OWNER], Some(b"no"), &[]),
        Err(0x9A2)
    );
    assert_eq!(
        send(&mut device, code, &[OWNER], Some(b""), &[0]),
        Err(0x095)
    );
    write(&mut device, INDEX, b"x").unwrap();
    global_lock(&mut device, OWNER).unwrap();
    for (n, locked) in [(0, true), (1, false), (2, true), (3, true)] {
        let now = attributes(&mut device, INDEX + n);
        assert_eq!(now & WRITELOCKED != 0, locked, "index {n}");
    }
    // Not one defined afterwards, until the command is given again.
    define(&mut device, INDEX + 4, BY_OWNER | GLOBALLOCK, 8).unwrap();
    write(&mut device, INDEX + 4, b"x").unwrap();
    global_lock(&mut device, PLATFORM).unwrap();
    assert_eq!(write(&mut device, INDEX + 4, b"y"), Err(LOCKED));
    cycle(&mut device, Cycle::Restart);
    write(&mut device, INDEX, b"y").unwrap();
}

#[test]
fn a_global_lock_on_a_written_writedefine_index_is_for_good() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | GLOBALLOCK | WRITEDEFINE, 8).unwrap();
    write(&mut device, INDEX, b"x").unwrap();
    global_lock(&mut device, OWNER).unwrap();
    cycle(&mut device, Cycle::Reset);
    assert_eq!(write(&mut device, INDEX, b"y"), Err(LOCKED));
}

#[test]
fn a_clear_on_startup_index_is_unwritten_and_zero_after_a_reset_or_restart() {
    for kind in [Cycle::Reset, Cycle::Restart, Cycle::Resume] {
        let mut device = started();
        let given = BY_OWNER | CLEAR_STCLEAR | WRITE_STCLEAR;
        define(&mut device, INDEX, given, 4).unwrap();
        define(&mut device, INDEX + 1, BY_OWNER | CLEAR_STCLEAR | BITS, 8).unwrap();
        define(
            &mut device,
            INDEX + 2,
            BY_OWNER | CLEAR_STCLEAR | EXTEND,
            32,
        )
        .unwrap();
        write(&mut device, INDEX, b"data").unwrap();
        write_lock(&mut device, INDEX).unwrap();
        let bits = 1u64.to_be_bytes();
        owner(&mut device, CommandCode::NV_SET_BITS, INDEX + 1, &bits).unwrap();
        owner(&mut device, CommandCode::NV_EXTEND, INDEX + 2, &sized(b"a")).unwrap();
        let extended = read(&mut device, INDEX + 2, 32).unwrap();
        cycle(&mut device, kind);
        if kind == Cycle::Resume {
            assert_eq!(read(&mut device, INDEX, 4).unwrap(), b"data");
            assert_eq!(write(&mut device, INDEX, b"x"), Err(LOCKED));
            continue;
        }
        assert_eq!(attributes(&mut device, INDEX), given);
        assert_eq!(read(&mut device, INDEX, 4), Err(0x14A));
        write(&mut device, INDEX, b"x").unwrap();
        assert_eq!(read(&mut device, INDEX, 4).unwrap(), b"x\0\0\0");
        let bits = 2u64.to_be_bytes();
        owner(&mut device, CommandCode::NV_SET_BITS, INDEX + 1, &bits).unwrap();
        assert_eq!(read(&mut device, INDEX + 1, 8).unwrap(), bits);
        owner(&mut device, CommandCode::NV_EXTEND, INDEX + 2, &sized(b"a")).unwrap();
        assert_eq!(read(&mut device, INDEX + 2, 32).unwrap(), extended);
    }
}

#[test]
fn an_orderly_index_is_forgotten_by_a_reset_only() {
    for kind in [Cycle::Reset, Cycle::Restart, Cycle::Resume] {
        let mut device = started();
        define(&mut device, INDEX, BY_OWNER | ORDERLY, 4).unwrap();
        define(&mut device, INDEX + 1, BY_OWNER, 4).unwrap();
        write(&mut device, INDEX, b"data").unwrap();
        write(&mut device, INDEX + 1, b"data").unwrap();
        cycle(&mut device, kind);
        assert_eq!(read(&mut device, INDEX + 1, 4).unwrap(), b"data");
        if kind == Cycle::Reset {
            assert_eq!(attributes(&mut device, INDEX), BY_OWNER | ORDERLY);
            assert_eq!(read(&mut device, INDEX, 4), Err(0x14A));
        } else {
            assert_eq!(read(&mut device, INDEX, 4).unwrap(), b"data");
        }
    }
}

#[test]
fn an_update_of_an_orderly_index_voids_the_saved_state() {
    for (kind, size, code, parameters) in [
        (
            0,
            8,
            CommandCode::NV_WRITE,
            [sized(b"x"), vec![0, 0]].concat(),
        ),
        (BITS, 8, CommandCode::NV_SET_BITS, vec![1; 8]),
        (EXTEND, 32, CommandCode::NV_EXTEND, sized(b"x")),
    ] {
        for orderly in [0, ORDERLY] {
            let mut device = started();
            define(&mut device, INDEX, BY_OWNER | kind | orderly, size).unwrap();
            shutdown(&mut device);
            owner(&mut device, code, INDEX, &parameters).unwrap();
            device.tpm_init();
            let resumed = startup(&mut device, StartupType::STATE);
            let expected = if orderly == 0 { Ok(()) } else { Err(0x1C4) };
            assert_eq!(resumed, expected, "{kind:#x} {orderly:#x}");
        }
    }
    // A lock changes attributes and no data, and voids nothing.
    let mut device = started();
    let given = BY_OWNER | ORDERLY | WRITE_STCLEAR | READ_STCLEAR;
    define(&mut device, INDEX, given, 8).unwrap();
    shutdown(&mut device);
    write_lock(&mut device, INDEX).unwrap();
    read_lock(&mut device, INDEX).unwrap();
    device.tpm_init();
    startup(&mut device, StartupType::STATE).unwrap();
    assert_eq!(
        attributes(&mut device, INDEX),
        given | WRITELOCKED | READLOCKED
    );
}

#[test]
fn definitions_that_the_locks_refuse() {
    let mut device = started();
    for (given, size) in [
        (WRITELOCKED, 8),
        (READLOCKED, 8),
        (CLEAR_STCLEAR | WRITEDEFINE, 8),
        (COUNTER | CLEAR_STCLEAR, 8),
        (COUNTER | ORDERLY, 8),
        (PPWRITE_NOT_TAKEN, 8),
    ] {
        let refused = define(&mut device, INDEX, BY_OWNER | given, size);
        // TPM_RC_ATTRIBUTES of the second parameter.
        assert_eq!(refused, Err(0x2C2), "{given:#x}");
    }
    let locks = WRITEDEFINE | WRITE_STCLEAR | GLOBALLOCK | READ_STCLEAR;
    define(&mut device, INDEX, BY_OWNER | COUNTER | locks, 8).unwrap();
}

#[test]
fn a_lock_command_with_parameters_locks_nothing() {
    let mut device = started();
    let given = BY_OWNER | WRITE_STCLEAR | READ_STCLEAR;
    define(&mut device, INDEX, given, 8).unwrap();
    for code in [CommandCode::NV_WRITE_LOCK, CommandCode::NV_READ_LOCK] {
        assert_eq!(owner(&mut device, code, INDEX, &[0]), Err(0x095));
    }
    assert_eq!(attributes(&mut device, INDEX), given);
}

/// `TPM_PT_LOCKOUT_COUNTER`, the failed tries.
fn failed_tries(device: &mut Device) -> u32 {
    let parameters = [6u32, 0x20E, 1].map(u32::to_be_bytes).concat();
    let code = CommandCode::GET_CAPABILITY;
    let reply = send(device, code, &[], None, &parameters).unwrap();
    u32::from_be_bytes(reply[reply.len() - 4..].try_into().unwrap())
}

/// Dictionary attack protection takes a voided shutdown of either type for a disorderly one.
#[test]
fn an_orderly_update_after_a_shutdown_makes_it_disorderly() {
    for (orderly, tries) in [(0, 0), (ORDERLY, 1)] {
        let mut device = started();
        define(&mut device, INDEX, BY_OWNER | orderly, 8).unwrap();
        define(&mut device, INDEX + 1, AUTHWRITE | AUTHREAD, 8).unwrap();
        let parameters = [sized(b"x"), vec![0, 0]].concat();
        let code = CommandCode::NV_WRITE;
        let protected = [INDEX + 1, INDEX + 1];
        send(&mut device, code, &protected, Some(b"pin"), &parameters).unwrap();
        let clear = StartupType::CLEAR.0.to_be_bytes();
        send(&mut device, CommandCode::SHUTDOWN, &[], None, &clear).unwrap();
        write(&mut device, INDEX, b"x").unwrap();
        device.tpm_init();
        startup(&mut device, StartupType::CLEAR).unwrap();
        assert_eq!(failed_tries(&mut device), tries);
    }
}

#[test]
fn a_read_lock_is_said_before_the_index_is_unwritten() {
    let mut device = started();
    let allowed = OWNERREAD | AUTHREAD | OWNERWRITE | READ_STCLEAR | NO_DA;
    define(&mut device, INDEX, allowed, 4).unwrap();
    read_lock(&mut device, INDEX).unwrap();
    assert_eq!(read(&mut device, INDEX, 4), Err(LOCKED));
    let parameters = [0, 4, 0, 0];
    let code = CommandCode::NV_READ;
    let by_index = send(
        &mut device,
        code,
        &[INDEX, INDEX],
        Some(b"pin"),
        &parameters,
    );
    assert_eq!(by_index, Err(LOCKED));
}
