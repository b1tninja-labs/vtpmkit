//! ROADMAP rung 6: NV indexes in memory, with `tpmkit` building the commands and splitting the responses.
//!
//! `TPMS_NV_PUBLIC` and the Names are laid out here from Part 2, and the HMAC is computed from FIPS 198-1's definition.
//! Nothing is a result about any other TPM.

use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const INDEX: u32 = 0x0100_0001;

const OWNERWRITE: u32 = 1 << 1;
const AUTHWRITE: u32 = 1 << 2;
const WRITEALL: u32 = 1 << 12;
const COUNTER: u32 = 0x1 << 4;
const BITS: u32 = 0x2 << 4;
const EXTEND: u32 = 0x4 << 4;
const OWNERREAD: u32 = 1 << 17;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const ORDERLY: u32 = 1 << 26;
const CLEAR_STCLEAR: u32 = 1 << 27;
const WRITTEN: u32 = 1 << 29;
const BY_OWNER: u32 = OWNERWRITE | OWNERREAD;
const BY_INDEX: u32 = AUTHWRITE | AUTHREAD | NO_DA;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// FIPS 198-1 for a key no longer than a block.
fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |x: u8| block.map(|b| b ^ x);
    let inner = hash(&[&[&pad(0x36)[..]], parts].concat());
    hash(&[&pad(0x5C), &inner])
}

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

fn name_of(public: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &hash(&[public])].concat()
}

fn exchange(
    device: &mut Device,
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 2048];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let response_handles = usize::from(code == CommandCode::START_AUTH_SESSION);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok((s.handles.iter().collect(), s.parameters.to_vec())),
        Response::Error(e) => Err(e.code),
    }
}

fn with_password(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    password: &[u8],
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let auth = AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: password,
    };
    exchange(
        device,
        SessionsTag::Sessions,
        code,
        handles,
        &[auth],
        parameters,
    )
    .map(|(_, p)| p)
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(
        &mut device,
        SessionsTag::NoSessions,
        CommandCode::STARTUP,
        &[],
        &[],
        &clear,
    )
    .unwrap();
    device
}

fn define(
    device: &mut Device,
    handle: u32,
    attributes: u32,
    size: u16,
    auth: &[u8],
) -> Result<(), ResponseCode> {
    let parameters = [sized(auth), sized(&public(handle, attributes, size))].concat();
    with_password(
        device,
        CommandCode::NV_DEFINE_SPACE,
        &[OWNER],
        &[],
        &parameters,
    )
    .map(|_| ())
}

fn write(
    device: &mut Device,
    who: u32,
    password: &[u8],
    data: &[u8],
    offset: u16,
) -> Result<(), ResponseCode> {
    let parameters = [sized(data), offset.to_be_bytes().to_vec()].concat();
    with_password(
        device,
        CommandCode::NV_WRITE,
        &[who, INDEX],
        password,
        &parameters,
    )
    .map(|_| ())
}

fn read(
    device: &mut Device,
    who: u32,
    password: &[u8],
    size: u16,
    offset: u16,
) -> Result<Vec<u8>, ResponseCode> {
    let parameters = [size.to_be_bytes(), offset.to_be_bytes()].concat();
    let reply = with_password(
        device,
        CommandCode::NV_READ,
        &[who, INDEX],
        password,
        &parameters,
    )?;
    let mut r = Reader::new(&reply);
    let n = usize::from(r.u16().unwrap());
    let data = r.bytes(n).unwrap().to_vec();
    r.finish().unwrap();
    Ok(data)
}

fn undefine(device: &mut Device) -> Result<(), ResponseCode> {
    with_password(
        device,
        CommandCode::NV_UNDEFINE_SPACE,
        &[OWNER, INDEX],
        &[],
        &[],
    )
    .map(|_| ())
}

/// The public area and Name.
fn read_public(device: &mut Device, handle: u32) -> Result<(Vec<u8>, Vec<u8>), ResponseCode> {
    let code = CommandCode::NV_READ_PUBLIC;
    let (_, reply) = exchange(device, SessionsTag::NoSessions, code, &[handle], &[], &[])?;
    let mut r = Reader::new(&reply);
    let mut take = || {
        let n = usize::from(r.u16().unwrap());
        r.bytes(n).unwrap().to_vec()
    };
    let out = (take(), take());
    r.finish().unwrap();
    Ok(out)
}

fn name(code: ResponseCode) -> String {
    code.base_name().unwrap().to_owned()
}

#[test]
fn an_index_is_written_and_read_back_in_parts() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 16, &[]).unwrap();
    let code = read(&mut device, OWNER, &[], 16, 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_UNINITIALIZED);
    write(&mut device, OWNER, &[], b"hello", 4).unwrap();
    assert_eq!(
        read(&mut device, OWNER, &[], 16, 0).unwrap(),
        b"\0\0\0\0hello\0\0\0\0\0\0\0"
    );
    write(&mut device, OWNER, &[], b"HE", 4).unwrap();
    assert_eq!(read(&mut device, OWNER, &[], 5, 4).unwrap(), b"HEllo");
    assert_eq!(read(&mut device, OWNER, &[], 0, 16).unwrap(), b"");
}

#[test]
fn the_name_follows_the_public_area_and_the_first_write_changes_it() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
    let (before, first) = read_public(&mut device, INDEX).unwrap();
    assert_eq!(before, public(INDEX, BY_OWNER, 8));
    assert_eq!(first, name_of(&before));
    write(&mut device, OWNER, &[], b"x", 0).unwrap();
    let (after, second) = read_public(&mut device, INDEX).unwrap();
    assert_eq!(after, public(INDEX, BY_OWNER | WRITTEN, 8));
    assert_eq!(second, name_of(&after));
    assert_ne!(first, second);
}

#[test]
fn an_index_with_its_own_password_keeps_the_owner_out() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"pin").unwrap();
    for wrong in [&b""[..], b"pim"] {
        let code = write(&mut device, INDEX, wrong, b"secret", 0).unwrap_err();
        assert_eq!(name(code), "TPM_RC_BAD_AUTH");
    }
    write(&mut device, INDEX, b"pin", b"secret", 0).unwrap();
    assert_eq!(read(&mut device, INDEX, b"pin", 6, 0).unwrap(), b"secret");
    let owner_write = write(&mut device, OWNER, &[], b"x", 0).unwrap_err();
    let owner_read = read(&mut device, OWNER, &[], 6, 0).unwrap_err();
    assert_eq!(owner_write, ResponseCode::NV_AUTHORIZATION);
    assert_eq!(owner_read, ResponseCode::NV_AUTHORIZATION);
    // The owner can still remove it.
    undefine(&mut device).unwrap();
    assert_eq!(
        name(read_public(&mut device, INDEX).unwrap_err()),
        "TPM_RC_HANDLE"
    );
}

#[test]
fn each_direction_needs_its_own_attribute() {
    let mut device = started();
    define(&mut device, INDEX, OWNERWRITE | AUTHREAD | NO_DA, 4, b"r").unwrap();
    let code = write(&mut device, INDEX, b"r", b"x", 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_AUTH_UNAVAILABLE");
    write(&mut device, OWNER, &[], b"x", 0).unwrap();
    let code = read(&mut device, OWNER, &[], 1, 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_AUTHORIZATION);
    assert_eq!(read(&mut device, INDEX, b"r", 1, 0).unwrap(), b"x");
}

/// A write of `b"data"` at offset 0 by the index, in a fresh HMAC session, with the HMAC taken over these Names.
fn session_write(
    device: &mut Device,
    who: u32,
    key: &[u8],
    names: &[u8],
) -> Result<(), ResponseCode> {
    let null = PermanentHandle::NULL.0;
    let mut start = sized(&[7; 32]);
    start.extend_from_slice(&[0, 0, SessionType::HMAC.0, 0, 0x10, 0, 0x0B]);
    let code = CommandCode::START_AUTH_SESSION;
    let (handles, reply) = exchange(
        device,
        SessionsTag::NoSessions,
        code,
        &[null, null],
        &[],
        &start,
    )
    .unwrap();
    let nonce_tpm = reply[2..].to_vec();

    let parameters = [sized(b"data"), vec![0, 0]].concat();
    let cp = hash(&[&CommandCode::NV_WRITE.0.to_be_bytes(), names, &parameters]);
    let mac = hmac(key, &[&cp, &[9; 16], &nonce_tpm, &[0]]);
    let auth = AuthorizationCommand {
        session_handle: handles[0],
        nonce: &[9; 16],
        attributes: 0,
        hmac: &mac,
    };
    let tag = SessionsTag::Sessions;
    let out = exchange(
        device,
        tag,
        CommandCode::NV_WRITE,
        &[who, INDEX],
        &[auth],
        &parameters,
    );
    if out.is_err() {
        let flush = handles[0].to_be_bytes();
        exchange(
            device,
            SessionsTag::NoSessions,
            CommandCode::FLUSH_CONTEXT,
            &[],
            &[],
            &flush,
        )
        .unwrap();
    }
    out.map(|_| ())
}

#[test]
fn an_hmac_covers_both_names_as_they_are_now() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"pin").unwrap();
    let unwritten = name_of(&public(INDEX, BY_INDEX, 8));
    let written = name_of(&public(INDEX, BY_INDEX | WRITTEN, 8));
    let both = |n: &[u8]| [n, n].concat();

    let code = session_write(&mut device, INDEX, b"pin", &unwritten).unwrap_err();
    assert_eq!(name(code), "TPM_RC_BAD_AUTH", "one Name only");
    session_write(&mut device, INDEX, b"pin", &both(&unwritten)).unwrap();
    // The first write changed the Name.
    let code = session_write(&mut device, INDEX, b"pin", &both(&unwritten)).unwrap_err();
    assert_eq!(name(code), "TPM_RC_BAD_AUTH", "a stale Name");
    session_write(&mut device, INDEX, b"pin", &both(&written)).unwrap();
}

#[test]
fn ranges_are_checked() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
    let code = write(&mut device, OWNER, &[], &[1; 9], 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_RANGE);
    let code = write(&mut device, OWNER, &[], &[1; 2], 7).unwrap_err();
    assert_eq!(code, ResponseCode::NV_RANGE);
    write(&mut device, OWNER, &[], &[1; 2], 6).unwrap();
    let code = read(&mut device, OWNER, &[], 9, 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_RANGE);
    let code = read(&mut device, OWNER, &[], 1025, 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_VALUE");

    undefine(&mut device).unwrap();
    define(&mut device, INDEX, BY_OWNER | WRITEALL, 4, &[]).unwrap();
    let code = write(&mut device, OWNER, &[], b"abc", 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_RANGE);
    write(&mut device, OWNER, &[], b"abcd", 0).unwrap();
}

#[test]
fn only_ordinary_indexes_that_can_be_used_are_defined() {
    let mut device = started();
    for (handle, attributes, size, auth, expected) in [
        (INDEX, BY_OWNER | WRITTEN, 8, &b""[..], "TPM_RC_ATTRIBUTES"),
        // A reserved type, then the two PIN types.
        (INDEX, BY_OWNER | 0x3 << 4, 8, b"", "TPM_RC_ATTRIBUTES"),
        (
            INDEX,
            BY_OWNER | 0x8 << 4 | NO_DA,
            8,
            b"",
            "TPM_RC_ATTRIBUTES",
        ),
        (INDEX, BY_OWNER | 0x9 << 4, 8, b"", "TPM_RC_ATTRIBUTES"),
        (
            INDEX,
            BY_OWNER | COUNTER | ORDERLY,
            8,
            b"",
            "TPM_RC_ATTRIBUTES",
        ),
        (
            INDEX,
            BY_OWNER | COUNTER | CLEAR_STCLEAR,
            8,
            b"",
            "TPM_RC_ATTRIBUTES",
        ),
        (INDEX, BY_OWNER | COUNTER, 7, b"", "TPM_RC_SIZE"),
        (INDEX, BY_OWNER | COUNTER, 9, b"", "TPM_RC_SIZE"),
        (INDEX, BY_OWNER | BITS, 4, b"", "TPM_RC_SIZE"),
        (INDEX, BY_OWNER | EXTEND, 8, b"", "TPM_RC_SIZE"),
        (INDEX, BY_OWNER | EXTEND, 48, b"", "TPM_RC_SIZE"),
        (INDEX, OWNERWRITE | COUNTER, 8, b"", "TPM_RC_ATTRIBUTES"),
        (
            INDEX,
            AUTHWRITE | AUTHREAD | BITS,
            8,
            b"",
            "TPM_RC_ATTRIBUTES",
        ),
        (INDEX, OWNERWRITE, 8, b"", "TPM_RC_ATTRIBUTES"),
        (INDEX, OWNERREAD, 8, b"", "TPM_RC_ATTRIBUTES"),
        (INDEX, AUTHWRITE | AUTHREAD, 8, b"", "TPM_RC_ATTRIBUTES"),
        (INDEX, BY_OWNER, 2049, b"", "TPM_RC_SIZE"),
        (INDEX, BY_OWNER, 8, &[1; 33], "TPM_RC_SIZE"),
        (0x8100_0001, BY_OWNER, 8, b"", "TPM_RC_VALUE"),
    ] {
        let refused = define(&mut device, handle, attributes, size, auth).unwrap_err();
        assert_eq!(name(refused), expected, "{attributes:#x} {size}");
    }
    define(&mut device, INDEX, BY_OWNER, 2048, &[]).unwrap();
    let again = define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap_err();
    assert_eq!(again, ResponseCode::NV_DEFINED);
    for n in 1..8 {
        define(&mut device, INDEX + n, BY_OWNER, 8, &[]).unwrap();
    }
    let full = define(&mut device, INDEX + 8, BY_OWNER, 8, &[]).unwrap_err();
    assert_eq!(full, ResponseCode::NV_SPACE);
    undefine(&mut device).unwrap();
    define(&mut device, INDEX + 8, BY_OWNER, 8, &[]).unwrap();
}

#[test]
fn every_truncation_and_single_octet_change_of_an_nv_command_is_answered() {
    let limits = FramingLimits::unbounded();
    let password = AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    let definition = [sized(&[]), sized(&public(INDEX + 1, BY_OWNER, 8))].concat();
    let data = [sized(b"data"), vec![0, 0]].concat();
    // An index of the type each update takes.
    let (counter, bits, extended) = (INDEX + 2, INDEX + 3, INDEX + 4);
    for (code, handles, parameters) in [
        (CommandCode::NV_INCREMENT, vec![OWNER, counter], Vec::new()),
        (CommandCode::NV_SET_BITS, vec![OWNER, bits], vec![1; 8]),
        (
            CommandCode::NV_EXTEND,
            vec![OWNER, extended],
            sized(b"data"),
        ),
        (CommandCode::NV_DEFINE_SPACE, vec![OWNER], definition),
        (CommandCode::NV_WRITE, vec![OWNER, INDEX], data),
        (CommandCode::NV_READ, vec![OWNER, INDEX], vec![0, 4, 0, 0]),
        (
            CommandCode::NV_UNDEFINE_SPACE,
            vec![OWNER, INDEX],
            Vec::new(),
        ),
    ] {
        let mut command = [0; 256];
        let tag = SessionsTag::Sessions;
        let n = build_command(
            &mut command,
            tag,
            code,
            &handles,
            &[password],
            &parameters,
            &limits,
        )
        .unwrap();
        let mut device = started();
        define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
        write(&mut device, OWNER, &[], b"data", 0).unwrap();
        define(&mut device, counter, BY_OWNER | COUNTER, 8, &[]).unwrap();
        define(&mut device, bits, BY_OWNER | BITS, 8, &[]).unwrap();
        define(&mut device, extended, BY_OWNER | EXTEND, 32, &[]).unwrap();
        for len in 10..n {
            let mut cut = command[..len].to_vec();
            cut[2..6].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
            assert_eq!(device.execute(&cut).len(), 10, "length {len}");
        }
        for at in 0..n {
            for octet in [0x00, 0x01, 0x80, 0xFF] {
                let mut changed = command[..n].to_vec();
                changed[at] = octet;
                assert!(device.execute(&changed).len() >= 10, "octet {at}");
            }
        }
    }
}

#[test]
fn printing_a_device_shows_nothing_of_an_index() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"pin").unwrap();
    write(&mut device, INDEX, b"pin", b"secret", 0).unwrap();
    let shown = format!("{device:?}");
    assert!(shown.contains("defined: 1"), "{shown}");
    // How byte vectors print, for the starts of the password and the data.
    assert!(
        !shown.contains("112, 105") && !shown.contains("115, 101"),
        "{shown}"
    );
}

#[test]
fn an_unwritten_index_says_so_before_it_looks_at_the_password() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"pin").unwrap();
    for password in [&b"pin"[..], b"pim"] {
        let code = read(&mut device, INDEX, password, 1, 0).unwrap_err();
        assert_eq!(code, ResponseCode::NV_UNINITIALIZED);
    }
}

#[test]
fn a_handle_of_the_wrong_kind_is_a_value_error() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
    for (code, handles, expected) in [
        (CommandCode::NV_UNDEFINE_SPACE, [INDEX, INDEX], 0x184),
        (CommandCode::NV_UNDEFINE_SPACE, [OWNER, OWNER], 0x284),
        (CommandCode::NV_WRITE, [0x4000_000B, INDEX], 0x184),
        (CommandCode::NV_WRITE, [OWNER, 0x8000_0000], 0x284),
    ] {
        let refused = with_password(&mut device, code, &handles, &[], &[]).unwrap_err();
        assert_eq!(refused.0, expected, "{handles:x?}");
    }
    let refused = with_password(
        &mut device,
        CommandCode::NV_WRITE,
        &[INDEX + 1, INDEX],
        &[],
        &[],
    );
    assert_eq!(name(refused.unwrap_err()), "TPM_RC_HANDLE");
    assert_eq!(read_public(&mut device, OWNER).unwrap_err().0, 0x184);
}

#[test]
fn a_missing_session_is_said_before_the_index_is_judged() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"pin").unwrap();
    let code = CommandCode::NV_READ;
    let tag = SessionsTag::NoSessions;
    let refused =
        exchange(&mut device, tag, code, &[INDEX, INDEX], &[], &[0, 1, 0, 0]).unwrap_err();
    assert_eq!(name(refused), "TPM_RC_AUTH_MISSING");
}

#[test]
fn an_index_cannot_authorize_another_index() {
    let mut device = started();
    define(&mut device, INDEX, BY_INDEX, 8, b"b-pin").unwrap();
    define(&mut device, INDEX + 1, BY_INDEX, 8, b"a-pin").unwrap();
    write(&mut device, INDEX, b"b-pin", b"secret", 0).unwrap();
    for password in [&b"a-pin"[..], b"b-pin"] {
        let code = write(&mut device, INDEX + 1, password, b"x", 0).unwrap_err();
        assert_eq!(code, ResponseCode::NV_AUTHORIZATION);
        let code = read(&mut device, INDEX + 1, password, 1, 0).unwrap_err();
        assert_eq!(code, ResponseCode::NV_AUTHORIZATION);
    }
    assert_eq!(read(&mut device, INDEX, b"b-pin", 6, 0).unwrap(), b"secret");
}

#[test]
fn the_platform_is_not_the_owner() {
    let platform = 0x4000_000C;
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
    write(&mut device, OWNER, &[], b"x", 0).unwrap();
    let code = read(&mut device, platform, &[], 1, 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_AUTHORIZATION);
    let code = write(&mut device, platform, &[], b"y", 0).unwrap_err();
    assert_eq!(code, ResponseCode::NV_AUTHORIZATION);
}

#[test]
fn an_owner_hmac_covers_the_owner_handle_and_the_index_name() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER, 8, &[]).unwrap();
    let index = name_of(&public(INDEX, BY_OWNER, 8));
    let names = [&OWNER.to_be_bytes()[..], &index].concat();
    session_write(&mut device, OWNER, &[], &names).unwrap();
}

#[test]
fn an_index_that_its_password_can_use_at_all_needs_no_da() {
    let mut device = started();
    for attributes in [OWNERWRITE | AUTHREAD, AUTHWRITE | OWNERREAD] {
        let code = define(&mut device, INDEX, attributes, 8, &[]).unwrap_err();
        assert_eq!(name(code), "TPM_RC_ATTRIBUTES", "{attributes:#x}");
    }
}

#[test]
fn one_transfer_moves_at_most_1024_octets() {
    let mut device = started();
    let code = define(&mut device, INDEX, BY_OWNER | WRITEALL, 1025, &[]).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SIZE");
    define(&mut device, INDEX, BY_OWNER, 2048, &[]).unwrap();
    let code = write(&mut device, OWNER, &[], &[1; 1025], 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SIZE");
    write(&mut device, OWNER, &[], &[1; 1024], 0).unwrap();
}

/// `TPM2_NV_Increment`, `NV_SetBits` or `NV_Extend` on `handle`, authorized by `who`.
fn update(
    device: &mut Device,
    code: CommandCode,
    who: u32,
    handle: u32,
    password: &[u8],
    parameters: &[u8],
) -> Result<(), ResponseCode> {
    with_password(device, code, &[who, handle], password, parameters).map(|_| ())
}

fn increment(device: &mut Device, handle: u32) -> Result<(), ResponseCode> {
    let code = CommandCode::NV_INCREMENT;
    update(device, code, OWNER, handle, &[], &[])
}

fn set_bits(device: &mut Device, handle: u32, bits: u64) -> Result<(), ResponseCode> {
    let code = CommandCode::NV_SET_BITS;
    update(device, code, OWNER, handle, &[], &bits.to_be_bytes())
}

fn extend(device: &mut Device, handle: u32, data: &[u8]) -> Result<(), ResponseCode> {
    let code = CommandCode::NV_EXTEND;
    update(device, code, OWNER, handle, &[], &sized(data))
}

/// The whole of an index, read by the owner.
fn contents(device: &mut Device, handle: u32, size: u16) -> Result<Vec<u8>, ResponseCode> {
    let parameters = [size.to_be_bytes(), [0, 0]].concat();
    let code = CommandCode::NV_READ;
    let reply = with_password(device, code, &[OWNER, handle], &[], &parameters)?;
    assert_eq!(reply[..2], size.to_be_bytes());
    Ok(reply[2..].to_vec())
}

fn count(device: &mut Device, handle: u32) -> u64 {
    u64::from_be_bytes(contents(device, handle, 8).unwrap().try_into().unwrap())
}

fn remove(device: &mut Device, handle: u32) {
    let code = CommandCode::NV_UNDEFINE_SPACE;
    update(device, code, OWNER, handle, &[], &[]).unwrap();
}

/// The public area and Name before and after the first update of an index of this type.
fn assert_first_update_changes_the_name(
    device: &mut Device,
    attributes: u32,
    size: u16,
    first: impl FnOnce(&mut Device) -> Result<(), ResponseCode>,
) {
    let before = read_public(device, INDEX).unwrap();
    assert_eq!(before.0, public(INDEX, attributes, size));
    assert_eq!(before.1, name_of(&before.0));
    let code = contents(device, INDEX, size).unwrap_err();
    assert_eq!(code, ResponseCode::NV_UNINITIALIZED);
    first(device).unwrap();
    let after = read_public(device, INDEX).unwrap();
    assert_eq!(after.0, public(INDEX, attributes | WRITTEN, size));
    assert_eq!(after.1, name_of(&after.0));
}

#[test]
fn a_counter_counts_from_one_and_survives_a_power_cycle() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | COUNTER, 8, &[]).unwrap();
    assert_first_update_changes_the_name(&mut device, BY_OWNER | COUNTER, 8, |d| {
        increment(d, INDEX)
    });
    assert_eq!(count(&mut device, INDEX), 1);
    increment(&mut device, INDEX).unwrap();
    increment(&mut device, INDEX).unwrap();
    device.tpm_init();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    let tag = SessionsTag::NoSessions;
    exchange(&mut device, tag, CommandCode::STARTUP, &[], &[], &clear).unwrap();
    assert_eq!(count(&mut device, INDEX), 3);
    increment(&mut device, INDEX).unwrap();
    assert_eq!(count(&mut device, INDEX), 4);
}

#[test]
fn a_counter_never_repeats_across_undefine_and_redefine() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | COUNTER, 8, &[]).unwrap();
    for _ in 0..5 {
        increment(&mut device, INDEX).unwrap();
    }
    remove(&mut device, INDEX);
    define(&mut device, INDEX, BY_OWNER | COUNTER, 8, &[]).unwrap();
    let code = contents(&mut device, INDEX, 8).unwrap_err();
    assert_eq!(code, ResponseCode::NV_UNINITIALIZED);
    increment(&mut device, INDEX).unwrap();
    assert_eq!(count(&mut device, INDEX), 6);
}

#[test]
fn a_new_counter_starts_above_every_counter_there_has_been() {
    let mut device = started();
    let (a, b, c) = (INDEX, INDEX + 1, INDEX + 2);
    define(&mut device, a, BY_OWNER | COUNTER, 8, &[]).unwrap();
    define(&mut device, b, BY_OWNER | COUNTER, 8, &[]).unwrap();
    for _ in 0..3 {
        increment(&mut device, a).unwrap();
    }
    // Above a counter that is still defined.
    increment(&mut device, b).unwrap();
    assert_eq!(count(&mut device, b), 4);
    // A counter goes on by one, however high the others are.
    increment(&mut device, a).unwrap();
    assert_eq!(count(&mut device, a), 4);
    // Neither an increment of a lower counter nor its removal lowers the mark left by a higher one.
    increment(&mut device, b).unwrap();
    increment(&mut device, b).unwrap();
    increment(&mut device, a).unwrap();
    assert_eq!((count(&mut device, a), count(&mut device, b)), (5, 6));
    remove(&mut device, b);
    remove(&mut device, a);
    define(&mut device, c, BY_OWNER | COUNTER, 8, &[]).unwrap();
    increment(&mut device, c).unwrap();
    assert_eq!(count(&mut device, c), 7);
}

#[test]
fn bits_are_ored_into_a_field_that_starts_at_zero() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | BITS, 8, &[]).unwrap();
    // Setting no bits still writes the index.
    assert_first_update_changes_the_name(&mut device, BY_OWNER | BITS, 8, |d| {
        set_bits(d, INDEX, 0)
    });
    assert_eq!(count(&mut device, INDEX), 0);
    set_bits(&mut device, INDEX, 1 << 63 | 5).unwrap();
    set_bits(&mut device, INDEX, 6).unwrap();
    assert_eq!(count(&mut device, INDEX), 1 << 63 | 7);
    remove(&mut device, INDEX);
    define(&mut device, INDEX, BY_OWNER | BITS, 8, &[]).unwrap();
    set_bits(&mut device, INDEX, 8).unwrap();
    assert_eq!(count(&mut device, INDEX), 8);
}

#[test]
fn an_extend_index_hashes_its_old_value_with_the_data() {
    let mut device = started();
    define(&mut device, INDEX, BY_OWNER | EXTEND, 32, &[]).unwrap();
    assert_first_update_changes_the_name(&mut device, BY_OWNER | EXTEND, 32, |d| {
        extend(d, INDEX, b"one")
    });
    let first = hash(&[&[0; 32], b"one"]);
    assert_eq!(contents(&mut device, INDEX, 32).unwrap(), first);
    // More data than the index holds.
    extend(&mut device, INDEX, &[7; 1024]).unwrap();
    let second = hash(&[&first, &[7; 1024]]);
    assert_eq!(contents(&mut device, INDEX, 32).unwrap(), second);
    extend(&mut device, INDEX, &[]).unwrap();
    assert_eq!(contents(&mut device, INDEX, 32).unwrap(), hash(&[&second]));
    let code = extend(&mut device, INDEX, &[7; 1025]).unwrap_err();
    assert_eq!((name(code), code.0), ("TPM_RC_SIZE".to_owned(), 0x1D5));
    assert_eq!(contents(&mut device, INDEX, 32).unwrap(), hash(&[&second]));
}

#[test]
fn each_type_is_changed_only_by_its_own_command() {
    let kinds = [0, COUNTER, BITS, EXTEND];
    let bits = 1u64.to_be_bytes().to_vec();
    let commands = [
        (CommandCode::NV_WRITE, [sized(b"x"), vec![0, 0]].concat()),
        (CommandCode::NV_INCREMENT, Vec::new()),
        (CommandCode::NV_SET_BITS, bits),
        (CommandCode::NV_EXTEND, sized(b"x")),
    ];
    for (kind, own) in kinds.iter().zip(0..) {
        for (command, (code, parameters)) in (0..).zip(&commands) {
            let mut device = started();
            let size = if *kind == EXTEND { 32 } else { 8 };
            define(&mut device, INDEX, BY_OWNER | kind, size, &[]).unwrap();
            let before = read_public(&mut device, INDEX).unwrap();
            let out = update(&mut device, *code, OWNER, INDEX, &[], parameters);
            if command == own {
                out.unwrap();
                continue;
            }
            // NV_Write says it of no handle, the others of the index.
            let expected = if command == 0 { 0x082 } else { 0x282 };
            assert_eq!(out.unwrap_err().0, expected, "{kind:#x} {command}");
            assert_eq!(read_public(&mut device, INDEX).unwrap(), before);
        }
    }
}

#[test]
fn an_update_needs_the_authorization_to_write() {
    for (kind, size, code, parameters) in [
        (COUNTER, 8, CommandCode::NV_INCREMENT, Vec::new()),
        (BITS, 8, CommandCode::NV_SET_BITS, vec![0; 8]),
        (EXTEND, 32, CommandCode::NV_EXTEND, sized(b"x")),
    ] {
        let mut device = started();
        define(
            &mut device,
            INDEX,
            BY_INDEX | OWNERREAD | kind,
            size,
            b"pin",
        )
        .unwrap();
        let refused = update(&mut device, code, OWNER, INDEX, &[], &parameters);
        assert_eq!(refused.unwrap_err(), ResponseCode::NV_AUTHORIZATION);
        let refused = update(&mut device, code, INDEX, INDEX, b"pim", &parameters);
        assert_eq!(name(refused.unwrap_err()), "TPM_RC_BAD_AUTH");
        let refused = contents(&mut device, INDEX, size).unwrap_err();
        assert_eq!(refused, ResponseCode::NV_UNINITIALIZED);
        update(&mut device, code, INDEX, INDEX, b"pin", &parameters).unwrap();
    }
}

#[test]
fn an_update_with_wrong_parameters_changes_nothing() {
    for (kind, size, code, parameters, expected) in [
        (COUNTER, 8, CommandCode::NV_INCREMENT, vec![0], 0x095),
        (BITS, 8, CommandCode::NV_SET_BITS, vec![0; 7], 0x1DA),
        (BITS, 8, CommandCode::NV_SET_BITS, vec![0; 9], 0x095),
        (EXTEND, 32, CommandCode::NV_EXTEND, vec![0, 2, 1], 0x1DA),
        (EXTEND, 32, CommandCode::NV_EXTEND, vec![0, 0, 1], 0x095),
    ] {
        let mut device = started();
        define(&mut device, INDEX, BY_OWNER | kind, size, &[]).unwrap();
        let refused = update(&mut device, code, OWNER, INDEX, &[], &parameters);
        assert_eq!(refused.unwrap_err().0, expected, "{parameters:?}");
        let refused = contents(&mut device, INDEX, size).unwrap_err();
        assert_eq!(refused, ResponseCode::NV_UNINITIALIZED);
    }
}
