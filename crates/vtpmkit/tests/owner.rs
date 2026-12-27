//! `TPM2_HierarchyChangeAuth`, `TPM2_Clear` and `TPM2_ClearControl` (Library Rev 01.59 Part 3 24.6 to 24.8), with
//! `tpmkit` building the commands and splitting the responses.
//!
//! The HMACs are computed here from FIPS 198-1's definition, and response codes are written as their values. Nothing is
//! a result about any other TPM.

use core::time::Duration;

use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const LOCKOUT: u32 = 0x4000_000A;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const OWNERS_INDEX: u32 = 0x0100_0001;
const PLATFORMS_INDEX: u32 = 0x0100_0002;
const PRIMARY: u32 = 0x8000_0000;

/// `OWNERWRITE`, `AUTHWRITE`, `OWNERREAD`, `AUTHREAD` and `NO_DA`.
const BOTH: u32 = (1 << 1) | (1 << 2) | (1 << 17) | (1 << 18) | (1 << 25);
const COUNTER: u32 = 1 << 4;
const PLATFORMCREATE: u32 = 1 << 30;

const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;

const BAD_AUTH: ResponseCode = ResponseCode(0x9A2);
const AUTH_FAIL: ResponseCode = ResponseCode(0x98E);
const DISABLED: ResponseCode = ResponseCode(0x120);
const NV_AUTHORIZATION: ResponseCode = ResponseCode(0x149);
const HANDLE_VALUE: ResponseCode = ResponseCode(0x184);
const HANDLE_ATTRIBUTES: ResponseCode = ResponseCode(0x182);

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

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

struct Reply {
    handles: Vec<u32>,
    parameters: Vec<u8>,
    /// The nonce and HMAC of the response's session, if it has one.
    session: Option<(Vec<u8>, Vec<u8>)>,
}

fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: Option<AuthorizationCommand<'_>>,
    parameters: &[u8],
) -> Result<Reply, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 1024];
    let auth: Vec<_> = auth.into_iter().collect();
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let n = build_command(&mut command, tag, code, handles, &auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let response_handles = usize::from(
        [
            CommandCode::CREATE_PRIMARY,
            CommandCode::LOAD,
            CommandCode::START_AUTH_SESSION,
        ]
        .contains(&code),
    );
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok(Reply {
            handles: s.handles.iter().collect(),
            parameters: s.parameters.to_vec(),
            session: s
                .authorizations
                .first()
                .map(|a| (a.nonce.to_vec(), a.hmac.to_vec())),
        }),
        Response::Error(e) => Err(e.code),
    }
}

fn plain(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    parameters: &[u8],
) -> Result<Reply, ResponseCode> {
    exchange(device, code, handles, None, parameters)
}

/// A command whose first handle is authorized with a password.
fn run(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    password: &[u8],
    parameters: &[u8],
) -> Result<Reply, ResponseCode> {
    let auth = AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: password,
    };
    exchange(device, code, handles, Some(auth), parameters)
}

fn status(result: Result<Reply, ResponseCode>) -> Result<(), ResponseCode> {
    result.map(|_| ())
}

fn startup(device: &mut Device, kind: StartupType) -> Result<(), ResponseCode> {
    let kind = kind.0.to_be_bytes();
    status(plain(device, CommandCode::STARTUP, &[], &kind))
}

fn shutdown(device: &mut Device, kind: StartupType) {
    let kind = kind.0.to_be_bytes();
    plain(device, CommandCode::SHUTDOWN, &[], &kind).unwrap();
}

fn power_cycle(device: &mut Device, kind: StartupType) -> Result<(), ResponseCode> {
    device.tpm_init();
    startup(device, kind)
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR).unwrap();
    device
}

fn change(device: &mut Device, who: u32, old: &[u8], new: &[u8]) -> Result<(), ResponseCode> {
    let code = CommandCode::HIERARCHY_CHANGE_AUTH;
    status(run(device, code, &[who], old, &sized(new)))
}

fn clear(device: &mut Device, who: u32, password: &[u8]) -> Result<(), ResponseCode> {
    status(run(device, CommandCode::CLEAR, &[who], password, &[]))
}

fn clear_control(
    device: &mut Device,
    who: u32,
    password: &[u8],
    disable: u8,
) -> Result<(), ResponseCode> {
    let code = CommandCode::CLEAR_CONTROL;
    status(run(device, code, &[who], password, &[disable]))
}

/// Whether `password` is the `authValue` of `who`, found out by changing it to itself.
fn is_auth(device: &mut Device, who: u32, password: &[u8]) -> bool {
    change(device, who, password, password).is_ok()
}

/// `TPMS_NV_PUBLIC` with SHA-256 names, no policy and eight octets.
fn nv_public(handle: u32, attributes: u32) -> Vec<u8> {
    let mut p = handle.to_be_bytes().to_vec();
    p.extend_from_slice(&[0, 0x0B]);
    p.extend_from_slice(&attributes.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 8]);
    p
}

fn define(
    device: &mut Device,
    by: u32,
    password: &[u8],
    handle: u32,
    attributes: u32,
) -> Result<(), ResponseCode> {
    let p = [sized(b"index"), sized(&nv_public(handle, attributes))].concat();
    let code = CommandCode::NV_DEFINE_SPACE;
    status(run(device, code, &[by], password, &p))
}

const DATA: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

fn write(device: &mut Device, who: u32, password: &[u8], index: u32) -> Result<(), ResponseCode> {
    let p = [sized(&DATA), vec![0, 0]].concat();
    let code = CommandCode::NV_WRITE;
    status(run(device, code, &[who, index], password, &p))
}

fn read(
    device: &mut Device,
    who: u32,
    password: &[u8],
    index: u32,
) -> Result<Vec<u8>, ResponseCode> {
    let code = CommandCode::NV_READ;
    let reply = run(device, code, &[who, index], password, &[0, 8, 0, 0])?;
    Ok(take_sized(&mut Reader::new(&reply.parameters)))
}

fn undefine(device: &mut Device, by: u32, password: &[u8], index: u32) -> Result<(), ResponseCode> {
    let code = CommandCode::NV_UNDEFINE_SPACE;
    status(run(device, code, &[by, index], password, &[]))
}

fn nv_name(device: &mut Device, index: u32) -> Result<Vec<u8>, ResponseCode> {
    let reply = plain(device, CommandCode::NV_READ_PUBLIC, &[index], &[])?;
    let mut r = Reader::new(&reply.parameters);
    take_sized(&mut r);
    Ok(take_sized(&mut r))
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// `TPMT_PUBLIC` for an ECC P-256 key with SHA-256 names.
fn template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    if attributes == STORAGE {
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    } else {
        t.extend(words(&[0x0010, 0x0018, 0x000B]));
    }
    t.extend(words(&[0x0003, 0x0010, 0, 0]));
    t
}

/// The parameters of `TPM2_Create` and `TPM2_CreatePrimary`, for a key with no password.
fn creation(public: &[u8]) -> Vec<u8> {
    [sized(&[0; 4]), sized(public), vec![0; 6]].concat()
}

/// A primary key under the owner: its handle and public area.
fn primary(device: &mut Device, password: &[u8], public: &[u8]) -> (u32, Vec<u8>) {
    let code = CommandCode::CREATE_PRIMARY;
    let reply = run(device, code, &[OWNER], password, &creation(public)).unwrap();
    let public = take_sized(&mut Reader::new(&reply.parameters));
    (reply.handles[0], public)
}

struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
}

fn start(device: &mut Device, kind: SessionType) -> Session {
    let null = PermanentHandle::NULL.0;
    let mut p = sized(&[7; 32]);
    p.extend_from_slice(&[0, 0, kind.0, 0, 0x10, 0, 0x0B]);
    let code = CommandCode::START_AUTH_SESSION;
    let reply = plain(device, code, &[null, null], &p).unwrap();
    Session {
        handle: reply.handles[0],
        nonce_tpm: take_sized(&mut Reader::new(&reply.parameters)),
    }
}

/// A command authorized with an HMAC session keyed by `key`, whose response HMAC has to be keyed by `after`, or absent
/// if `after` is `None`. An empty `key` sends no HMAC if `omit`.
#[allow(clippy::too_many_arguments)]
fn with_hmac(
    device: &mut Device,
    session: &mut Session,
    code: CommandCode,
    handles: &[u32],
    names: &[u8],
    parameters: &[u8],
    key: &[u8],
    omit: bool,
    after: Option<&[u8]>,
) -> Result<Vec<u8>, ResponseCode> {
    let nonce = [9; 16];
    let cp = hash(&[&code.0.to_be_bytes(), names, parameters]);
    let mac = hmac(key, &[&cp, &nonce, &session.nonce_tpm, &[1]]);
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &nonce,
        attributes: 1,
        hmac: if omit { &[] } else { &mac },
    };
    let reply = exchange(device, code, handles, Some(auth), parameters)?;
    let (nonce_tpm, response) = reply.session.unwrap();
    let rp = hash(&[&[0; 4], &code.0.to_be_bytes(), &reply.parameters]);
    let expected = after.map(|k| hmac(k, &[&rp, &nonce_tpm, &nonce, &[1]]).to_vec());
    assert_eq!(response, expected.unwrap_or_default());
    session.nonce_tpm = nonce_tpm;
    Ok(reply.parameters)
}

#[test]
fn each_value_is_changed_by_its_own_and_no_other() {
    let mut device = started();
    for who in [OWNER, PLATFORM, LOCKOUT] {
        change(&mut device, who, &[], &who.to_be_bytes()).unwrap();
    }
    for who in [OWNER, PLATFORM, LOCKOUT] {
        for other in [OWNER, PLATFORM, LOCKOUT] {
            let right = is_auth(&mut device, who, &other.to_be_bytes());
            // A wrong lockoutAuth shuts lockout for a while.
            device.time_passed(Duration::from_secs(1000));
            assert_eq!(right, who == other, "{who:#x} with {other:#x}");
        }
    }
    // Lockout is the one that dictionary attack protection covers.
    assert_eq!(change(&mut device, OWNER, b"x", b"y"), Err(BAD_AUTH));
    assert_eq!(change(&mut device, PLATFORM, b"x", b"y"), Err(BAD_AUTH));
    assert_eq!(change(&mut device, LOCKOUT, b"x", b"y"), Err(AUTH_FAIL));
    device.time_passed(Duration::from_secs(1000));
    assert_eq!(clear(&mut device, LOCKOUT, b"x"), Err(AUTH_FAIL));
}

#[test]
fn a_new_value_loses_its_trailing_zeros_and_fits_a_digest() {
    let mut device = started();
    change(&mut device, OWNER, &[], &[5, 0, 0]).unwrap();
    assert!(is_auth(&mut device, OWNER, &[5]));
    let long = [3; 32];
    change(&mut device, OWNER, &[5], &[&long[..], &[0]].concat()).unwrap();
    assert!(is_auth(&mut device, OWNER, &long));
    let refused = change(&mut device, OWNER, &long, &[3; 33]);
    assert_eq!(refused, Err(ResponseCode(0x1D5)));
    let code = CommandCode::HIERARCHY_CHANGE_AUTH;
    let trailing = [sized(b"a"), vec![0]].concat();
    let refused = status(run(&mut device, code, &[OWNER], &long, &trailing));
    assert_eq!(refused, Err(ResponseCode(0x095)));
    let refused = status(run(&mut device, code, &[OWNER], &long, &[0]));
    assert_eq!(refused, Err(ResponseCode(0x1DA)));
    assert!(is_auth(&mut device, OWNER, &long), "nothing was changed");
}

#[test]
fn only_the_handles_that_a_command_takes_are_accepted() {
    let mut device = started();
    // Nothing here is authorized by the endorsement hierarchy.
    let refused = change(&mut device, ENDORSEMENT, &[], b"a");
    assert_eq!(refused, Err(HANDLE_VALUE));
    // Said of the handle, before any value is looked at.
    let refused = change(&mut device, ENDORSEMENT, b"x", b"a");
    assert_eq!(refused, Err(HANDLE_VALUE));
    assert_eq!(change(&mut device, PRIMARY, &[], b"a"), Err(HANDLE_VALUE));
    for who in [OWNER, ENDORSEMENT] {
        assert_eq!(clear(&mut device, who, &[]), Err(HANDLE_VALUE));
        assert_eq!(clear_control(&mut device, who, &[], 1), Err(HANDLE_VALUE));
    }
    // CreatePrimary is still the owner's alone, and NV is defined by the owner or the platform.
    let p = creation(&template(STORAGE, &[]));
    for who in [PLATFORM, LOCKOUT] {
        let code = CommandCode::CREATE_PRIMARY;
        let refused = status(run(&mut device, code, &[who], &[], &p));
        assert_eq!(refused, Err(HANDLE_VALUE));
    }
    let refused = define(&mut device, LOCKOUT, &[], OWNERS_INDEX, BOTH);
    assert_eq!(refused, Err(HANDLE_VALUE));
}

#[test]
fn what_the_owner_authorizes_takes_the_new_value() {
    let mut device = started();
    define(&mut device, OWNER, &[], OWNERS_INDEX, BOTH).unwrap();
    change(&mut device, OWNER, &[], b"new").unwrap();
    let p = creation(&template(STORAGE, &[]));
    for old in [&[][..], b"ne"] {
        let code = CommandCode::CREATE_PRIMARY;
        let refused = status(run(&mut device, code, &[OWNER], old, &p));
        assert_eq!(refused, Err(BAD_AUTH));
        let second = define(&mut device, OWNER, old, PLATFORMS_INDEX, BOTH);
        assert_eq!(second, Err(BAD_AUTH));
        assert_eq!(write(&mut device, OWNER, old, OWNERS_INDEX), Err(BAD_AUTH));
        let gone = undefine(&mut device, OWNER, old, OWNERS_INDEX);
        assert_eq!(gone, Err(BAD_AUTH));
    }
    primary(&mut device, b"new", &template(STORAGE, &[]));
    define(&mut device, OWNER, b"new", PLATFORMS_INDEX, BOTH).unwrap();
    write(&mut device, OWNER, b"new", OWNERS_INDEX).unwrap();
    assert_eq!(
        read(&mut device, OWNER, b"new", OWNERS_INDEX).unwrap(),
        DATA
    );
    assert_eq!(read(&mut device, OWNER, &[], OWNERS_INDEX), Err(BAD_AUTH));
    // The index's own value is its own.
    write(&mut device, OWNERS_INDEX, b"index", OWNERS_INDEX).unwrap();
    undefine(&mut device, OWNER, b"new", OWNERS_INDEX).unwrap();
}

#[test]
fn an_hmac_session_authorizes_with_the_new_value() {
    let mut device = started();
    define(&mut device, OWNER, &[], OWNERS_INDEX, BOTH).unwrap();
    change(&mut device, OWNER, &[], b"secret").unwrap();
    let mut session = start(&mut device, SessionType::HMAC);
    let p = creation(&template(STORAGE, &[]));
    let names = OWNER.to_be_bytes();
    let code = CommandCode::CREATE_PRIMARY;
    for (key, omit) in [(&[][..], false), (&[], true)] {
        let refused = with_hmac(
            &mut device,
            &mut session,
            code,
            &[OWNER],
            &names,
            &p,
            key,
            omit,
            None,
        );
        assert_eq!(refused, Err(BAD_AUTH));
    }
    let key = Some(&b"secret"[..]);
    with_hmac(
        &mut device,
        &mut session,
        code,
        &[OWNER],
        &names,
        &p,
        b"secret",
        false,
        key,
    )
    .unwrap();
    let names = [
        OWNER.to_be_bytes().to_vec(),
        nv_name(&mut device, OWNERS_INDEX).unwrap(),
    ]
    .concat();
    let write = [sized(&DATA), vec![0, 0]].concat();
    with_hmac(
        &mut device,
        &mut session,
        CommandCode::NV_WRITE,
        &[OWNER, OWNERS_INDEX],
        &names,
        &write,
        b"secret",
        false,
        key,
    )
    .unwrap();
}

#[test]
fn the_response_to_a_change_is_keyed_by_the_new_value() {
    let mut device = started();
    for who in [OWNER, PLATFORM, LOCKOUT] {
        let mut session = start(&mut device, SessionType::HMAC);
        let code = CommandCode::HIERARCHY_CHANGE_AUTH;
        let names = who.to_be_bytes();
        // From empty with no command HMAC, then between two values, then back to empty, then empty to empty.
        for (old, omit, new, after) in [
            (&[][..], true, &b"one"[..], Some(&b"one"[..])),
            (b"one", false, b"two", Some(b"two")),
            (b"two", false, &[], Some(&[])),
            (&[], false, &[], Some(&[])),
            (&[], true, &[], None),
        ] {
            with_hmac(
                &mut device,
                &mut session,
                code,
                &[who],
                &names,
                &sized(new),
                old,
                omit,
                after,
            )
            .unwrap();
        }
        let flushed = session.handle.to_be_bytes();
        plain(&mut device, CommandCode::FLUSH_CONTEXT, &[], &flushed).unwrap();
    }
}

#[test]
fn the_response_to_a_clear_is_keyed_by_what_it_leaves() {
    let mut device = started();
    change(&mut device, LOCKOUT, &[], b"lock").unwrap();
    change(&mut device, PLATFORM, &[], b"plat").unwrap();
    let mut session = start(&mut device, SessionType::HMAC);
    // lockoutAuth is empty after it, platformAuth is what it was.
    for (who, key, after) in [
        (LOCKOUT, &b"lock"[..], &b""[..]),
        (PLATFORM, b"plat", b"plat"),
    ] {
        with_hmac(
            &mut device,
            &mut session,
            CommandCode::CLEAR,
            &[who],
            &who.to_be_bytes(),
            &[],
            key,
            false,
            Some(after),
        )
        .unwrap();
    }
}

#[test]
fn a_clear_empties_the_owner_and_lockout_values_and_keeps_the_platform_one() {
    for who in [LOCKOUT, PLATFORM] {
        let mut device = started();
        for of in [OWNER, PLATFORM, LOCKOUT] {
            change(&mut device, of, &[], b"set").unwrap();
        }
        clear(&mut device, who, b"set").unwrap();
        assert!(is_auth(&mut device, OWNER, &[]));
        assert!(is_auth(&mut device, LOCKOUT, &[]));
        assert!(is_auth(&mut device, PLATFORM, b"set"));
    }
}

#[test]
fn a_clear_deletes_the_owners_indexes_and_keeps_the_platforms() {
    let mut device = started();
    define(&mut device, OWNER, &[], OWNERS_INDEX, BOTH).unwrap();
    let platforms = BOTH | PLATFORMCREATE;
    define(&mut device, PLATFORM, &[], PLATFORMS_INDEX, platforms).unwrap();
    write(&mut device, PLATFORMS_INDEX, b"index", PLATFORMS_INDEX).unwrap();
    let name = nv_name(&mut device, PLATFORMS_INDEX).unwrap();
    clear(&mut device, PLATFORM, &[]).unwrap();
    assert_eq!(nv_name(&mut device, OWNERS_INDEX), Err(ResponseCode(0x18B)));
    assert_eq!(nv_name(&mut device, PLATFORMS_INDEX).unwrap(), name);
    let kept = read(&mut device, PLATFORMS_INDEX, b"index", PLATFORMS_INDEX);
    assert_eq!(kept.unwrap(), DATA);
}

#[test]
fn a_counter_defined_again_after_a_clear_does_not_repeat() {
    let mut device = started();
    let count = |device: &mut Device| {
        define(device, OWNER, &[], OWNERS_INDEX, BOTH | COUNTER).unwrap();
        let code = CommandCode::NV_INCREMENT;
        run(device, code, &[OWNER, OWNERS_INDEX], &[], &[]).unwrap();
        u64::from_be_bytes(
            read(device, OWNER, &[], OWNERS_INDEX)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    };
    let first = count(&mut device);
    clear(&mut device, PLATFORM, &[]).unwrap();
    assert!(count(&mut device) > first);
}

#[test]
fn a_clear_flushes_objects_and_changes_the_owners_seed() {
    let mut device = started();
    let storage = template(STORAGE, &[]);
    let (parent, before) = primary(&mut device, &[], &storage);
    let child = creation(&template(SIGNING, &[]));
    let reply = run(&mut device, CommandCode::CREATE, &[parent], &[], &child).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let load = [sized(&take_sized(&mut r)), sized(&take_sized(&mut r))].concat();
    run(&mut device, CommandCode::LOAD, &[parent], &[], &load).unwrap();
    clear(&mut device, LOCKOUT, &[]).unwrap();
    for handle in [PRIMARY, PRIMARY + 1] {
        let gone = plain(&mut device, CommandCode::READ_PUBLIC, &[handle], &[]);
        assert_eq!(status(gone), Err(ResponseCode(0x910)));
    }
    let (parent, after) = primary(&mut device, &[], &storage);
    assert_ne!(before, after);
    let refused = run(&mut device, CommandCode::LOAD, &[parent], &[], &load);
    assert_eq!(status(refused), Err(ResponseCode(0x1DF)));
}

/// The digest and ticket that `TPM2_Hash` gives for `hierarchy`, as `TPM2_Sign` takes them.
fn hashed(device: &mut Device, hierarchy: u32) -> (Vec<u8>, Vec<u8>) {
    let mut p = sized(b"data");
    p.extend_from_slice(&[0, 0x0B]);
    p.extend_from_slice(&hierarchy.to_be_bytes());
    let reply = plain(device, CommandCode::HASH, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let digest = take_sized(&mut r);
    let mut ticket = r.u16().unwrap().to_be_bytes().to_vec();
    ticket.extend_from_slice(&r.u32().unwrap().to_be_bytes());
    ticket.extend(sized(&take_sized(&mut r)));
    (digest, ticket)
}

fn sign_parameters((digest, ticket): &(Vec<u8>, Vec<u8>)) -> Vec<u8> {
    [&sized(digest)[..], &[0, 0x10], ticket].concat()
}

#[test]
fn a_clear_voids_owner_and_endorsement_tickets_and_keeps_platform_ones() {
    let mut device = started();
    let tickets = [OWNER, ENDORSEMENT, PLATFORM].map(|h| (h, hashed(&mut device, h)));
    clear(&mut device, PLATFORM, &[]).unwrap();
    let (key, _) = primary(&mut device, &[], &template(SIGNING, &[]));
    // The endorsement hierarchy has a proof again, so that the old ticket is judged against something.
    let fresh = hashed(&mut device, ENDORSEMENT);
    let mut sign = |ticket: &(Vec<u8>, Vec<u8>)| {
        let p = sign_parameters(ticket);
        status(run(&mut device, CommandCode::SIGN, &[key], &[], &p))
    };
    sign(&fresh).unwrap();
    for (hierarchy, ticket) in &tickets {
        let expected = if *hierarchy == PLATFORM {
            Ok(())
        } else {
            Err(ResponseCode(0x3E0))
        };
        assert_eq!(sign(ticket), expected, "{hierarchy:#x}");
    }
}

fn update_counter(device: &mut Device) -> u32 {
    let none = 0u32.to_be_bytes();
    let reply = plain(device, CommandCode::PCR_READ, &[], &none).unwrap();
    Reader::new(&reply.parameters).u32().unwrap()
}

#[test]
fn sessions_outlast_a_clear_and_a_policy_that_read_the_pcrs_does_not() {
    let mut device = started();
    let mut session = start(&mut device, SessionType::HMAC);
    let policy = start(&mut device, SessionType::POLICY);
    // TPM2_PolicyPCR over no PCR.
    let p = [0, 0, 0, 0, 0, 0];
    plain(&mut device, CommandCode::POLICY_PCR, &[policy.handle], &p).unwrap();
    let code = CommandCode::POLICY_GET_DIGEST;
    let reply = plain(&mut device, code, &[policy.handle], &[]).unwrap();
    let digest = take_sized(&mut Reader::new(&reply.parameters));
    let counter = update_counter(&mut device);
    clear(&mut device, PLATFORM, &[]).unwrap();
    assert_eq!(update_counter(&mut device), counter + 1);

    let p = creation(&template(STORAGE, &[]));
    let names = OWNER.to_be_bytes();
    with_hmac(
        &mut device,
        &mut session,
        CommandCode::CREATE_PRIMARY,
        &[OWNER],
        &names,
        &p,
        &[],
        false,
        Some(&[]),
    )
    .unwrap();
    let (key, _) = primary(&mut device, &[], &template(SIGNING, &digest));
    let auth = AuthorizationCommand {
        session_handle: policy.handle,
        nonce: &[],
        attributes: 1,
        hmac: &[],
    };
    let p = sign_parameters(&hashed(&mut device, OWNER));
    let refused = exchange(&mut device, CommandCode::SIGN, &[key], Some(auth), &p);
    assert_eq!(status(refused), Err(ResponseCode(0x128)));
}

#[test]
fn a_disabled_clear_does_nothing_until_the_platform_enables_it() {
    let mut device = started();
    change(&mut device, OWNER, &[], b"owner").unwrap();
    define(&mut device, OWNER, b"owner", OWNERS_INDEX, BOTH).unwrap();
    clear_control(&mut device, LOCKOUT, &[], 1).unwrap();
    for who in [LOCKOUT, PLATFORM] {
        assert_eq!(clear(&mut device, who, &[]), Err(DISABLED));
    }
    assert!(is_auth(&mut device, OWNER, b"owner"));
    nv_name(&mut device, OWNERS_INDEX).unwrap();
    // It lasts through a TPM Reset.
    power_cycle(&mut device, StartupType::CLEAR).unwrap();
    assert_eq!(clear(&mut device, PLATFORM, &[]), Err(DISABLED));
    // Lockout may set the flag and not clear it: TPM_RC_AUTH_FAIL with no session number.
    let refused = clear_control(&mut device, LOCKOUT, &[], 0);
    assert_eq!(refused, Err(ResponseCode(0x08E)));
    assert_eq!(clear(&mut device, PLATFORM, &[]), Err(DISABLED));
    clear_control(&mut device, PLATFORM, &[], 0).unwrap();
    clear(&mut device, PLATFORM, &[]).unwrap();
    clear_control(&mut device, PLATFORM, &[], 1).unwrap();
    assert_eq!(clear(&mut device, LOCKOUT, &[]), Err(DISABLED));
}

#[test]
fn clear_and_clear_control_take_only_their_parameters() {
    let mut device = started();
    let code = CommandCode::CLEAR_CONTROL;
    for (p, expected) in [(&[2][..], 0x1C4), (&[], 0x1DA), (&[1, 0], 0x095)] {
        let refused = status(run(&mut device, code, &[PLATFORM], &[], p));
        assert_eq!(refused, Err(ResponseCode(expected)), "{p:?}");
    }
    change(&mut device, OWNER, &[], b"kept").unwrap();
    let refused = status(run(&mut device, CommandCode::CLEAR, &[PLATFORM], &[], &[0]));
    assert_eq!(refused, Err(ResponseCode(0x095)));
    assert!(is_auth(&mut device, OWNER, b"kept"));
    let bare = plain(&mut device, CommandCode::CLEAR, &[PLATFORM], &[]);
    assert_eq!(status(bare), Err(ResponseCode(0x125)));
}

#[test]
fn startup_empties_the_platform_value_except_on_resume() {
    for (shutdown_kind, startup_kind, kept) in [
        (StartupType::CLEAR, StartupType::CLEAR, false),
        (StartupType::STATE, StartupType::CLEAR, false),
        (StartupType::STATE, StartupType::STATE, true),
    ] {
        let mut device = started();
        for who in [OWNER, PLATFORM, LOCKOUT] {
            change(&mut device, who, &[], b"set").unwrap();
        }
        shutdown(&mut device, shutdown_kind);
        power_cycle(&mut device, startup_kind).unwrap();
        assert!(is_auth(&mut device, OWNER, b"set"));
        assert!(is_auth(&mut device, LOCKOUT, b"set"));
        let platform: &[u8] = if kept { b"set" } else { b"" };
        assert!(is_auth(&mut device, PLATFORM, platform), "{kept}");
    }
}

#[test]
fn a_platform_change_and_a_clear_void_the_saved_state() {
    let refused = Err(ResponseCode(0x1C4));
    let resume = |act: &dyn Fn(&mut Device)| {
        let mut device = started();
        shutdown(&mut device, StartupType::STATE);
        act(&mut device);
        power_cycle(&mut device, StartupType::STATE)
    };
    let platform = |d: &mut Device| change(d, PLATFORM, &[], b"a").unwrap();
    assert_eq!(resume(&platform), refused);
    let cleared = |d: &mut Device| clear(d, PLATFORM, &[]).unwrap();
    assert_eq!(resume(&cleared), refused);
    // These are not part of the saved state, and a command that failed changed nothing.
    let others = |d: &mut Device| {
        change(d, OWNER, &[], b"a").unwrap();
        change(d, LOCKOUT, &[], b"a").unwrap();
        clear_control(d, PLATFORM, &[], 1).unwrap();
        assert_eq!(clear(d, PLATFORM, &[]), Err(DISABLED));
        assert_eq!(change(d, PLATFORM, b"x", b"a"), Err(BAD_AUTH));
    };
    assert_eq!(resume(&others), Ok(()));
}

#[test]
fn an_index_says_who_defined_it_and_the_owner_cannot_remove_the_platforms() {
    let mut device = started();
    change(&mut device, PLATFORM, &[], b"plat").unwrap();
    let platforms = BOTH | PLATFORMCREATE;
    let refused = define(&mut device, OWNER, &[], PLATFORMS_INDEX, platforms);
    assert_eq!(refused, Err(HANDLE_ATTRIBUTES));
    let refused = define(&mut device, PLATFORM, b"plat", PLATFORMS_INDEX, BOTH);
    assert_eq!(refused, Err(HANDLE_ATTRIBUTES));
    let refused = define(&mut device, PLATFORM, &[], PLATFORMS_INDEX, platforms);
    assert_eq!(refused, Err(BAD_AUTH));
    define(&mut device, PLATFORM, b"plat", PLATFORMS_INDEX, platforms).unwrap();
    define(&mut device, OWNER, &[], OWNERS_INDEX, BOTH).unwrap();
    // platformAuth reads and writes no index here.
    let written = write(&mut device, PLATFORM, b"plat", PLATFORMS_INDEX);
    assert_eq!(written, Err(NV_AUTHORIZATION));
    let removed = undefine(&mut device, OWNER, &[], PLATFORMS_INDEX);
    assert_eq!(removed, Err(NV_AUTHORIZATION));
    nv_name(&mut device, PLATFORMS_INDEX).unwrap();
    let removed = undefine(&mut device, PLATFORM, &[], PLATFORMS_INDEX);
    assert_eq!(removed, Err(BAD_AUTH));
    // The platform removes its own and the owner's.
    undefine(&mut device, PLATFORM, b"plat", PLATFORMS_INDEX).unwrap();
    undefine(&mut device, PLATFORM, b"plat", OWNERS_INDEX).unwrap();
}

#[test]
fn no_value_is_shown_by_debug_output() {
    let mut device = started();
    for who in [OWNER, PLATFORM, LOCKOUT] {
        change(&mut device, who, &[], &[201, 202, 203]).unwrap();
    }
    assert!(!format!("{device:?}").contains("201"));
}
