//! Dictionary attack protection (Library Rev 01.59 Part 1 19.8; Part 3 5.6, 25.2 and 25.3), with `tpmkit` building the
//! commands and splitting the responses.
//!
//! HMACs are computed here from FIPS 198-1's definition, and response codes and property tags are written as their
//! values. Nothing is a result about any other TPM.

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
const PLATFORM: u32 = 0x4000_000C;
const INDEX: u32 = 0x0100_0001;

/// `OWNERWRITE`, `AUTHWRITE`, `OWNERREAD` and `AUTHREAD`: protected.
const PROTECTED: u32 = (1 << 1) | (1 << 2) | (1 << 17) | (1 << 18);
const NO_DA: u32 = 1 << 25;
const PLATFORMCREATE: u32 = 1 << 30;

const STORAGE: u32 = 0x0003_0072;
const SIGNING: u32 = 0x0004_0072;
const KEY_NO_DA: u32 = 1 << 10;
const USER_WITH_AUTH: u32 = 1 << 6;

const AUTH_FAIL: ResponseCode = ResponseCode(0x98E);
const BAD_AUTH: ResponseCode = ResponseCode(0x9A2);
const LOCKED: ResponseCode = ResponseCode(0x921);
const POLICY_FAIL: ResponseCode = ResponseCode(0x99D);

const PERMANENT: u32 = 0x200;
const COUNTER: u32 = 0x20E;
const MAX_TRIES: u32 = 0x20F;
const INTERVAL: u32 = 0x210;
const RECOVERY: u32 = 0x211;
const IN_LOCKOUT: u32 = 1 << 9;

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

fn sized(octets: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(octets.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(octets);
    out
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = r.u16().unwrap();
    r.bytes(usize::from(n)).unwrap().to_vec()
}

struct Reply {
    handles: Vec<u32>,
    parameters: Vec<u8>,
    nonce: Vec<u8>,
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
            CommandCode::HASH_SEQUENCE_START,
        ]
        .contains(&code),
    );
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok(Reply {
            handles: s.handles.iter().collect(),
            parameters: s.parameters.to_vec(),
            nonce: s
                .authorizations
                .first()
                .map(|a| a.nonce.to_vec())
                .unwrap_or_default(),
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

fn power_cycle(device: &mut Device) {
    device.tpm_init();
    startup(device, StartupType::CLEAR).unwrap();
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR).unwrap();
    device
}

fn seconds(device: &mut Device, n: u64) {
    device.time_passed(Duration::from_secs(n));
}

fn property(device: &mut Device, tag: u32) -> u32 {
    let p = [6u32, tag, 1].map(u32::to_be_bytes).concat();
    let reply = plain(device, CommandCode::GET_CAPABILITY, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    r.u8().unwrap();
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (6, 1));
    assert_eq!(r.u32().unwrap(), tag);
    r.u32().unwrap()
}

fn counter(device: &mut Device) -> u32 {
    property(device, COUNTER)
}

fn change(device: &mut Device, who: u32, old: &[u8], new: &[u8]) -> Result<(), ResponseCode> {
    let code = CommandCode::HIERARCHY_CHANGE_AUTH;
    status(run(device, code, &[who], old, &sized(new)))
}

/// Uses lockoutAuth and changes nothing.
fn lockout(device: &mut Device, password: &[u8]) -> Result<(), ResponseCode> {
    let code = CommandCode(0x139);
    status(run(device, code, &[LOCKOUT], password, &[]))
}

fn parameters(
    device: &mut Device,
    max_tries: u32,
    recovery_time: u32,
    lockout_recovery: u32,
) -> Result<(), ResponseCode> {
    let p = [max_tries, recovery_time, lockout_recovery]
        .map(u32::to_be_bytes)
        .concat();
    status(run(device, CommandCode(0x13A), &[LOCKOUT], &[], &p))
}

/// `TPMT_PUBLIC` for an ECC P-256 key with SHA-256 names.
fn template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let words = |v: &[u16]| v.iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<u8>>();
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    if attributes & (1 << 17) != 0 {
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    } else {
        t.extend(words(&[0x0010, 0x0018, 0x000B]));
    }
    t.extend(words(&[0x0003, 0x0010, 0, 0]));
    t
}

fn creation(password: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(password), sized(&[])].concat();
    [sized(&sensitive), sized(public), vec![0; 6]].concat()
}

struct Key {
    handle: u32,
    name: Vec<u8>,
}

/// A primary key under the owner, whose password is `key`.
fn primary(device: &mut Device, attributes: u32, policy: &[u8]) -> Key {
    let p = creation(b"key", &template(attributes, policy));
    let code = CommandCode::CREATE_PRIMARY;
    let handle = run(device, code, &[OWNER], &[], &p).unwrap().handles[0];
    let reply = plain(device, CommandCode::READ_PUBLIC, &[handle], &[]).unwrap();
    let mut r = Reader::new(&reply.parameters);
    take_sized(&mut r);
    Key {
        handle,
        name: take_sized(&mut r),
    }
}

/// `TPM2_Sign` of a digest with the null ticket.
fn sign_parameters() -> Vec<u8> {
    let mut p = sized(&[5; 32]);
    p.extend_from_slice(&[0, 0x10, 0x80, 0x24, 0x40, 0, 0, 7, 0, 0]);
    p
}

fn sign(device: &mut Device, key: &Key, password: &[u8]) -> Result<(), ResponseCode> {
    let p = sign_parameters();
    status(run(device, CommandCode::SIGN, &[key.handle], password, &p))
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

/// `TPM2_Sign` in a session. The `hmac` field is the HMAC keyed by `key`, or `raw` as it is.
fn sign_in(
    device: &mut Device,
    session: &mut Session,
    of: &Key,
    key: Option<&[u8]>,
    raw: &[u8],
) -> Result<(), ResponseCode> {
    let p = sign_parameters();
    let nonce = [9; 16];
    let code = CommandCode::SIGN;
    let cp = hash(&[&code.0.to_be_bytes(), &of.name, &p]);
    let mac = key.map(|k| hmac(k, &[&cp, &nonce, &session.nonce_tpm, &[1]]));
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &nonce,
        attributes: 1,
        hmac: mac.as_ref().map_or(raw, |m| &m[..]),
    };
    let reply = exchange(device, code, &[of.handle], Some(auth), &p)?;
    session.nonce_tpm = reply.nonce;
    Ok(())
}

/// Runs an assertion that has no parameters, or `TPM2_PolicyCommandCode(TPM2_Sign)`.
fn assert_policy(device: &mut Device, session: &Session, code: CommandCode) {
    let p = if code == CommandCode::POLICY_COMMAND_CODE {
        CommandCode::SIGN.0.to_be_bytes().to_vec()
    } else {
        Vec::new()
    };
    plain(device, code, &[session.handle], &p).unwrap();
}

/// `TPM2_PolicyAuthValue`'s digest, which `TPM2_PolicyPassword` shares.
fn wants_auth() -> [u8; 32] {
    hash(&[&[0; 32], &0x016B_u32.to_be_bytes()])
}

fn wants_sign() -> [u8; 32] {
    let codes = [0x016C_u32, 0x015D].map(u32::to_be_bytes).concat();
    hash(&[&[0; 32], &codes])
}

fn define(device: &mut Device, by: u32, attributes: u32) -> Result<(), ResponseCode> {
    let mut public = INDEX.to_be_bytes().to_vec();
    public.extend_from_slice(&[0, 0x0B]);
    public.extend_from_slice(&attributes.to_be_bytes());
    public.extend_from_slice(&[0, 0, 0, 8]);
    let p = [sized(b"index"), sized(&public)].concat();
    let code = CommandCode::NV_DEFINE_SPACE;
    status(run(device, code, &[by], &[], &p))
}

fn write(device: &mut Device, who: u32, password: &[u8]) -> Result<(), ResponseCode> {
    let p = [sized(&[1; 8]), vec![0, 0]].concat();
    let code = CommandCode::NV_WRITE;
    status(run(device, code, &[who, INDEX], password, &p))
}

/// Fails the key's password until the device is in lockout.
fn lock(device: &mut Device, key: &Key) {
    for _ in 0..3 {
        assert_eq!(sign(device, key, b"no"), Err(AUTH_FAIL));
    }
}

#[test]
fn a_new_device_has_the_first_settings() {
    let mut device = started();
    for (tag, value) in [
        (PERMANENT, 0),
        (COUNTER, 0),
        (MAX_TRIES, 3),
        (INTERVAL, 1000),
        (RECOVERY, 1000),
    ] {
        assert_eq!(property(&mut device, tag), value, "{tag:#x}");
    }
}

#[test]
fn a_protected_key_locks_after_three_wrong_passwords_and_an_exempt_one_never() {
    let mut device = started();
    let guarded = primary(&mut device, SIGNING, &[]);
    let exempt = primary(&mut device, SIGNING | KEY_NO_DA, &[]);
    for _ in 0..5 {
        assert_eq!(sign(&mut device, &exempt, b"no"), Err(BAD_AUTH));
    }
    assert_eq!(counter(&mut device), 0);
    for n in 1..=3 {
        assert_eq!(property(&mut device, PERMANENT), 0);
        assert_eq!(sign(&mut device, &guarded, b"no"), Err(AUTH_FAIL));
        assert_eq!(counter(&mut device), n);
    }
    assert_eq!(property(&mut device, PERMANENT), IN_LOCKOUT);
    // The right and the wrong password are answered alike, and nothing more is counted.
    assert_eq!(sign(&mut device, &guarded, b"key"), Err(LOCKED));
    assert_eq!(sign(&mut device, &guarded, b"no"), Err(LOCKED));
    assert_eq!(counter(&mut device), 3);
    sign(&mut device, &exempt, b"key").unwrap();
}

#[test]
fn a_parent_is_protected_and_so_is_a_loaded_child() {
    let mut device = started();
    let parent = primary(&mut device, STORAGE, &[]);
    let p = creation(b"child", &template(SIGNING, &[]));
    let code = CommandCode::CREATE;
    let refused = status(run(&mut device, code, &[parent.handle], b"no", &p));
    assert_eq!(refused, Err(AUTH_FAIL));
    let reply = run(&mut device, code, &[parent.handle], b"key", &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let blob = [sized(&take_sized(&mut r)), sized(&take_sized(&mut r))].concat();
    let code = CommandCode::LOAD;
    let refused = status(run(&mut device, code, &[parent.handle], b"no", &blob));
    assert_eq!(refused, Err(AUTH_FAIL));
    let child = run(&mut device, code, &[parent.handle], b"key", &blob).unwrap();
    let child = Key {
        handle: child.handles[0],
        name: Vec::new(),
    };
    assert_eq!(sign(&mut device, &child, b"no"), Err(AUTH_FAIL));
    assert_eq!(counter(&mut device), 3);
    assert_eq!(sign(&mut device, &child, b"child"), Err(LOCKED));
}

#[test]
fn owner_platform_pcrs_and_sequences_are_never_counted_or_locked() {
    let mut device = started();
    let guarded = primary(&mut device, SIGNING, &[]);
    lock(&mut device, &guarded);
    for who in [OWNER, PLATFORM] {
        assert_eq!(change(&mut device, who, b"no", b""), Err(BAD_AUTH));
        change(&mut device, who, b"", b"").unwrap();
    }
    let code = CommandCode::PCR_EXTEND;
    let none = 0u32.to_be_bytes();
    assert_eq!(
        status(run(&mut device, code, &[0], b"no", &none)),
        Err(BAD_AUTH)
    );
    run(&mut device, code, &[0], b"", &none).unwrap();
    let p = [sized(b"seq"), vec![0, 0x0B]].concat();
    let code = CommandCode::HASH_SEQUENCE_START;
    let sequence = plain(&mut device, code, &[], &p).unwrap().handles;
    let code = CommandCode::SEQUENCE_UPDATE;
    let data = sized(b"data");
    let refused = status(run(&mut device, code, &sequence, b"no", &data));
    assert_eq!(refused, Err(BAD_AUTH));
    run(&mut device, code, &sequence, b"seq", &data).unwrap();
    assert_eq!(counter(&mut device), 3);
}

#[test]
fn an_index_without_no_da_is_protected_and_the_owner_is_not() {
    for (by, extra) in [(OWNER, 0), (PLATFORM, PLATFORMCREATE)] {
        let mut device = started();
        define(&mut device, by, PROTECTED | extra).unwrap();
        for n in 1..=3 {
            assert_eq!(write(&mut device, INDEX, b"no"), Err(AUTH_FAIL));
            assert_eq!(counter(&mut device), n);
        }
        // The platform's indexes are locked out too (Part 3 5.6).
        assert_eq!(write(&mut device, INDEX, b"index"), Err(LOCKED));
        write(&mut device, OWNER, b"").unwrap();
    }
    let mut device = started();
    define(&mut device, OWNER, PROTECTED | NO_DA).unwrap();
    for _ in 0..4 {
        assert_eq!(write(&mut device, INDEX, b"no"), Err(BAD_AUTH));
    }
    write(&mut device, INDEX, b"index").unwrap();
    assert_eq!(counter(&mut device), 0);
}

#[test]
fn an_hmac_session_is_counted_and_locked_like_a_password() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    let mut session = start(&mut device, SessionType::HMAC);
    // A wrong key, and an HMAC left out although the key is not empty.
    let refused = sign_in(&mut device, &mut session, &key, Some(b"no"), &[]);
    assert_eq!(refused, Err(AUTH_FAIL));
    let refused = sign_in(&mut device, &mut session, &key, None, &[]);
    assert_eq!(refused, Err(AUTH_FAIL));
    assert_eq!(counter(&mut device), 2);
    // The session is as it was.
    sign_in(&mut device, &mut session, &key, Some(b"key"), &[]).unwrap();
    let refused = sign_in(&mut device, &mut session, &key, Some(b"no"), &[]);
    assert_eq!(refused, Err(AUTH_FAIL));
    let refused = sign_in(&mut device, &mut session, &key, Some(b"key"), &[]);
    assert_eq!(refused, Err(LOCKED));
}

#[test]
fn a_policy_that_asks_for_the_password_is_counted_and_locked() {
    for assertion in [CommandCode::POLICY_AUTH_VALUE, CommandCode::POLICY_PASSWORD] {
        let mut device = started();
        let key = primary(&mut device, SIGNING, &wants_auth());
        let mut session = start(&mut device, SessionType::POLICY);
        assert_policy(&mut device, &session, assertion);
        let hmac = assertion == CommandCode::POLICY_AUTH_VALUE;
        let give = |d: &mut Device, s: &mut Session, password: &[u8]| {
            sign_in(d, s, &key, hmac.then_some(password), password)
        };
        for n in 1..=3 {
            assert_eq!(give(&mut device, &mut session, b"no"), Err(AUTH_FAIL));
            assert_eq!(counter(&mut device), n);
        }
        assert_eq!(give(&mut device, &mut session, b"key"), Err(LOCKED));
        // The lockout is said before the policy is judged.
        let other = primary(&mut device, SIGNING, &[1; 32]);
        let refused = sign_in(&mut device, &mut session, &other, None, &[]);
        assert_eq!(refused, Err(LOCKED));
        power_cycle(&mut device);
    }
}

#[test]
fn a_policy_that_asks_for_no_password_is_neither_counted_nor_locked() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &wants_sign());
    let guarded = primary(&mut device, SIGNING, &[]);
    let mut session = start(&mut device, SessionType::POLICY);
    // The assertion not yet run: a policy failure counts nothing.
    let refused = sign_in(&mut device, &mut session, &key, None, &[]);
    assert_eq!(refused, Err(POLICY_FAIL));
    assert_policy(&mut device, &session, CommandCode::POLICY_COMMAND_CODE);
    let refused = sign_in(&mut device, &mut session, &key, Some(b"no"), &[]);
    assert_eq!(refused, Err(BAD_AUTH));
    assert_eq!(counter(&mut device), 0);
    lock(&mut device, &guarded);
    sign_in(&mut device, &mut session, &key, None, &[]).unwrap();
}

#[test]
fn a_key_that_only_its_policy_authorizes_is_locked_before_that_is_said() {
    let mut device = started();
    let key = primary(&mut device, SIGNING & !USER_WITH_AUTH, &wants_sign());
    assert_eq!(sign(&mut device, &key, b"no"), Err(POLICY_FAIL));
    assert_eq!(counter(&mut device), 0);
    let guarded = primary(&mut device, SIGNING, &[]);
    lock(&mut device, &guarded);
    assert_eq!(sign(&mut device, &key, b"key"), Err(LOCKED));
}

#[test]
fn a_wrong_lockout_auth_shuts_lockout_until_its_time_has_passed() {
    let mut device = started();
    change(&mut device, LOCKOUT, b"", b"lock").unwrap();
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    assert_eq!(counter(&mut device), 0);
    assert_eq!(lockout(&mut device, b"lock"), Err(LOCKED));
    assert_eq!(change(&mut device, LOCKOUT, b"lock", b""), Err(LOCKED));
    let mut session = start(&mut device, SessionType::HMAC);
    let code = CommandCode(0x139);
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &[9; 16],
        attributes: 1,
        hmac: &[],
    };
    let refused = status(exchange(&mut device, code, &[LOCKOUT], Some(auth), &[]));
    assert_eq!(refused, Err(LOCKED));
    session.nonce_tpm.clear();
    // The others are not behind it.
    change(&mut device, OWNER, b"", b"").unwrap();
    change(&mut device, PLATFORM, b"", b"").unwrap();
    seconds(&mut device, 999);
    assert_eq!(lockout(&mut device, b"lock"), Err(LOCKED));
    seconds(&mut device, 1);
    lockout(&mut device, b"lock").unwrap();
    // The next failure waits as long again.
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    seconds(&mut device, 999);
    assert_eq!(lockout(&mut device, b"lock"), Err(LOCKED));
}

#[test]
fn a_wrong_hmac_of_lockout_auth_shuts_lockout() {
    let mut device = started();
    change(&mut device, LOCKOUT, b"", b"lock").unwrap();
    let session = start(&mut device, SessionType::HMAC);
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &[9; 16],
        attributes: 1,
        hmac: &[0; 32],
    };
    let code = CommandCode(0x139);
    let refused = status(exchange(&mut device, code, &[LOCKOUT], Some(auth), &[]));
    assert_eq!(refused, Err(AUTH_FAIL));
    assert_eq!(lockout(&mut device, b"lock"), Err(LOCKED));
}

#[test]
fn without_a_lockout_recovery_time_only_a_startup_brings_lockout_back() {
    let mut device = started();
    parameters(&mut device, 3, 1000, 0).unwrap();
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    seconds(&mut device, u64::from(u32::MAX));
    assert_eq!(lockout(&mut device, b""), Err(LOCKED));
    power_cycle(&mut device);
    lockout(&mut device, b"").unwrap();
}

#[test]
fn a_power_cycle_loses_the_time_and_keeps_the_lockout() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    assert_eq!(sign(&mut device, &key, b"no"), Err(AUTH_FAIL));
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    seconds(&mut device, 999);
    shutdown(&mut device, StartupType::CLEAR);
    device.tpm_init();
    // Time said before TPM2_Startup counts for nothing.
    seconds(&mut device, 5000);
    startup(&mut device, StartupType::CLEAR).unwrap();
    seconds(&mut device, 999);
    assert_eq!(counter(&mut device), 1);
    assert_eq!(lockout(&mut device, b""), Err(LOCKED));
    seconds(&mut device, 1);
    assert_eq!(counter(&mut device), 0);
    lockout(&mut device, b"").unwrap();
}

#[test]
fn failed_tries_go_down_one_for_each_recovery_time_without_a_failure() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    // Time with nothing to recover from is not saved up.
    seconds(&mut device, 5000);
    lock(&mut device, &key);
    for _ in 0..999 {
        device.time_passed(Duration::from_millis(1000));
    }
    device.time_passed(Duration::from_millis(999));
    assert_eq!(counter(&mut device), 3);
    device.time_passed(Duration::from_millis(1));
    assert_eq!(counter(&mut device), 2);
    sign(&mut device, &key, b"key").unwrap();
    // A new failure starts the time again.
    seconds(&mut device, 999);
    assert_eq!(sign(&mut device, &key, b"no"), Err(AUTH_FAIL));
    seconds(&mut device, 999);
    assert_eq!(counter(&mut device), 3);
    seconds(&mut device, 1002);
    assert_eq!(counter(&mut device), 1);
    seconds(&mut device, u64::MAX);
    assert_eq!(counter(&mut device), 0);
}

#[test]
fn lock_reset_empties_the_counter_and_needs_lockout_auth() {
    let mut device = started();
    change(&mut device, LOCKOUT, b"", b"lock").unwrap();
    let key = primary(&mut device, SIGNING, &[]);
    lock(&mut device, &key);
    let code = CommandCode(0x139);
    for who in [OWNER, PLATFORM] {
        let refused = status(run(&mut device, code, &[who], b"", &[]));
        assert_eq!(refused, Err(ResponseCode(0x184)));
    }
    let bare = status(plain(&mut device, code, &[LOCKOUT], &[]));
    assert_eq!(bare, Err(ResponseCode(0x125)));
    let extra = status(run(&mut device, code, &[LOCKOUT], b"lock", &[0]));
    assert_eq!(extra, Err(ResponseCode(0x095)));
    assert_eq!(counter(&mut device), 3);
    lockout(&mut device, b"lock").unwrap();
    assert_eq!(counter(&mut device), 0);
    sign(&mut device, &key, b"key").unwrap();
}

#[test]
fn the_parameters_are_taken_and_the_counter_is_left() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    for _ in 0..2 {
        assert_eq!(sign(&mut device, &key, b"no"), Err(AUTH_FAIL));
    }
    parameters(&mut device, 2, 10, 20).unwrap();
    for (tag, value) in [(COUNTER, 2), (MAX_TRIES, 2), (INTERVAL, 10), (RECOVERY, 20)] {
        assert_eq!(property(&mut device, tag), value, "{tag:#x}");
    }
    assert_eq!(sign(&mut device, &key, b"key"), Err(LOCKED));
    seconds(&mut device, 10);
    sign(&mut device, &key, b"key").unwrap();
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    seconds(&mut device, 20);
    // No tries at all.
    parameters(&mut device, 0, 10, 20).unwrap();
    assert_eq!(sign(&mut device, &key, b"key"), Err(LOCKED));
    assert_eq!(property(&mut device, PERMANENT), IN_LOCKOUT);
}

#[test]
fn a_recovery_time_of_zero_turns_the_counter_off() {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    lock(&mut device, &key);
    parameters(&mut device, 3, 0, 20).unwrap();
    assert_eq!(counter(&mut device), 0);
    for _ in 0..5 {
        assert_eq!(sign(&mut device, &key, b"no"), Err(AUTH_FAIL));
    }
    assert_eq!(counter(&mut device), 0);
    // And no count for going without a shutdown.
    power_cycle(&mut device);
    assert_eq!(counter(&mut device), 0);
}

#[test]
fn bad_parameters_change_nothing() {
    let mut device = started();
    let code = CommandCode(0x13A);
    for (length, expected) in [(3, 0x1DA), (4, 0x2DA), (11, 0x3DA), (13, 0x095)] {
        let p = vec![1; length];
        let refused = status(run(&mut device, code, &[LOCKOUT], b"", &p));
        assert_eq!(refused, Err(ResponseCode(expected)), "{length}");
    }
    let refused = status(run(&mut device, code, &[OWNER], b"", &[0; 12]));
    assert_eq!(refused, Err(ResponseCode(0x184)));
    assert_eq!(property(&mut device, MAX_TRIES), 3);
}

/// What the counter reads after a use of a protected key, `after` it, and a power cycle.
fn counted_at_startup(after: impl Fn(&mut Device)) -> u32 {
    let mut device = started();
    let key = primary(&mut device, SIGNING, &[]);
    sign(&mut device, &key, b"key").unwrap();
    after(&mut device);
    power_cycle(&mut device);
    counter(&mut device)
}

#[test]
fn a_protected_use_without_a_shutdown_after_it_counts_at_startup() {
    assert_eq!(counted_at_startup(|_| {}), 1);
    assert_eq!(counted_at_startup(|d| shutdown(d, StartupType::CLEAR)), 0);
    assert_eq!(counted_at_startup(|d| shutdown(d, StartupType::STATE)), 0);
    // Errata 1.8 2.2: a use after the shutdown.
    let used_again = |d: &mut Device| {
        shutdown(d, StartupType::CLEAR);
        let key = primary(d, SIGNING, &[]);
        sign(d, &key, b"key").unwrap();
    };
    assert_eq!(counted_at_startup(used_again), 1);
    // What voids the saved state voids the shutdown: a PCR reset, or a change of platformAuth.
    let reset = |d: &mut Device| {
        shutdown(d, StartupType::STATE);
        run(d, CommandCode::PCR_RESET, &[16], b"", &[]).unwrap();
        let none = [0, 0, 0, 1, 0, 0x0B];
        let digest = [&none[..], &[1; 32]].concat();
        run(d, CommandCode::PCR_EXTEND, &[0], b"", &digest).unwrap();
    };
    assert_eq!(counted_at_startup(reset), 1);
    let platform = |d: &mut Device| {
        shutdown(d, StartupType::STATE);
        change(d, PLATFORM, b"", b"p").unwrap();
    };
    assert_eq!(counted_at_startup(platform), 1);
}

#[test]
fn a_boot_without_a_protected_use_counts_nothing_and_each_use_counts_once() {
    let mut device = started();
    define(&mut device, OWNER, PROTECTED | NO_DA).unwrap();
    write(&mut device, INDEX, b"index").unwrap();
    lockout(&mut device, b"").unwrap();
    power_cycle(&mut device);
    assert_eq!(counter(&mut device), 0);
    let key = primary(&mut device, SIGNING, &[]);
    sign(&mut device, &key, b"key").unwrap();
    power_cycle(&mut device);
    power_cycle(&mut device);
    assert_eq!(counter(&mut device), 1);
    // Never past maxTries.
    for _ in 0..4 {
        let key = primary(&mut device, SIGNING, &[]);
        let _ = sign(&mut device, &key, b"key");
        power_cycle(&mut device);
    }
    assert_eq!(counter(&mut device), 3);
    // Nor when the boot that used a key also filled the counter.
    lockout(&mut device, b"").unwrap();
    let key = primary(&mut device, SIGNING, &[]);
    lock(&mut device, &key);
    power_cycle(&mut device);
    assert_eq!(counter(&mut device), 3);
}

#[test]
fn a_clear_installs_the_first_settings_again() {
    let mut device = started();
    parameters(&mut device, 5, 7, 9).unwrap();
    let key = primary(&mut device, SIGNING, &[]);
    assert_eq!(sign(&mut device, &key, b"no"), Err(AUTH_FAIL));
    assert_eq!(lockout(&mut device, b"no"), Err(AUTH_FAIL));
    run(&mut device, CommandCode::CLEAR, &[PLATFORM], b"", &[]).unwrap();
    for (tag, value) in [
        (COUNTER, 0),
        (MAX_TRIES, 3),
        (INTERVAL, 1000),
        (RECOVERY, 1000),
    ] {
        assert_eq!(property(&mut device, tag), value, "{tag:#x}");
    }
    lockout(&mut device, b"").unwrap();
}

#[test]
fn the_permanent_attributes_say_what_is_set() {
    let mut device = started();
    change(&mut device, OWNER, b"", b"o").unwrap();
    assert_eq!(property(&mut device, PERMANENT), 1);
    change(&mut device, LOCKOUT, b"", b"l").unwrap();
    assert_eq!(property(&mut device, PERMANENT), 1 | 1 << 2);
    let code = CommandCode::CLEAR_CONTROL;
    run(&mut device, code, &[PLATFORM], b"", &[1]).unwrap();
    assert_eq!(property(&mut device, PERMANENT), 1 | 1 << 2 | 1 << 8);
    // Those of dictionary attack protection are together, in tag order.
    let p = [6u32, 0x20E, 4].map(u32::to_be_bytes).concat();
    let reply = plain(&mut device, CommandCode::GET_CAPABILITY, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    assert_eq!(r.u8().unwrap(), 1);
    assert_eq!((r.u32().unwrap(), r.u32().unwrap()), (6, 4));
    let tags: Vec<u32> = (0..4)
        .map(|_| {
            let tag = r.u32().unwrap();
            r.u32().unwrap();
            tag
        })
        .collect();
    assert_eq!(tags, [COUNTER, MAX_TRIES, INTERVAL, RECOVERY]);
}
