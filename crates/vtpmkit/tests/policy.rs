//! The first slice of policy sessions: `TPM2_PolicyAuthValue`, `TPM2_PolicyGetDigest` and `TPM2_Sign` authorized by a
//! policy session, with `tpmkit` building the commands and `ring` verifying the signatures.
//!
//! Expected digests and HMACs are computed here from Part 1 19.6 and 19.7 and Part 3 23.17 over `sha2`, with FIPS 198-1
//! written out. Nothing is a result about any other TPM.

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const PRIMARY: u32 = 0x8000_0000;
const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;
/// The signing key with `userWithAuth` CLEAR.
const POLICY_ONLY: u32 = 0x0004_0432;
const CONTINUE: u8 = 1;
const MESSAGE: &[u8] = b"signed under a policy";
const CALLER: [u8; 16] = [9; 16];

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

/// The digest of a new session after one `TPM2_PolicyAuthValue` (Part 3 23.17, equation (36)).
fn auth_value_policy() -> [u8; 32] {
    hash(&[&[0; 32], &0x0000_016Bu32.to_be_bytes()])
}

fn sized(contents: &[u8]) -> Vec<u8> {
    let n = u16::try_from(contents.len()).unwrap();
    [&n.to_be_bytes()[..], contents].concat()
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    if attributes & 0x0001_0000 == 0 {
        t.extend(words(&[0x0010, 0x0018, 0x000B]));
    } else {
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    }
    t.extend(words(&[0x0003, 0x0010]));
    t.extend(sized(&[]));
    t.extend(sized(&[]));
    t
}

fn creation(auth: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(&[])].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

/// The response handles, the parameters and the session block.
type Success = (Vec<u32>, Vec<u8>, Vec<u8>);

fn exchange(
    device: &mut Device,
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    response_handles: usize,
) -> Result<Success, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 1024];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => {
            // A session block ends the response: the nonce, the attributes and the HMAC.
            let session = if tag == SessionsTag::Sessions {
                let after = 10 + 4 * response_handles + 4 + s.parameters.len();
                reply[after..].to_vec()
            } else {
                Vec::new()
            };
            Ok((s.handles.iter().collect(), s.parameters.to_vec(), session))
        }
        Response::Error(e) => Err(e.code),
    }
}

fn plain(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let tag = SessionsTag::NoSessions;
    exchange(device, tag, code, handles, &[], parameters, 0).map(|(_, p, _)| p)
}

fn password(value: &[u8]) -> AuthorizationCommand<'_> {
    AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: value,
    }
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    plain(&mut device, CommandCode::STARTUP, &[], &clear).unwrap();
    let parameters = creation(&[], &template(STORAGE, &[]));
    let (handles, ..) = exchange(
        &mut device,
        SessionsTag::Sessions,
        CommandCode::CREATE_PRIMARY,
        &[OWNER],
        &[password(&[])],
        &parameters,
        1,
    )
    .unwrap();
    assert_eq!(handles, [PRIMARY]);
    device
}

fn create(device: &mut Device, public: &[u8], auth: &[u8]) -> Result<Vec<u8>, ResponseCode> {
    let tag = SessionsTag::Sessions;
    let code = CommandCode::CREATE;
    let parameters = creation(auth, public);
    exchange(
        device,
        tag,
        code,
        &[PRIMARY],
        &[password(&[])],
        &parameters,
        0,
    )
    .map(|(_, p, _)| p)
}

fn load(device: &mut Device, private: &[u8], public: &[u8]) -> Result<u32, ResponseCode> {
    let tag = SessionsTag::Sessions;
    let code = CommandCode::LOAD;
    let parameters = [sized(private), sized(public)].concat();
    exchange(
        device,
        tag,
        code,
        &[PRIMARY],
        &[password(&[])],
        &parameters,
        1,
    )
    .map(|(h, ..)| h[0])
}

struct Key {
    handle: u32,
    name: Vec<u8>,
    public: Vec<u8>,
}

fn key(device: &mut Device, attributes: u32, policy: &[u8], auth: &[u8]) -> Key {
    let reply = create(device, &template(attributes, policy), auth).unwrap();
    let mut r = Reader::new(&reply);
    let private = take_sized(&mut r);
    let public = take_sized(&mut r);
    let handle = load(device, &private, &public).unwrap();
    let name = [&[0, 0x0B][..], &hash(&[&public])].concat();
    Key {
        handle,
        name,
        public,
    }
}

#[derive(Clone)]
struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
}

fn start_parameters(kind: u8) -> Vec<u8> {
    let mut start = sized(&CALLER);
    start.extend(words(&[0]));
    start.push(kind);
    start.extend(words(&[0x0010, 0x000B]));
    start
}

fn try_start(device: &mut Device, kind: SessionType) -> Result<Session, ResponseCode> {
    let null = PermanentHandle::NULL.0;
    let (handles, reply, _) = exchange(
        device,
        SessionsTag::NoSessions,
        CommandCode::START_AUTH_SESSION,
        &[null, null],
        &[],
        &start_parameters(kind.0),
        1,
    )?;
    Ok(Session {
        handle: handles[0],
        nonce_tpm: take_sized(&mut Reader::new(&reply)),
    })
}

fn start(device: &mut Device, kind: SessionType) -> Session {
    try_start(device, kind).unwrap()
}

fn auth_value(device: &mut Device, session: u32) -> Result<(), ResponseCode> {
    let code = CommandCode::POLICY_AUTH_VALUE;
    plain(device, code, &[session], &[]).map(|p| assert_eq!(p, [] as [u8; 0]))
}

fn digest(device: &mut Device, session: u32) -> Result<Vec<u8>, ResponseCode> {
    let code = CommandCode::POLICY_GET_DIGEST;
    let reply = plain(device, code, &[session], &[])?;
    let mut r = Reader::new(&reply);
    let digest = take_sized(&mut r);
    r.finish().unwrap();
    Ok(digest)
}

fn flush(device: &mut Device, handle: u32) -> Result<(), ResponseCode> {
    let code = CommandCode::FLUSH_CONTEXT;
    plain(device, code, &[], &handle.to_be_bytes()).map(|_| ())
}

/// `digest`, the key's own scheme, and the null ticket.
fn sign_parameters() -> Vec<u8> {
    let mut p = sized(&hash(&[MESSAGE]));
    p.extend(words(&[0x0010, 0x8024, 0x4000, 0x0007]));
    p.extend(sized(&[]));
    p
}

fn verifies(public: &[u8], reply: &[u8]) -> bool {
    let mut r = Reader::new(reply);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x0018, 0x000B));
    let signature = [take_sized(&mut r), take_sized(&mut r)].concat();
    // The template's empty point is replaced by two coordinates of 32 octets.
    let point = &public[public.len() - 68..];
    let point = [&[4][..], &point[2..34], &point[36..]].concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(MESSAGE, &signature)
        .is_ok()
}

/// `TPM2_Sign` authorized with a session, its HMAC computed under `key`, or left out. On success the signature and the
/// response's session block are checked, and the session's new nonce is taken.
fn sign(
    device: &mut Device,
    key: &Key,
    session: &mut Session,
    hmac_key: Option<&[u8]>,
    attributes: u8,
) -> Result<(), ResponseCode> {
    let code = CommandCode::SIGN;
    let parameters = sign_parameters();
    let cp = hash(&[&code.0.to_be_bytes(), &key.name, &parameters]);
    let mac = hmac_key.map(|k| hmac(k, &[&cp, &CALLER, &session.nonce_tpm, &[attributes]]));
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &CALLER,
        attributes,
        hmac: mac.as_ref().map_or(&[], |m| m),
    };
    let tag = SessionsTag::Sessions;
    let (_, reply, block) = exchange(device, tag, code, &[key.handle], &[auth], &parameters, 0)?;
    assert!(verifies(&key.public, &reply));
    let mut r = Reader::new(&block);
    let nonce_tpm = take_sized(&mut r);
    assert_ne!(nonce_tpm, session.nonce_tpm, "nonceTPM rolls");
    assert_eq!(r.bytes(1).unwrap(), [attributes]);
    let expected = hmac_key.map_or_else(Vec::new, |k| {
        let rp = hash(&[&[0; 4], &code.0.to_be_bytes(), &reply]);
        hmac(k, &[&rp, &nonce_tpm, &CALLER, &[attributes]]).to_vec()
    });
    assert_eq!(take_sized(&mut r), expected, "response HMAC");
    r.finish().unwrap();
    session.nonce_tpm = nonce_tpm;
    Ok(())
}

fn sign_with_password(device: &mut Device, key: &Key, value: &[u8]) -> Result<(), ResponseCode> {
    let tag = SessionsTag::Sessions;
    let code = CommandCode::SIGN;
    let auth = [password(value)];
    exchange(
        device,
        tag,
        code,
        &[key.handle],
        &auth,
        &sign_parameters(),
        0,
    )
    .map(|_| ())
}

/// Format-one codes about session 1 (Part 2 6.6).
const fn session_1(code: u32) -> ResponseCode {
    ResponseCode(code + 0x900)
}
const ATTRIBUTES: ResponseCode = session_1(0x082);
const HANDLE: ResponseCode = session_1(0x08B);
const POLICY_FAIL: ResponseCode = session_1(0x09D);
const BAD_AUTH: ResponseCode = session_1(0x0A2);

#[test]
fn policy_and_trial_sessions_keep_a_digest() {
    for kind in [SessionType::POLICY, SessionType::TRIAL] {
        let mut device = started();
        let session = start(&mut device, kind);
        assert_eq!(session.handle, 0x0300_0000);
        assert_eq!(session.nonce_tpm.len(), CALLER.len());
        assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
        auth_value(&mut device, session.handle).unwrap();
        let once = auth_value_policy();
        assert_eq!(digest(&mut device, session.handle).unwrap(), once);
        auth_value(&mut device, session.handle).unwrap();
        let twice = hash(&[&once, &0x0000_016Bu32.to_be_bytes()]);
        assert_eq!(digest(&mut device, session.handle).unwrap(), twice);
        flush(&mut device, session.handle).unwrap();
        assert_eq!(
            digest(&mut device, session.handle),
            Err(ResponseCode::REFERENCE_H0)
        );
    }
}

#[test]
fn the_policy_commands_take_only_a_policy_session() {
    let mut device = started();
    let hmac_session = start(&mut device, SessionType::HMAC);
    let policy = start(&mut device, SessionType::POLICY);
    let value_1 = ResponseCode(0x184);
    let handle_1 = ResponseCode(0x18B);
    for code in [
        CommandCode::POLICY_AUTH_VALUE,
        CommandCode::POLICY_GET_DIGEST,
    ] {
        for (handle, expected) in [
            (hmac_session.handle, value_1),
            (PRIMARY, value_1),
            // The HMAC session's slot under a policy session's handle type.
            (0x0300_0000, handle_1),
            (0x0300_0002, ResponseCode::REFERENCE_H0),
        ] {
            let refused = plain(&mut device, code, &[handle], &[]);
            assert_eq!(refused, Err(expected), "{code:?} {handle:08x}");
        }
        let long = plain(&mut device, code, &[policy.handle], &[0]);
        assert_eq!(long, Err(ResponseCode(0x095)));
        let tag = SessionsTag::Sessions;
        let auth = [password(&[])];
        let audited = exchange(&mut device, tag, code, &[policy.handle], &auth, &[], 0);
        assert_eq!(audited.map(|_| ()), Err(ResponseCode(0x145)));
    }
    assert_eq!(digest(&mut device, policy.handle).unwrap(), [0; 32]);
}

#[test]
fn a_key_with_user_with_auth_clear_signs_only_through_its_policy() {
    let mut device = started();
    let trial = start(&mut device, SessionType::TRIAL);
    auth_value(&mut device, trial.handle).unwrap();
    let wanted = digest(&mut device, trial.handle).unwrap();
    let key = key(&mut device, POLICY_ONLY, &wanted, b"secret\0");

    assert_eq!(
        sign_with_password(&mut device, &key, b"secret"),
        Err(POLICY_FAIL)
    );
    let mut plain_session = start(&mut device, SessionType::HMAC);
    let refused = sign(&mut device, &key, &mut plain_session, Some(b"secret"), 0);
    assert_eq!(refused, Err(POLICY_FAIL));

    let mut session = start(&mut device, SessionType::POLICY);
    auth_value(&mut device, session.handle).unwrap();
    // The policy needs the authValue: neither a wrong one, nor none, nor the empty key's HMAC.
    for wrong in [Some(&b"secreu"[..]), None, Some(&b""[..])] {
        let refused = sign(&mut device, &key, &mut session, wrong, CONTINUE);
        assert_eq!(refused, Err(BAD_AUTH), "{wrong:?}");
    }
    // A refusal changes nothing, so the same session then signs.
    sign(&mut device, &key, &mut session, Some(b"secret"), CONTINUE).unwrap();
}

#[test]
fn a_missing_or_wrong_policy_step_fails() {
    let mut device = started();
    let needs_step = key(&mut device, POLICY_ONLY, &auth_value_policy(), &[]);
    let mut session = start(&mut device, SessionType::POLICY);
    let refused = sign(&mut device, &needs_step, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_FAIL), "missing");
    auth_value(&mut device, session.handle).unwrap();
    auth_value(&mut device, session.handle).unwrap();
    let refused = sign(&mut device, &needs_step, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_FAIL), "one step too many");

    // An authPolicy that no assertion here produces, and no authPolicy at all.
    flush(&mut device, needs_step.handle).unwrap();
    for policy in [&[0x5A; 32][..], &[]] {
        let other = key(&mut device, POLICY_ONLY, policy, &[]);
        let mut fresh = start(&mut device, SessionType::POLICY);
        let refused = sign(&mut device, &other, &mut fresh, None, CONTINUE);
        assert_eq!(refused, Err(POLICY_FAIL), "{policy:?}");
        assert_eq!(
            sign_with_password(&mut device, &other, &[]),
            Err(POLICY_FAIL)
        );
        flush(&mut device, fresh.handle).unwrap();
        flush(&mut device, other.handle).unwrap();
    }
}

/// An `authPolicy` of zeros is the digest of a new session, so it asks for nothing (conformant: Part 1 19.7).
#[test]
fn a_policy_without_auth_value_needs_no_password_and_leaves_the_key_empty() {
    let mut device = started();
    let key = key(&mut device, SIGNING, &[0; 32], b"secret");
    let mut session = start(&mut device, SessionType::POLICY);
    // A non-empty HMAC is still checked, under the empty key: the authValue is not part of it.
    let refused = sign(&mut device, &key, &mut session, Some(b"secret"), CONTINUE);
    assert_eq!(refused, Err(BAD_AUTH));
    sign(&mut device, &key, &mut session, Some(&[]), CONTINUE).unwrap();
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();
    // With userWithAuth SET the policy adds a way in and takes none away.
    sign_with_password(&mut device, &key, b"secret").unwrap();
}

#[test]
fn a_used_policy_session_is_as_new_or_gone() {
    let mut device = started();
    let key = key(&mut device, POLICY_ONLY, &auth_value_policy(), b"pw");
    let mut session = start(&mut device, SessionType::POLICY);
    auth_value(&mut device, session.handle).unwrap();
    sign(&mut device, &key, &mut session, Some(b"pw"), CONTINUE).unwrap();
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
    let refused = sign(&mut device, &key, &mut session, Some(b"pw"), CONTINUE);
    assert_eq!(refused, Err(POLICY_FAIL));

    auth_value(&mut device, session.handle).unwrap();
    sign(&mut device, &key, &mut session, Some(b"pw"), 0).unwrap();
    let refused = sign(&mut device, &key, &mut session, Some(b"pw"), 0);
    assert_eq!(refused, Err(ResponseCode::REFERENCE_S0));
}

/// The reset after use forgets the `authValue` requirement too, not only the digest.
#[test]
fn a_used_session_no_longer_asks_for_the_auth_value() {
    let mut device = started();
    let with = key(&mut device, POLICY_ONLY, &auth_value_policy(), b"pw");
    let without = key(&mut device, POLICY_ONLY, &[0; 32], b"pw");
    let mut session = start(&mut device, SessionType::POLICY);
    auth_value(&mut device, session.handle).unwrap();
    sign(&mut device, &with, &mut session, Some(b"pw"), CONTINUE).unwrap();
    sign(&mut device, &without, &mut session, None, CONTINUE).unwrap();
}

#[test]
fn a_trial_session_authorizes_nothing() {
    let mut device = started();
    let fresh = key(&mut device, POLICY_ONLY, &[0; 32], &[]);
    let mut trial = start(&mut device, SessionType::TRIAL);
    // The digest matches, and the session is refused all the same.
    let refused = sign(&mut device, &fresh, &mut trial, None, CONTINUE);
    assert_eq!(refused, Err(ATTRIBUTES));
    flush(&mut device, fresh.handle).unwrap();
    let stepped = key(&mut device, POLICY_ONLY, &auth_value_policy(), &[]);
    auth_value(&mut device, trial.handle).unwrap();
    let refused = sign(&mut device, &stepped, &mut trial, None, CONTINUE);
    assert_eq!(refused, Err(ATTRIBUTES));
}

#[test]
fn a_session_handle_of_the_other_type_is_refused() {
    let mut device = started();
    let key = key(&mut device, SIGNING, &[0; 32], &[]);
    let mut hmac_session = start(&mut device, SessionType::HMAC);
    let mut policy = start(&mut device, SessionType::POLICY);
    hmac_session.handle ^= 0x0100_0000;
    policy.handle ^= 0x0100_0000;
    for session in [&mut hmac_session, &mut policy] {
        let refused = sign(&mut device, &key, session, None, CONTINUE);
        assert_eq!(refused, Err(HANDLE), "{:08x}", session.handle);
    }
}

/// Only a signing key can have a policy here: everything else refuses a policy session, a fresh one included.
#[test]
fn nothing_else_is_authorized_by_a_policy_session() {
    let mut device = started();
    let session = start(&mut device, SessionType::POLICY);
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &CALLER,
        attributes: CONTINUE,
        hmac: &[],
    };
    let public = template(SIGNING, &[]);
    let unavailable = ResponseCode::AUTH_UNAVAILABLE;
    let nv = [
        sized(&[]),
        sized(&[&[1, 0, 0, 1, 0, 0x0B, 2, 6, 0, 6][..], &words(&[0, 8])].concat()),
    ]
    .concat();
    for (code, handle, parameters, expected) in [
        (
            CommandCode::CREATE_PRIMARY,
            OWNER,
            creation(&[], &public),
            unavailable,
        ),
        (CommandCode::NV_DEFINE_SPACE, OWNER, nv.clone(), unavailable),
        (CommandCode::PCR_EXTEND, 0, vec![0; 4], unavailable),
        (
            CommandCode::CREATE,
            PRIMARY,
            creation(&[], &public),
            POLICY_FAIL,
        ),
    ] {
        let tag = SessionsTag::Sessions;
        let refused = exchange(&mut device, tag, code, &[handle], &[auth], &parameters, 0);
        assert_eq!(refused.map(|_| ()), Err(expected), "{code:?}");
    }
    // An index takes no policy session either, whatever its own attributes allow.
    let tag = SessionsTag::Sessions;
    let code = CommandCode::NV_DEFINE_SPACE;
    exchange(&mut device, tag, code, &[OWNER], &[password(&[])], &nv, 0).unwrap();
    for handle in [OWNER, 0x0100_0001] {
        let code = CommandCode::NV_WRITE;
        let parameters = [sized(&[1]), words(&[0])].concat();
        let handles = [handle, 0x0100_0001];
        let refused = exchange(&mut device, tag, code, &handles, &[auth], &parameters, 0);
        assert_eq!(refused.map(|_| ()), Err(unavailable), "{handle:08x}");
    }
}

#[test]
fn a_policy_is_taken_only_where_it_can_be_used_and_is_part_of_the_name() {
    let mut device = started();
    let size_2 = ResponseCode(0x2D5);
    for length in [1, 31, 33] {
        let public = template(SIGNING, &vec![0; length]);
        assert_eq!(create(&mut device, &public, &[]), Err(size_2), "{length}");
    }
    let storage = template(STORAGE, &[0; 32]);
    assert_eq!(create(&mut device, &storage, &[]), Err(ResponseCode(0x2C4)));
    let storage = template(STORAGE & !0x40, &[]);
    assert_eq!(create(&mut device, &storage, &[]), Err(ResponseCode(0x2C2)));

    let public = template(POLICY_ONLY, &auth_value_policy());
    let reply = create(&mut device, &public, &[]).unwrap();
    let mut r = Reader::new(&reply);
    let private = take_sized(&mut r);
    let made = take_sized(&mut r);
    // The policy, and then userWithAuth, altered after creation.
    for at in [10, 7] {
        let mut altered = made.clone();
        altered[at] ^= 0x40;
        let refused = load(&mut device, &private, &altered);
        assert_eq!(refused, Err(ResponseCode(0x1DF)), "octet {at}");
    }
    load(&mut device, &private, &made).unwrap();
}

#[test]
fn the_three_slots_are_shared_by_every_session_type() {
    let mut device = started();
    let first = start(&mut device, SessionType::HMAC);
    let second = start(&mut device, SessionType::POLICY);
    let third = start(&mut device, SessionType::TRIAL);
    let handles = [first.handle, second.handle, third.handle];
    assert_eq!(handles, [0x0200_0000, 0x0300_0001, 0x0300_0002]);
    let full = try_start(&mut device, SessionType::POLICY).map(|_| ());
    assert_eq!(full, Err(ResponseCode(0x905)));
    flush(&mut device, second.handle).unwrap();
    assert_eq!(start(&mut device, SessionType::HMAC).handle, 0x0200_0001);
}

#[test]
fn every_truncation_and_single_octet_change_of_a_policy_command_is_answered() {
    let limits = FramingLimits::unbounded();
    let mut device = started();
    let key = key(&mut device, POLICY_ONLY, &[0; 32], &[]);
    let session = start(&mut device, SessionType::POLICY);
    let start_it = start_parameters(SessionType::POLICY.0);
    let null = PermanentHandle::NULL.0;
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &CALLER,
        attributes: CONTINUE,
        hmac: &[],
    };
    let none: &[u8] = &[];
    let sign_it = sign_parameters();
    for (code, handles, sessions, parameters) in [
        (
            CommandCode::START_AUTH_SESSION,
            &[null, null][..],
            &[][..],
            start_it.as_slice(),
        ),
        (CommandCode::POLICY_AUTH_VALUE, &[session.handle], &[], none),
        (CommandCode::POLICY_GET_DIGEST, &[session.handle], &[], none),
        (CommandCode::SIGN, &[key.handle], &[auth], &sign_it),
    ] {
        let tag = if sessions.is_empty() {
            SessionsTag::NoSessions
        } else {
            SessionsTag::Sessions
        };
        let mut command = [0; 1024];
        let n = build_command(
            &mut command,
            tag,
            code,
            handles,
            sessions,
            parameters,
            &limits,
        )
        .unwrap();
        for len in 10..n {
            let mut cut = command[..len].to_vec();
            cut[2..6].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
            assert_eq!(device.execute(&cut).len(), 10, "length {len}");
        }
        for at in 0..n {
            for octet in [0x00, 0x01, 0x03, 0x80, 0xFF] {
                let mut changed = command[..n].to_vec();
                changed[at] = octet;
                assert!(device.execute(&changed).len() >= 10, "octet {at}");
                // Keep slots free, so that a start goes on doing its whole work.
                let _ = flush(&mut device, 0x0300_0001);
                let _ = flush(&mut device, 0x0300_0002);
            }
        }
    }
}
