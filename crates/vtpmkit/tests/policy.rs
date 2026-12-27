//! Policy sessions: `TPM2_PolicyAuthValue`, `PolicyPassword`, `PolicyPCR`, `PolicyCommandCode`, `PolicyOR`,
//! `PolicyRestart`, `PolicyGetDigest` and
//! `TPM2_Sign` authorized by a policy session, with `tpmkit` building the commands and `ring` verifying the signatures.
//!
//! Expected digests and HMACs are computed here from Part 1 17.5, 19.6 and 19.7 and Part 3 23.6, 23.7, 23.11, 23.17 and 23.18 over
//! `sha2`, with FIPS 198-1 written out. Nothing is a result about any other TPM.

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use tpmkit::constants::{
    Alg, CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType,
};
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
        CommandCode::POLICY_PASSWORD,
        CommandCode::POLICY_RESTART,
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
        // TPM2_PolicyGetDigest takes a session that encrypts, which a password is not.
        let expected = if code == CommandCode::POLICY_GET_DIGEST {
            0x98B
        } else {
            0x145
        };
        assert_eq!(audited.map(|_| ()), Err(ResponseCode(expected)));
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
    let both = selection(&[(Alg::SHA384, [1, 0, 2]), (Alg::SHA256, [1, 0, 0])]);
    let pcr_it = [sized(&[7; 32]), both].concat();
    for (code, handles, sessions, parameters) in [
        (
            CommandCode::START_AUTH_SESSION,
            &[null, null][..],
            &[][..],
            start_it.as_slice(),
        ),
        (CommandCode::POLICY_AUTH_VALUE, &[session.handle], &[], none),
        (CommandCode::POLICY_GET_DIGEST, &[session.handle], &[], none),
        (CommandCode::POLICY_PASSWORD, &[session.handle], &[], none),
        (CommandCode::POLICY_PCR, &[session.handle], &[], &pcr_it),
        (CommandCode::POLICY_RESTART, &[session.handle], &[], none),
        (
            CommandCode::POLICY_COMMAND_CODE,
            &[session.handle],
            &[],
            &0x15Du32.to_be_bytes(),
        ),
        (
            CommandCode::POLICY_OR,
            &[session.handle],
            &[],
            &or_list(&[&[0; 32], &[1; 32]]),
        ),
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

/// A `TPML_PCR_SELECTION`.
fn selection(banks: &[(Alg, [u8; 3])]) -> Vec<u8> {
    let mut p = u32::try_from(banks.len()).unwrap().to_be_bytes().to_vec();
    for (alg, bits) in banks {
        p.extend_from_slice(&alg.0.to_be_bytes());
        p.push(3);
        p.extend_from_slice(bits);
    }
    p
}

/// PCR 0 of the SHA-256 bank.
fn pcr_0() -> Vec<u8> {
    selection(&[(Alg::SHA256, [1, 0, 0])])
}

/// The `digestTPM` of PCR 0 before anything has extended it.
fn untouched() -> [u8; 32] {
    hash(&[&[0; 32]])
}

/// `policy` extended by `TPM2_PolicyPCR` (Part 3 23.7, equation (19)).
fn with_pcrs(policy: [u8; 32], pcrs: &[u8], digest: &[u8]) -> [u8; 32] {
    hash(&[&policy, &0x0000_017Fu32.to_be_bytes(), pcrs, digest])
}

fn command(device: &mut Device, code: CommandCode, session: u32) -> Result<(), ResponseCode> {
    plain(device, code, &[session], &[]).map(|p| assert_eq!(p, [] as [u8; 0]))
}

fn password_policy(device: &mut Device, session: u32) -> Result<(), ResponseCode> {
    command(device, CommandCode::POLICY_PASSWORD, session)
}

fn restart(device: &mut Device, session: u32) -> Result<(), ResponseCode> {
    command(device, CommandCode::POLICY_RESTART, session)
}

fn policy_pcr(
    device: &mut Device,
    session: u32,
    expected: &[u8],
    pcrs: &[u8],
) -> Result<(), ResponseCode> {
    let parameters = [sized(expected), pcrs.to_vec()].concat();
    let code = CommandCode::POLICY_PCR;
    plain(device, code, &[session], &parameters).map(|p| assert_eq!(p, [] as [u8; 0]))
}

/// Extends a PCR, or nothing with the null handle, with 32 octets of 0x11 in the SHA-256 bank.
fn extend(device: &mut Device, pcr: u32) {
    let parameters = [&[0, 0, 0, 1, 0, 0x0B][..], &[0x11; 32]].concat();
    let tag = SessionsTag::Sessions;
    let code = CommandCode::PCR_EXTEND;
    let auth = [password(&[])];
    exchange(device, tag, code, &[pcr], &auth, &parameters, 0).unwrap();
}

/// A key that only its policy opens: `TPM2_PolicyPCR` of PCR 0 as it is now.
fn pcr_key(device: &mut Device) -> Key {
    let policy = with_pcrs([0; 32], &pcr_0(), &untouched());
    key(device, POLICY_ONLY, &policy, &[])
}

/// `TPM2_Sign` authorized by a policy session that was given `TPM2_PolicyPassword`: `value` is the `hmac` field, and the
/// response's is empty.
fn sign_in_clear(
    device: &mut Device,
    key: &Key,
    session: &mut Session,
    value: &[u8],
    attributes: u8,
) -> Result<(), ResponseCode> {
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &CALLER,
        attributes,
        hmac: value,
    };
    let tag = SessionsTag::Sessions;
    let code = CommandCode::SIGN;
    let parameters = sign_parameters();
    let (_, reply, block) = exchange(device, tag, code, &[key.handle], &[auth], &parameters, 0)?;
    assert!(verifies(&key.public, &reply));
    let mut r = Reader::new(&block);
    let nonce_tpm = take_sized(&mut r);
    assert_ne!(nonce_tpm, session.nonce_tpm, "nonceTPM rolls");
    assert_eq!(r.bytes(1).unwrap(), [attributes]);
    assert_eq!(take_sized(&mut r), [] as [u8; 0], "no response HMAC");
    r.finish().unwrap();
    session.nonce_tpm = nonce_tpm;
    Ok(())
}

#[test]
fn policy_password_extends_as_auth_value_does_and_takes_the_password_in_the_clear() {
    let mut device = started();
    let trial = start(&mut device, SessionType::TRIAL);
    password_policy(&mut device, trial.handle).unwrap();
    let once = digest(&mut device, trial.handle).unwrap();
    assert_eq!(once, auth_value_policy());

    let key = key(&mut device, POLICY_ONLY, &auth_value_policy(), b"secret\0");
    let mut session = start(&mut device, SessionType::POLICY);
    password_policy(&mut device, session.handle).unwrap();
    for wrong in [&b""[..], b"secreu", &[0x5A; 32]] {
        let refused = sign_in_clear(&mut device, &key, &mut session, wrong, CONTINUE);
        assert_eq!(refused, Err(BAD_AUTH), "{wrong:?}");
    }
    // An HMAC, even the right one, is not the password.
    let refused = sign(&mut device, &key, &mut session, Some(b"secret"), CONTINUE);
    assert_eq!(refused, Err(BAD_AUTH));
    // Trailing zeros are not part of it.
    sign_in_clear(&mut device, &key, &mut session, b"secret\0\0", CONTINUE).unwrap();
    // The use reset the session.
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
}

#[test]
fn the_later_of_policy_password_and_policy_auth_value_decides() {
    let mut device = started();
    let twice = hash(&[&auth_value_policy(), &0x0000_016Bu32.to_be_bytes()]);
    let key = key(&mut device, POLICY_ONLY, &twice, b"pw");

    let mut session = start(&mut device, SessionType::POLICY);
    password_policy(&mut device, session.handle).unwrap();
    auth_value(&mut device, session.handle).unwrap();
    let refused = sign_in_clear(&mut device, &key, &mut session, b"pw", CONTINUE);
    assert_eq!(refused, Err(BAD_AUTH));
    sign(&mut device, &key, &mut session, Some(b"pw"), CONTINUE).unwrap();

    auth_value(&mut device, session.handle).unwrap();
    password_policy(&mut device, session.handle).unwrap();
    let refused = sign(&mut device, &key, &mut session, Some(b"pw"), CONTINUE);
    assert_eq!(refused, Err(BAD_AUTH));
    sign_in_clear(&mut device, &key, &mut session, b"pw", 0).unwrap();
    let refused = sign_in_clear(&mut device, &key, &mut session, b"pw", 0);
    assert_eq!(refused, Err(ResponseCode::REFERENCE_S0));
}

#[test]
fn policy_pcr_digests_the_selected_pcrs_in_the_order_of_the_selections() {
    let mut device = started();
    extend(&mut device, 0);
    let extended = hash(&[&[0; 32], &[0x11; 32]]);
    // PCR 1 and 17 of the SHA-384 bank, then PCR 0 and 16 of the SHA-256 bank, then PCR 0 again.
    let pcrs = selection(&[(Alg::SHA384, [2, 0, 2]), (Alg::SHA256, [1, 0, 1])]);
    let values = hash(&[&[0; 48], &[0xFF; 48], &extended, &[0; 32]]);
    let repeated = selection(&[(Alg::SHA256, [1, 0, 0]), (Alg::SHA256, [1, 0, 0])]);
    let none = selection(&[]);
    for (pcrs, values) in [
        (&pcrs, values),
        (&repeated, hash(&[&extended, &extended])),
        (&none, hash(&[])),
    ] {
        for expected in [&[][..], &values] {
            let session = start(&mut device, SessionType::POLICY);
            policy_pcr(&mut device, session.handle, expected, pcrs).unwrap();
            let wanted = with_pcrs([0; 32], pcrs, &values);
            assert_eq!(digest(&mut device, session.handle).unwrap(), wanted);
            flush(&mut device, session.handle).unwrap();
        }
    }
}

#[test]
fn a_pcr_digest_that_does_not_match_changes_nothing() {
    let mut device = started();
    let session = start(&mut device, SessionType::POLICY);
    let right = untouched();
    for wrong in [&[0x5A; 32][..], &right[..31], &[0; 48]] {
        let refused = policy_pcr(&mut device, session.handle, wrong, &pcr_0());
        assert_eq!(refused, Err(ResponseCode(0x1C4)), "{}", wrong.len());
    }
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
    // Nor was the update counter recorded.
    extend(&mut device, 0);
    policy_pcr(&mut device, session.handle, &[], &pcr_0()).unwrap();
}

/// The counter is zero after a TPM Reset, so a session must not take zero for "no `PolicyPCR` yet".
#[test]
fn a_counted_pcr_change_stops_the_session_until_it_is_restarted() {
    let mut device = started();
    let key = pcr_key(&mut device);
    let mut session = start(&mut device, SessionType::POLICY);
    policy_pcr(&mut device, session.handle, &untouched(), &pcr_0()).unwrap();
    let once = digest(&mut device, session.handle).unwrap();
    // A PCR that the policy does not select.
    extend(&mut device, 1);
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(ResponseCode::PCR_CHANGED));
    // A second PolicyPCR says the same, before it looks at the digest.
    for expected in [&[][..], &[0x5A; 32]] {
        let refused = policy_pcr(&mut device, session.handle, expected, &pcr_0());
        assert_eq!(refused, Err(ResponseCode::PCR_CHANGED));
    }
    assert_eq!(digest(&mut device, session.handle).unwrap(), once);

    restart(&mut device, session.handle).unwrap();
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
    policy_pcr(&mut device, session.handle, &untouched(), &pcr_0()).unwrap();
    // The handle and nonceTPM are the same as before.
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();
    // The use forgot the counter as well.
    extend(&mut device, 1);
    policy_pcr(&mut device, session.handle, &[], &pcr_0()).unwrap();
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();
}

#[test]
fn a_change_of_a_selected_pcr_is_a_new_digest_after_a_restart() {
    let mut device = started();
    let key = pcr_key(&mut device);
    let mut session = start(&mut device, SessionType::POLICY);
    policy_pcr(&mut device, session.handle, &[], &pcr_0()).unwrap();
    extend(&mut device, 0);
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(ResponseCode::PCR_CHANGED));
    restart(&mut device, session.handle).unwrap();
    let refused = policy_pcr(&mut device, session.handle, &untouched(), &pcr_0());
    assert_eq!(refused, Err(ResponseCode(0x1C4)));
    policy_pcr(&mut device, session.handle, &[], &pcr_0()).unwrap();
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_FAIL));
    // With both wrong, the digest is what is said (Part 3 5.6 lists it first).
    extend(&mut device, 0);
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_FAIL));
}

/// PCR 16 and `TPM_RH_NULL` do not advance the counter, even where the policy selects PCR 16.
#[test]
fn an_uncounted_change_leaves_the_session_usable() {
    let mut device = started();
    let pcr_16 = selection(&[(Alg::SHA256, [0, 0, 1])]);
    let policy = with_pcrs([0; 32], &pcr_16, &untouched());
    let key = key(&mut device, POLICY_ONLY, &policy, &[]);
    let mut session = start(&mut device, SessionType::POLICY);
    policy_pcr(&mut device, session.handle, &untouched(), &pcr_16).unwrap();
    extend(&mut device, 16);
    extend(&mut device, PermanentHandle::NULL.0);
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();
}

#[test]
fn a_trial_session_takes_the_callers_pcr_digest_and_checks_nothing() {
    let mut device = started();
    let trial = start(&mut device, SessionType::TRIAL);
    let other = [0x5A; 48];
    policy_pcr(&mut device, trial.handle, &other, &pcr_0()).unwrap();
    let once = with_pcrs([0; 32], &pcr_0(), &other);
    assert_eq!(digest(&mut device, trial.handle).unwrap(), once);
    extend(&mut device, 0);
    policy_pcr(&mut device, trial.handle, &[], &pcr_0()).unwrap();
    let now = hash(&[&hash(&[&[0; 32], &[0x11; 32]])]);
    let twice = with_pcrs(once, &pcr_0(), &now);
    assert_eq!(digest(&mut device, trial.handle).unwrap(), twice);
    // A restart leaves it a trial session.
    restart(&mut device, trial.handle).unwrap();
    assert_eq!(digest(&mut device, trial.handle).unwrap(), [0; 32]);
    let key = key(&mut device, POLICY_ONLY, &[0; 32], &[]);
    let mut trial = trial;
    let refused = sign(&mut device, &key, &mut trial, None, CONTINUE);
    assert_eq!(refused, Err(ATTRIBUTES));
}

#[test]
fn a_restart_forgets_the_password_requirement() {
    let mut device = started();
    let key = key(&mut device, POLICY_ONLY, &[0; 32], b"pw");
    let mut session = start(&mut device, SessionType::POLICY);
    password_policy(&mut device, session.handle).unwrap();
    restart(&mut device, session.handle).unwrap();
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();
}

#[test]
fn a_badly_formed_policy_pcr_is_refused_and_changes_nothing() {
    let mut device = started();
    let session = start(&mut device, SessionType::TRIAL);
    let code = CommandCode::POLICY_PCR;
    let good = [sized(&[]), pcr_0()].concat();
    let with = |pcrs: &[u8]| [&[0, 0][..], pcrs].concat();
    let bank = |alg: u8, size: u8| vec![0, 0, 0, 1, 0, alg, size, 1, 0, 0, 0];
    for (parameters, expected, what) in [
        (vec![0], 0x1DA, "no digest size"),
        (vec![0, 4, 1], 0x1DA, "short digest"),
        ([sized(&[0; 49]), pcr_0()].concat(), 0x1D5, "long digest"),
        (with(&[0, 0, 0]), 0x2DA, "no count"),
        (with(&[0, 0, 0, 3]), 0x2D5, "too many selections"),
        (with(&bank(0x04, 3)), 0x2C3, "a bank that is not there"),
        (with(&bank(0x0B, 2)), 0x2C4, "a short bit map"),
        (with(&bank(0x0B, 4)), 0x2C4, "a long bit map"),
        (good[..good.len() - 1].to_vec(), 0x2DA, "a cut bit map"),
        ([&good[..], &[0]].concat(), 0x095, "an octet more"),
    ] {
        let refused = plain(&mut device, code, &[session.handle], &parameters);
        assert_eq!(refused, Err(ResponseCode(expected)), "{what}");
    }
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);

    let handle_1 = ResponseCode(0x184);
    assert_eq!(plain(&mut device, code, &[PRIMARY], &good), Err(handle_1));
    let unloaded = plain(&mut device, code, &[0x0300_0002], &good);
    assert_eq!(unloaded, Err(ResponseCode::REFERENCE_H0));
    let auth = [password(&[])];
    let tag = SessionsTag::Sessions;
    // A session may decrypt the pcrDigest, which a password does not.
    let audited = exchange(&mut device, tag, code, &[session.handle], &auth, &good, 0);
    assert_eq!(audited.map(|_| ()), Err(ResponseCode(0x98B)));
}

const SIGN_CODE: u32 = 0x0000_015D;
/// A command that the device has and no session of these tests authorizes.
const PCR_READ_CODE: u32 = 0x0000_017E;
const VALUE_P1: ResponseCode = ResponseCode(0x1C4);
const SIZE_P1: ResponseCode = ResponseCode(0x1D5);
const INSUFFICIENT_P1: ResponseCode = ResponseCode(0x1DA);
const POLICY_CC_P1: ResponseCode = ResponseCode(0x1E4);
const POLICY_CC: ResponseCode = session_1(0x0A4);

/// `policy` extended by `TPM2_PolicyCommandCode` (Part 3 23.11, equation (26)).
fn with_code(policy: [u8; 32], code: u32) -> [u8; 32] {
    hash(&[&policy, &0x0000_016Cu32.to_be_bytes(), &code.to_be_bytes()])
}

/// The digest after `TPM2_PolicyOR` of `list`, whatever it was before (Part 3 23.6, equation (18)).
fn either(list: &[&[u8]]) -> [u8; 32] {
    let start: &[u8] = &[0; 32];
    let code = 0x0000_0171u32.to_be_bytes();
    hash(&[&[start, &code[..]], list].concat())
}

/// A `TPML_DIGEST`.
fn or_list(entries: &[&[u8]]) -> Vec<u8> {
    let mut p = u32::try_from(entries.len()).unwrap().to_be_bytes().to_vec();
    for entry in entries {
        p.extend(sized(entry));
    }
    p
}

fn command_code(device: &mut Device, session: u32, code: u32) -> Result<(), ResponseCode> {
    let parameters = code.to_be_bytes();
    let policy_code = CommandCode::POLICY_COMMAND_CODE;
    plain(device, policy_code, &[session], &parameters).map(|p| assert_eq!(p, [] as [u8; 0]))
}

fn policy_or(device: &mut Device, session: u32, parameters: &[u8]) -> Result<(), ResponseCode> {
    let code = CommandCode::POLICY_OR;
    plain(device, code, &[session], parameters).map(|p| assert_eq!(p, [] as [u8; 0]))
}

#[test]
fn a_bound_command_code_goes_into_the_digest_and_is_not_changed() {
    for kind in [SessionType::POLICY, SessionType::TRIAL] {
        let mut device = started();
        let session = start(&mut device, kind);
        command_code(&mut device, session.handle, SIGN_CODE).unwrap();
        let once = with_code([0; 32], SIGN_CODE);
        assert_eq!(digest(&mut device, session.handle).unwrap(), once);
        assert_eq!(
            command_code(&mut device, session.handle, PCR_READ_CODE),
            Err(VALUE_P1)
        );
        assert_eq!(digest(&mut device, session.handle).unwrap(), once);
        // The same code again is taken, and extends again.
        command_code(&mut device, session.handle, SIGN_CODE).unwrap();
        let twice = with_code(once, SIGN_CODE);
        assert_eq!(digest(&mut device, session.handle).unwrap(), twice);
        // Restart forgets the code.
        restart(&mut device, session.handle).unwrap();
        command_code(&mut device, session.handle, PCR_READ_CODE).unwrap();
    }
}

#[test]
fn a_command_code_that_is_not_implemented_or_not_whole_is_refused() {
    let mut device = started();
    let session = start(&mut device, SessionType::POLICY);
    // TPM2_PolicySigned, which the device does not have, and no command at all.
    for code in [0x0000_0160, 0] {
        let refused = command_code(&mut device, session.handle, code);
        assert_eq!(refused, Err(POLICY_CC_P1), "{code:x}");
    }
    let code = CommandCode::POLICY_COMMAND_CODE;
    let short = plain(&mut device, code, &[session.handle], &[0, 0, 1]);
    assert_eq!(short, Err(INSUFFICIENT_P1));
    let long = plain(&mut device, code, &[session.handle], &[0, 0, 1, 0x5D, 0]);
    assert_eq!(long, Err(ResponseCode(0x095)));
    let hmac_session = start(&mut device, SessionType::HMAC);
    let refused = command_code(&mut device, hmac_session.handle, SIGN_CODE);
    assert_eq!(refused, Err(ResponseCode(0x184)));
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
}

#[test]
fn a_policy_bound_to_a_command_authorizes_that_command_only() {
    let mut device = started();
    let signs = key(
        &mut device,
        POLICY_ONLY,
        &with_code([0; 32], SIGN_CODE),
        &[],
    );
    let other = with_code([0; 32], PCR_READ_CODE);
    let reads = key(&mut device, POLICY_ONLY, &other, &[]);
    let mut session = start(&mut device, SessionType::POLICY);
    command_code(&mut device, session.handle, PCR_READ_CODE).unwrap();
    // The digest is the key's own, and the command is not the bound one.
    let refused = sign(&mut device, &reads, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_CC));
    // The code is said before a digest that does not match.
    let refused = sign(&mut device, &signs, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_CC));
    restart(&mut device, session.handle).unwrap();
    command_code(&mut device, session.handle, SIGN_CODE).unwrap();
    sign(&mut device, &signs, &mut session, None, CONTINUE).unwrap();
    // The use forgot the code.
    command_code(&mut device, session.handle, PCR_READ_CODE).unwrap();
}

#[test]
fn policy_or_takes_a_digest_that_is_on_its_list_and_the_order_counts() {
    let mut device = started();
    let session = start(&mut device, SessionType::POLICY);
    let other = [0x5A; 32];
    let without: &[&[u8]] = &[&other, &other];
    let refused = policy_or(&mut device, session.handle, &or_list(without));
    assert_eq!(refused, Err(VALUE_P1));
    auth_value(&mut device, session.handle).unwrap();
    let now = auth_value_policy();
    let refused = policy_or(&mut device, session.handle, &or_list(without));
    assert_eq!(refused, Err(VALUE_P1));
    assert_eq!(digest(&mut device, session.handle).unwrap(), now);
    // An entry of another size matches nothing and is hashed all the same.
    let list: &[&[u8]] = &[&other, b"short", &now];
    policy_or(&mut device, session.handle, &or_list(list)).unwrap();
    let after = digest(&mut device, session.handle).unwrap();
    assert_eq!(after, either(list));
    assert_ne!(after, either(&[&now, b"short", &other]));
}

#[test]
fn a_trial_session_takes_any_list() {
    let mut device = started();
    let trial = start(&mut device, SessionType::TRIAL);
    auth_value(&mut device, trial.handle).unwrap();
    let list: &[&[u8]] = &[&[1; 32], &[2; 32]];
    policy_or(&mut device, trial.handle, &or_list(list)).unwrap();
    assert_eq!(digest(&mut device, trial.handle).unwrap(), either(list));
}

#[test]
fn a_policy_or_list_of_the_wrong_shape_is_refused() {
    let mut device = started();
    let session = start(&mut device, SessionType::TRIAL);
    let entry: &[u8] = &[3; 32];
    for count in [0, 1, 9] {
        let parameters = or_list(&vec![entry; count]);
        let refused = policy_or(&mut device, session.handle, &parameters);
        assert_eq!(refused, Err(SIZE_P1), "{count}");
    }
    let long = [4; 49];
    let refused = policy_or(&mut device, session.handle, &or_list(&[entry, &long]));
    assert_eq!(refused, Err(SIZE_P1));
    let good = or_list(&[entry, entry]);
    for length in [3, 5, good.len() - 1] {
        let refused = policy_or(&mut device, session.handle, &good[..length]);
        assert_eq!(refused, Err(INSUFFICIENT_P1), "{length}");
    }
    let more = [&good[..], &[0]].concat();
    let refused = policy_or(&mut device, session.handle, &more);
    assert_eq!(refused, Err(ResponseCode(0x095)));
    assert_eq!(digest(&mut device, session.handle).unwrap(), [0; 32]);
    // Eight entries and one of 48 octets are within bounds.
    let widest = [4; 48];
    policy_or(&mut device, session.handle, &or_list(&[entry, &widest])).unwrap();
    policy_or(&mut device, session.handle, &or_list(&[entry; 8])).unwrap();
}

/// Either of two ways in, and `PolicyOR` keeps what the branch asked of the authorization.
#[test]
fn a_key_under_policy_or_signs_through_either_branch_with_that_branch_s_demands() {
    let mut device = started();
    let with_auth = auth_value_policy();
    let bound = with_code([0; 32], SIGN_CODE);
    let list: &[&[u8]] = &[&with_auth, &bound];
    let key = key(&mut device, POLICY_ONLY, &either(list), b"pw");

    let mut session = start(&mut device, SessionType::POLICY);
    auth_value(&mut device, session.handle).unwrap();
    policy_or(&mut device, session.handle, &or_list(list)).unwrap();
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(BAD_AUTH));
    sign(&mut device, &key, &mut session, Some(b"pw"), CONTINUE).unwrap();

    command_code(&mut device, session.handle, SIGN_CODE).unwrap();
    policy_or(&mut device, session.handle, &or_list(list)).unwrap();
    sign(&mut device, &key, &mut session, None, CONTINUE).unwrap();

    // The bound code survives the OR.
    command_code(&mut device, session.handle, PCR_READ_CODE).unwrap();
    let other = with_code([0; 32], PCR_READ_CODE);
    let wrong: &[&[u8]] = &[&other, &bound];
    policy_or(&mut device, session.handle, &or_list(wrong)).unwrap();
    let refused = sign(&mut device, &key, &mut session, None, CONTINUE);
    assert_eq!(refused, Err(POLICY_CC));
}

/// `TPM_RC_POLICY_CC` names the session it is about, here the second of two.
#[test]
fn a_bound_command_code_is_refused_in_the_session_that_bound_it() {
    let mut device = started();
    let key = key(&mut device, SIGNING, &[], &[]);
    let session = start(&mut device, SessionType::POLICY);
    command_code(&mut device, session.handle, SIGN_CODE).unwrap();
    let auth = [
        password(&[]),
        AuthorizationCommand {
            session_handle: session.handle,
            nonce: &CALLER,
            attributes: CONTINUE,
            hmac: &[],
        },
    ];
    // TPM2_EventSequenceComplete on the null PCR, with the key where the sequence goes.
    let refused = exchange(
        &mut device,
        SessionsTag::Sessions,
        CommandCode::EVENT_SEQUENCE_COMPLETE,
        &[0x4000_0007, key.handle],
        &auth,
        &sized(&[]),
        0,
    );
    assert_eq!(refused.err(), Some(ResponseCode(0xAA4)));
}
