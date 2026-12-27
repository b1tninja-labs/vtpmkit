//! `TPM2_PolicySecret` and `TPM2_PolicyAuthorize`, with `ring` as the policy authority.
//!
//! Commands are written out octet by octet, and every digest and HMAC is computed here over `sha2` from Part 1 18.7 and
//! 19.6 and Part 3 23.2, 23.4 and 23.16 of the TCG TPM 2.0 Library Rev 01.59. Response codes are written out from
//! Part 2 6.6. Nothing is a result about any other TPM.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256, Sha384};
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const PW: u32 = 0x4000_0009;
const LOCKOUT: u32 = 0x4000_000A;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const PRIMARY: u32 = 0x8000_0000;

const CC_CLEAR: u32 = 0x126;
const CC_HIERARCHY_CHANGE_AUTH: u32 = 0x129;
const CC_NV_DEFINE_SPACE: u32 = 0x12A;
const CC_DA_LOCK_RESET: u32 = 0x139;
const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_STARTUP: u32 = 0x144;
const CC_SECRET: u32 = 0x151;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_SIGN: u32 = 0x15D;
const CC_LOAD_EXTERNAL: u32 = 0x167;
const CC_AUTHORIZE: u32 = 0x16A;
const CC_AUTH_VALUE: u32 = 0x16B;
const CC_COMMAND_CODE: u32 = 0x16C;
const CC_START: u32 = 0x176;
const CC_VERIFY: u32 = 0x177;
const CC_HASH: u32 = 0x17D;
const CC_GET_DIGEST: u32 = 0x189;
const CC_PASSWORD: u32 = 0x18C;
const CC_RESTART: u32 = 0x180;

const INITIAL: [u8; 32] = [0; 32];
const CALLER: [u8; 16] = [7; 16];
/// A signing key with `userWithAuth` and `noDA`.
const SIGNING: u32 = 0x0004_0472;
/// The same, protected against dictionary attacks.
const PROTECTED: u32 = 0x0004_0072;
/// `userWithAuth` CLEAR.
const POLICY_ONLY: u32 = 0x0004_0432;

const AUTH_UNAVAILABLE: u32 = 0x12F;
const AUTH_MISSING: u32 = 0x125;
const CPHASH: u32 = 0x151;
const LOCKED: u32 = 0x921;
const NV_UNAVAILABLE: u32 = 0x923;
const AUTH_FAIL: u32 = 0x98E;
const BAD_AUTH: u32 = 0x9A2;
const MODE: u32 = 0x989;
const POLICY_FAIL: u32 = 0x99D;
const POLICY_CC: u32 = 0x9A4;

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

/// `PolicyUpdate()`.
fn update(old: &[u8], code: u32, name: &[u8], reference: &[u8]) -> [u8; 32] {
    hash(&[&hash(&[old, &code.to_be_bytes(), name]), reference])
}

fn secret_digest(name: &[u8], reference: &[u8]) -> [u8; 32] {
    update(&INITIAL, CC_SECRET, name, reference)
}

fn sized(contents: &[u8]) -> Vec<u8> {
    let n = u16::try_from(contents.len()).unwrap();
    [&n.to_be_bytes()[..], contents].concat()
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn longs(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// One session block of a command.
struct Auth {
    handle: u32,
    nonce: Vec<u8>,
    attributes: u8,
    value: Vec<u8>,
}

fn pw(value: &[u8]) -> Auth {
    Auth {
        handle: PW,
        nonce: Vec::new(),
        attributes: 0,
        value: value.to_vec(),
    }
}

/// The whole response, or its code.
fn run(
    device: &mut Device,
    code: u32,
    handles: &[u32],
    auth: Option<&Auth>,
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let mut body = longs(handles);
    if let Some(auth) = auth {
        let block = [
            longs(&[auth.handle]),
            sized(&auth.nonce),
            vec![auth.attributes],
            sized(&auth.value),
        ]
        .concat();
        body.extend(longs(&[u32::try_from(block.len()).unwrap()]));
        body.extend(block);
    }
    body.extend_from_slice(parameters);
    let tag: u16 = if auth.is_some() { 0x8002 } else { 0x8001 };
    let size = u32::try_from(10 + body.len()).unwrap();
    let command = [words(&[tag]), longs(&[size, code]), body].concat();
    let reply = device.execute(&command);
    match u32::from_be_bytes(reply[6..10].try_into().unwrap()) {
        0 => Ok(reply[10..].to_vec()),
        refused => Err(refused),
    }
}

fn open(
    device: &mut Device,
    code: u32,
    handles: &[u32],
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    run(device, code, handles, None, parameters)
}

/// The response parameters of a command with a session and no response handle.
fn parameters_of(reply: &[u8]) -> &[u8] {
    let size = u32::from_be_bytes(reply[..4].try_into().unwrap());
    &reply[4..4 + usize::try_from(size).unwrap()]
}

fn started() -> Device {
    let mut device = Device::new();
    open(&mut device, CC_STARTUP, &[], &[0, 0]).unwrap();
    device
}

fn template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let mut t = [
        words(&[0x0023, 0x000B]),
        longs(&[attributes]),
        sized(policy),
    ]
    .concat();
    if attributes & 0x0001_0000 == 0 {
        t.extend(words(&[0x0010, 0x0018, 0x000B]));
    } else {
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    }
    t.extend(words(&[0x0003, 0x0010, 0, 0]));
    t
}

fn creation(auth: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(&[])].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

fn name_of(public: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &hash(&[public])].concat()
}

struct Key {
    handle: u32,
    name: Vec<u8>,
}

/// A signing key under a new storage primary.
fn key(device: &mut Device, attributes: u32, policy: &[u8], auth: &[u8]) -> Key {
    let parameters = creation(&[], &template(0x0003_0472, &[]));
    let code = CC_CREATE_PRIMARY;
    let reply = run(device, code, &[OWNER], Some(&pw(&[])), &parameters).unwrap();
    let parent = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let parameters = creation(auth, &template(attributes, policy));
    let reply = run(device, CC_CREATE, &[parent], Some(&pw(&[])), &parameters).unwrap();
    let made = parameters_of(&reply);
    let private = 2 + usize::from(u16::from_be_bytes([made[0], made[1]]));
    let public = usize::from(u16::from_be_bytes([made[private], made[private + 1]]));
    let load = made[..private + 2 + public].to_vec();
    let reply = run(device, CC_LOAD, &[parent], Some(&pw(&[])), &load).unwrap();
    let handle = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let name = name_of(&load[private + 2..]);
    open(device, 0x165, &[], &parent.to_be_bytes()).unwrap();
    Key { handle, name }
}

#[derive(Clone)]
struct Session {
    handle: u32,
    nonce: Vec<u8>,
}

const HMAC: u8 = 0;
const POLICY: u8 = 1;
const TRIAL: u8 = 3;

fn start(device: &mut Device, kind: u8) -> Session {
    let parameters = [
        sized(&CALLER),
        words(&[0]),
        vec![kind],
        words(&[0x10, 0x0B]),
    ]
    .concat();
    let reply = open(device, CC_START, &[NULL, NULL], &parameters).unwrap();
    Session {
        handle: u32::from_be_bytes(reply[..4].try_into().unwrap()),
        nonce: reply[6..].to_vec(),
    }
}

fn digest(device: &mut Device, session: &Session) -> Vec<u8> {
    open(device, CC_GET_DIGEST, &[session.handle], &[]).unwrap()[2..].to_vec()
}

fn assertion(device: &mut Device, code: u32, session: &Session, parameters: &[u8]) {
    open(device, code, &[session.handle], parameters).unwrap();
}

/// The parameters of `TPM2_PolicySecret`.
fn secret(nonce: &[u8], cp_hash: &[u8], reference: &[u8], expiration: i32) -> Vec<u8> {
    [
        sized(nonce),
        sized(cp_hash),
        sized(reference),
        expiration.to_be_bytes().to_vec(),
    ]
    .concat()
}

fn simple() -> Vec<u8> {
    secret(&[], &[], &[], 0)
}

fn policy_secret(
    device: &mut Device,
    entity: u32,
    session: &Session,
    auth: &Auth,
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let handles = [entity, session.handle];
    run(device, CC_SECRET, &handles, Some(auth), parameters)
}

/// An HMAC or policy session's block for a command on the entities whose Names are `names`.
fn session_auth(session: &Session, key: &[u8], code: u32, names: &[u8], parameters: &[u8]) -> Auth {
    let cp = hash(&[&code.to_be_bytes(), names, parameters]);
    Auth {
        handle: session.handle,
        nonce: CALLER.to_vec(),
        attributes: 1,
        value: hmac(key, &[&cp, &CALLER, &session.nonce, &[1]]).to_vec(),
    }
}

fn sign_parameters(message: &[u8]) -> Vec<u8> {
    [
        sized(&hash(&[message])),
        words(&[0x0010, 0x8024, 0x4000, 0x0007, 0]),
    ]
    .concat()
}

/// `TPM2_Sign` under a policy session that asks for no `authValue`.
fn sign_by_policy(
    device: &mut Device,
    key: &Key,
    session: &Session,
    message: &[u8],
) -> Result<(), u32> {
    let auth = Auth {
        handle: session.handle,
        nonce: CALLER.to_vec(),
        attributes: 1,
        value: Vec::new(),
    };
    let parameters = sign_parameters(message);
    run(device, CC_SIGN, &[key.handle], Some(&auth), &parameters).map(|_| ())
}

fn change_auth(device: &mut Device, handle: u32, new: &[u8]) {
    let code = CC_HIERARCHY_CHANGE_AUTH;
    run(device, code, &[handle], Some(&pw(&[])), &sized(new)).unwrap();
}

#[test]
fn policy_secret_extends_with_the_name_and_then_the_reference() {
    let mut device = started();
    for entity in [OWNER, ENDORSEMENT, PLATFORM, LOCKOUT, 0, 23] {
        for reference in [&b""[..], b"ref", &[5; 48]] {
            let session = start(&mut device, POLICY);
            let parameters = secret(&[], &[], reference, 0);
            let reply =
                policy_secret(&mut device, entity, &session, &pw(&[]), &parameters).unwrap();
            // An empty timeout and the null ticket.
            assert_eq!(
                parameters_of(&reply),
                [0, 0, 0x80, 0x23, 0x40, 0, 0, 7, 0, 0]
            );
            let wanted = secret_digest(&entity.to_be_bytes(), reference);
            assert_eq!(digest(&mut device, &session), wanted, "{entity:08x}");
            open(&mut device, 0x165, &[], &session.handle.to_be_bytes()).unwrap();
        }
    }
    // A second assertion extends what is there.
    let session = start(&mut device, POLICY);
    for _ in 0..2 {
        policy_secret(&mut device, OWNER, &session, &pw(&[]), &simple()).unwrap();
    }
    let once = secret_digest(&OWNER.to_be_bytes(), &[]);
    let twice = update(&once, CC_SECRET, &OWNER.to_be_bytes(), &[]);
    assert_eq!(digest(&mut device, &session), twice);
}

#[test]
fn policy_secret_asks_for_the_auth_value_and_counts_a_wrong_one() {
    let mut device = started();
    let protected = key(&mut device, PROTECTED, &[], b"pin");
    for kind in [POLICY, TRIAL] {
        let session = start(&mut device, kind);
        let entity = protected.handle;
        let refused = policy_secret(&mut device, entity, &session, &pw(b"pi"), &simple());
        assert_eq!(refused, Err(AUTH_FAIL));
        assert_eq!(digest(&mut device, &session), INITIAL);
        policy_secret(&mut device, entity, &session, &pw(b"pin"), &simple()).unwrap();
        let wanted = secret_digest(&protected.name, &[]);
        assert_eq!(digest(&mut device, &session), wanted);
    }
    let session = start(&mut device, POLICY);
    let entity = protected.handle;
    let third = policy_secret(&mut device, entity, &session, &pw(b"no"), &simple());
    assert_eq!(third, Err(AUTH_FAIL));
    // Three failures: not even the right value now.
    let locked = policy_secret(&mut device, entity, &session, &pw(b"pin"), &simple());
    assert_eq!(locked, Err(LOCKED));
    let code = CC_DA_LOCK_RESET;
    run(&mut device, code, &[LOCKOUT], Some(&pw(&[])), &[]).unwrap();
    policy_secret(&mut device, entity, &session, &pw(b"pin"), &simple()).unwrap();
}

#[test]
fn hierarchy_values_are_judged_as_elsewhere() {
    let mut device = started();
    change_auth(&mut device, OWNER, b"own");
    change_auth(&mut device, LOCKOUT, b"lock");
    let session = start(&mut device, POLICY);
    for _ in 0..4 {
        let refused = policy_secret(&mut device, OWNER, &session, &pw(&[]), &simple());
        assert_eq!(refused, Err(BAD_AUTH));
    }
    policy_secret(&mut device, OWNER, &session, &pw(b"own"), &simple()).unwrap();
    let refused = policy_secret(&mut device, LOCKOUT, &session, &pw(b"no"), &simple());
    assert_eq!(refused, Err(AUTH_FAIL));
    let locked = policy_secret(&mut device, LOCKOUT, &session, &pw(b"lock"), &simple());
    assert_eq!(locked, Err(LOCKED));
}

#[test]
fn an_hmac_for_policy_secret_covers_the_entity_and_the_session() {
    let mut device = started();
    let signer = key(&mut device, SIGNING, &[], b"pin");
    let session = start(&mut device, POLICY);
    let hmac_session = start(&mut device, HMAC);
    let parameters = secret(&session.nonce, &[], b"r", 0);
    let without = session_auth(&hmac_session, b"pin", CC_SECRET, &signer.name, &parameters);
    let entity = signer.handle;
    let refused = policy_secret(&mut device, entity, &session, &without, &parameters);
    assert_eq!(refused, Err(BAD_AUTH));
    let names = [signer.name.clone(), longs(&[session.handle])].concat();
    let with = session_auth(&hmac_session, b"pin", CC_SECRET, &names, &parameters);
    policy_secret(&mut device, entity, &session, &with, &parameters).unwrap();
    let wanted = secret_digest(&signer.name, b"r");
    assert_eq!(digest(&mut device, &session), wanted);
}

#[test]
fn a_policy_session_serves_policy_secret_only_with_the_auth_value() {
    let mut device = started();
    let wanted = hash(&[&INITIAL, &CC_AUTH_VALUE.to_be_bytes()]);
    let protected = key(&mut device, 0x0004_0032, &wanted, b"pin");
    let target = start(&mut device, POLICY);
    let entity = protected.handle;
    // A session with no assertion is refused for that before its digest is looked at, and counts nothing.
    let mut bare = start(&mut device, POLICY);
    let names = [protected.name.clone(), longs(&[target.handle])].concat();
    for _ in 0..4 {
        let auth = session_auth(&bare, b"no", CC_SECRET, &names, &simple());
        let refused = policy_secret(&mut device, entity, &target, &auth, &simple());
        assert_eq!(refused, Err(MODE));
    }
    assertion(&mut device, CC_AUTH_VALUE, &bare, &[]);
    let auth = session_auth(&bare, b"pin", CC_SECRET, &names, &simple());
    let reply = policy_secret(&mut device, entity, &target, &auth, &simple()).unwrap();
    assert_eq!(
        digest(&mut device, &target),
        secret_digest(&protected.name, &[])
    );
    // Used, so as new: TPM_RC_MODE again.
    bare.nonce = reply[reply.len() - 32 - 3 - 16..][..16].to_vec();
    let auth = session_auth(&bare, b"pin", CC_SECRET, &names, &simple());
    let refused = policy_secret(&mut device, entity, &target, &auth, &simple());
    assert_eq!(refused, Err(MODE));
    assertion(&mut device, CC_PASSWORD, &bare, &[]);
    let mut auth = pw(b"pin");
    auth.handle = bare.handle;
    auth.attributes = 1;
    policy_secret(&mut device, entity, &target, &auth, &simple()).unwrap();
    // A session bound to another command does not serve.
    let other = start(&mut device, POLICY);
    assertion(&mut device, CC_AUTH_VALUE, &other, &[]);
    assertion(&mut device, CC_COMMAND_CODE, &other, &CC_SIGN.to_be_bytes());
    let auth = session_auth(&other, b"pin", CC_SECRET, &names, &simple());
    let refused = policy_secret(&mut device, entity, &target, &auth, &simple());
    assert_eq!(refused, Err(POLICY_CC));
}

#[test]
fn a_key_with_user_with_auth_clear_gives_no_secret_to_a_password() {
    let mut device = started();
    let guarded = key(&mut device, POLICY_ONLY, &[1; 32], b"pin");
    let session = start(&mut device, POLICY);
    let entity = guarded.handle;
    let refused = policy_secret(&mut device, entity, &session, &pw(b"pin"), &simple());
    assert_eq!(refused, Err(POLICY_FAIL));
}

#[test]
fn policy_secret_checks_the_nonce_the_time_and_the_cp_hash() {
    let mut device = started();
    let session = start(&mut device, POLICY);
    let ask = |device: &mut Device, parameters: &[u8]| {
        policy_secret(device, OWNER, &session, &pw(&[]), parameters)
    };
    let mut wrong = session.nonce.clone();
    wrong[0] ^= 1;
    for nonce in [&wrong[..], &session.nonce[1..]] {
        let refused = ask(&mut device, &secret(nonce, &[], &[], 0));
        assert_eq!(refused, Err(0x1CF), "TPM_RC_NONCE, parameter 1");
    }
    // There is no clock to judge an expiry by, with a nonce or without.
    for expiration in [1, -1, i32::MAX, i32::MIN] {
        for nonce in [&[][..], &session.nonce] {
            let refused = ask(&mut device, &secret(nonce, &[], &[], expiration));
            assert_eq!(refused, Err(NV_UNAVAILABLE), "{expiration}");
        }
    }
    for size in [1, 31, 33, 48] {
        let refused = ask(&mut device, &secret(&[], &vec![1; size], &[], 0));
        assert_eq!(refused, Err(0x2D5), "TPM_RC_SIZE, parameter 2: {size}");
    }
    assert_eq!(digest(&mut device, &session), INITIAL);
    ask(&mut device, &secret(&session.nonce, &[1; 32], &[], 0)).unwrap();
    let after = digest(&mut device, &session);
    assert_eq!(
        ask(&mut device, &secret(&[], &[2; 32], &[], 0)),
        Err(CPHASH)
    );
    assert_eq!(digest(&mut device, &session), after);
    // The same one again, or none, is taken.
    ask(&mut device, &secret(&[], &[1; 32], &[], 0)).unwrap();
    ask(&mut device, &simple()).unwrap();
    // A trial session is asked for its authorization and for nothing else.
    let trial = start(&mut device, TRIAL);
    for parameters in [
        secret(&wrong, &[1; 5], b"r", -7),
        secret(&[], &[2; 32], &[], 0),
        secret(&[], &[3; 32], &[], 0),
    ] {
        policy_secret(&mut device, OWNER, &trial, &pw(&[]), &parameters).unwrap();
    }
}

#[test]
fn a_cp_hash_limits_the_session_to_one_command() {
    let mut device = started();
    let wanted = secret_digest(&OWNER.to_be_bytes(), &[]);
    let signer = key(&mut device, POLICY_ONLY, &wanted, &[]);
    let parameters = sign_parameters(b"this one");
    let cp = hash(&[&CC_SIGN.to_be_bytes(), &signer.name, &parameters]);
    let session = start(&mut device, POLICY);
    let bound = secret(&[], &cp, &[], 0);
    policy_secret(&mut device, OWNER, &session, &pw(&[]), &bound).unwrap();
    let refused = sign_by_policy(&mut device, &signer, &session, b"that one");
    assert_eq!(refused, Err(POLICY_FAIL));
    sign_by_policy(&mut device, &signer, &session, b"this one").unwrap();
    // The session is as new, so the next policy binds it to nothing.
    policy_secret(&mut device, OWNER, &session, &pw(&[]), &simple()).unwrap();
    sign_by_policy(&mut device, &signer, &session, b"that one").unwrap();
    // TPM2_PolicyRestart drops it too.
    policy_secret(&mut device, OWNER, &session, &pw(&[]), &bound).unwrap();
    assertion(&mut device, CC_RESTART, &session, &[]);
    policy_secret(&mut device, OWNER, &session, &pw(&[]), &simple()).unwrap();
    sign_by_policy(&mut device, &signer, &session, b"that one").unwrap();
}

/// An NV index of eight octets, its `authValue` "nv".
fn define(device: &mut Device, handle: u32, attributes: u32) -> Vec<u8> {
    let public = [
        longs(&[handle]),
        words(&[0x000B]),
        longs(&[attributes]),
        words(&[0, 8]),
    ]
    .concat();
    let parameters = [sized(b"nv"), sized(&public)].concat();
    let code = CC_NV_DEFINE_SPACE;
    run(device, code, &[OWNER], Some(&pw(&[])), &parameters).unwrap();
    name_of(&public)
}

#[test]
fn an_nv_index_gives_its_secret_only_with_auth_read() {
    let mut device = started();
    // OWNERWRITE, OWNERREAD, and AUTHREAD or AUTHWRITE.
    let readable = define(&mut device, 0x0100_0001, 0x0006_0002);
    define(&mut device, 0x0100_0002, 0x0002_0006);
    let session = start(&mut device, POLICY);
    let refused = policy_secret(&mut device, 0x0100_0002, &session, &pw(b"nv"), &simple());
    assert_eq!(refused, Err(AUTH_UNAVAILABLE));
    policy_secret(&mut device, 0x0100_0001, &session, &pw(b"nv"), &simple()).unwrap();
    assert_eq!(digest(&mut device, &session), secret_digest(&readable, &[]));
    // No NO_DA, so a wrong value counts towards the lockout.
    for expected in [AUTH_FAIL, AUTH_FAIL, AUTH_FAIL, LOCKED] {
        let refused = policy_secret(&mut device, 0x0100_0001, &session, &pw(b"no"), &simple());
        assert_eq!(refused, Err(expected));
    }
}

#[test]
fn policy_secret_refuses_handles_it_cannot_use() {
    let mut device = started();
    let session = start(&mut device, POLICY);
    let hmac_session = start(&mut device, HMAC);
    let at = |handle| Session {
        handle,
        nonce: Vec::new(),
    };
    for (entity, target, expected) in [
        (NULL, session.handle, 0x184),
        (PW, session.handle, 0x184),
        (24, session.handle, 0x184),
        (session.handle, session.handle, 0x184),
        (PRIMARY, session.handle, 0x910),
        (0x8100_0000, session.handle, 0x18B),
        (0x0100_0001, session.handle, 0x18B),
        (OWNER, hmac_session.handle, 0x284),
        (OWNER, OWNER, 0x284),
        (OWNER, 0x0300_0001, 0x28B),
        (OWNER, 0x0300_0002, 0x911),
    ] {
        // Handles are judged before the authorization, so a wrong password costs nothing here.
        let refused = policy_secret(&mut device, entity, &at(target), &pw(b"wrong"), &simple());
        assert_eq!(refused, Err(expected), "{entity:08x} {target:08x}");
    }
    let handles = [OWNER, session.handle];
    let refused = open(&mut device, CC_SECRET, &handles, &simple());
    assert_eq!(refused, Err(AUTH_MISSING));
    let signer = Signer::new();
    let external = signer.load(&mut device, OWNER);
    let refused = policy_secret(&mut device, external, &session, &pw(&[]), &simple());
    assert_eq!(refused, Err(AUTH_UNAVAILABLE));
}

#[test]
fn policy_secret_answers_every_cut_and_oversize_of_its_parameters() {
    let mut device = started();
    let session = start(&mut device, POLICY);
    let whole = secret(&[], &[], b"r", 0);
    for (cut, expected) in [
        (0, 0x1DA),
        (1, 0x1DA),
        (2, 0x2DA),
        (4, 0x3DA),
        (6, 0x3DA),
        (7, 0x4DA),
        (10, 0x4DA),
    ] {
        let refused = policy_secret(&mut device, OWNER, &session, &pw(&[]), &whole[..cut]);
        assert_eq!(refused, Err(expected), "{cut}");
    }
    let long = [whole.clone(), vec![0]].concat();
    let refused = policy_secret(&mut device, OWNER, &session, &pw(&[]), &long);
    assert_eq!(refused, Err(0x095));
    let big = [1; 49];
    for (parameters, expected) in [
        (secret(&big, &[], &[], 0), 0x1D5),
        (secret(&[], &big, &[], 0), 0x2D5),
        (secret(&[], &[], &big, 0), 0x3D5),
    ] {
        let refused = policy_secret(&mut device, OWNER, &session, &pw(&[]), &parameters);
        assert_eq!(refused, Err(expected));
    }
    assert_eq!(digest(&mut device, &session), INITIAL);
}

/// A policy authority: a key of `ring`'s.
struct Signer {
    pair: EcdsaKeyPair,
    public: Vec<u8>,
}

impl Signer {
    fn new() -> Self {
        let random = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let document = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(algorithm, document.as_ref(), &random).unwrap();
        let point = pair.public_key().as_ref();
        let public = [
            words(&[0x0023, 0x000B]),
            longs(&[0x0004_0040]),
            words(&[0, 0x0010, 0x0010, 0x0003, 0x0010]),
            sized(&point[1..33]),
            sized(&point[33..]),
        ]
        .concat();
        Self { pair, public }
    }

    fn name(&self) -> Vec<u8> {
        name_of(&self.public)
    }

    fn load(&self, device: &mut Device, hierarchy: u32) -> u32 {
        let parameters = [sized(&[]), sized(&self.public), longs(&[hierarchy])].concat();
        let reply = open(device, CC_LOAD_EXTERNAL, &[], &parameters).unwrap();
        u32::from_be_bytes(reply[..4].try_into().unwrap())
    }

    /// The `TPMT_TK_VERIFIED` of a signature over `SHA-256(message)`, under `hierarchy`.
    fn ticket(&self, device: &mut Device, hierarchy: u32, message: &[u8]) -> Vec<u8> {
        let handle = self.load(device, hierarchy);
        let signature = self.pair.sign(&SystemRandom::new(), message).unwrap();
        let (r, s) = signature.as_ref().split_at(32);
        let parameters = [
            sized(&hash(&[message])),
            words(&[0x0018, 0x000B]),
            sized(r),
            sized(s),
        ]
        .concat();
        let ticket = open(device, CC_VERIFY, &[handle], &parameters).unwrap();
        open(device, 0x165, &[], &handle.to_be_bytes()).unwrap();
        ticket
    }
}

/// The parameters of `TPM2_PolicyAuthorize`.
fn authorize(approved: &[u8], reference: &[u8], name: &[u8], ticket: &[u8]) -> Vec<u8> {
    [
        sized(approved),
        sized(reference),
        sized(name),
        ticket.to_vec(),
    ]
    .concat()
}

fn policy_authorize(device: &mut Device, session: &Session, parameters: &[u8]) -> Result<(), u32> {
    open(device, CC_AUTHORIZE, &[session.handle], parameters)
        .map(|reply| assert_eq!(reply, [] as [u8; 0]))
}

fn ticket(hierarchy: u32, digest: &[u8]) -> Vec<u8> {
    [words(&[0x8022]), longs(&[hierarchy]), sized(digest)].concat()
}

#[test]
fn a_signed_policy_stands_for_the_authorized_one() {
    for hierarchy in [OWNER, PLATFORM, ENDORSEMENT] {
        let mut device = started();
        let authority = Signer::new();
        let wanted = update(&INITIAL, CC_AUTHORIZE, &authority.name(), b"v1");
        let signer = key(&mut device, POLICY_ONLY, &wanted, &[]);

        // The policy of the day: PolicySecret of the owner.
        let approved = secret_digest(&OWNER.to_be_bytes(), &[]);
        let message = [&approved[..], b"v1"].concat();
        let made = authority.ticket(&mut device, hierarchy, &message);
        let session = start(&mut device, POLICY);
        policy_secret(&mut device, OWNER, &session, &pw(&[]), &simple()).unwrap();
        let parameters = authorize(&approved, b"v1", &authority.name(), &made);
        policy_authorize(&mut device, &session, &parameters).unwrap();
        assert_eq!(digest(&mut device, &session), wanted, "{hierarchy:08x}");
        sign_by_policy(&mut device, &signer, &session, b"message").unwrap();
    }
}

#[test]
fn a_ticket_for_anything_else_authorizes_no_policy() {
    let mut device = started();
    let authority = Signer::new();
    let other = Signer::new();
    let session = start(&mut device, POLICY);
    let approved = INITIAL;
    let message = [&approved[..], b"v1"].concat();
    // Before any platform proof has been made.
    let early = ticket(PLATFORM, &[0; 32]);
    let parameters = authorize(&approved, b"v1", &authority.name(), &early);
    let refused = policy_authorize(&mut device, &session, &parameters);
    assert_eq!(refused, Err(0x4C4));

    let made = authority.ticket(&mut device, OWNER, &message);
    let platform = authority.ticket(&mut device, PLATFORM, &message);
    let proof = &made[8..];
    let mut flipped = proof.to_vec();
    flipped[0] ^= 1;
    let none = authority.ticket(&mut device, NULL, &message);
    assert_eq!(none, ticket(NULL, &[]));
    // TPM2_Hash gives an HMAC under the owner proof over the same digest, with another tag.
    let hashed = [sized(&message), words(&[0x000B]), longs(&[OWNER])].concat();
    let checked = open(&mut device, CC_HASH, &[], &hashed).unwrap()[34 + 8..].to_vec();
    let name = authority.name();
    for (reference, key_name, checked_ticket) in [
        (&b"v2"[..], name.clone(), made.clone()),
        (b"", name.clone(), made.clone()),
        (b"v1", other.name(), made.clone()),
        (b"v1", name.clone(), ticket(PLATFORM, proof)),
        (b"v1", name.clone(), ticket(ENDORSEMENT, proof)),
        (b"v1", name.clone(), ticket(NULL, proof)),
        (b"v1", name.clone(), none.clone()),
        (b"v1", name.clone(), ticket(OWNER, &[])),
        (b"v1", name.clone(), ticket(OWNER, &proof[..31])),
        (b"v1", name.clone(), ticket(OWNER, &flipped)),
        (b"v1", name.clone(), ticket(OWNER, &checked)),
    ] {
        let parameters = authorize(&approved, reference, &key_name, &checked_ticket);
        let refused = policy_authorize(&mut device, &session, &parameters);
        assert_eq!(refused, Err(0x4C4), "TPM_RC_VALUE, parameter 4");
        assert_eq!(digest(&mut device, &session), INITIAL);
    }
    // The digest the session does not have.
    for wrong in [&[1; 32][..], &approved[..31], &[]] {
        let parameters = authorize(wrong, b"v1", &name, &made);
        let refused = policy_authorize(&mut device, &session, &parameters);
        assert_eq!(refused, Err(0x1C4), "TPM_RC_VALUE, parameter 1");
    }
    for good in [&made, &platform] {
        assertion(&mut device, CC_RESTART, &session, &[]);
        let parameters = authorize(&approved, b"v1", &name, good);
        policy_authorize(&mut device, &session, &parameters).unwrap();
    }
    // TPM2_Clear makes a new owner proof.
    run(&mut device, CC_CLEAR, &[PLATFORM], Some(&pw(&[])), &[]).unwrap();
    assertion(&mut device, CC_RESTART, &session, &[]);
    let parameters = authorize(&approved, b"v1", &name, &made);
    let refused = policy_authorize(&mut device, &session, &parameters);
    assert_eq!(refused, Err(0x4C4));
}

#[test]
fn policy_authorize_reads_its_key_name_and_ticket_strictly() {
    let mut device = started();
    let session = start(&mut device, TRIAL);
    let name = Signer::new().name();
    let good = ticket(NULL, &[]);
    let long = [&[0, 0x0C][..], &[1; 49]].concat();
    for (key_name, checked, expected) in [
        (&name[..0], good.clone(), 0x3DA),
        (&name[..1], good.clone(), 0x3DA),
        (&[0, 0x10][..], good.clone(), 0x3C3),
        (&name[..33], good.clone(), 0x3D5),
        (&name[..2], good.clone(), 0x3D5),
        (&long[..], good.clone(), 0x3D5),
        (&name[..], words(&[0x8021, 0x4000, 0x0007, 0]), 0x4D7),
        (&name[..], ticket(LOCKOUT, &[]), 0x4C4),
        (&name[..], ticket(OWNER, &[1; 49]), 0x4D5),
        (&name[..], good[..7].to_vec(), 0x4DA),
    ] {
        let parameters = authorize(&INITIAL, &[], key_name, &checked);
        let refused = policy_authorize(&mut device, &session, &parameters);
        assert_eq!(refused, Err(expected), "{key_name:02x?} {checked:02x?}");
    }
    for (parameters, expected) in [
        (authorize(&[1; 49], &[], &name, &good), 0x1D5),
        (authorize(&[], &[1; 49], &name, &good), 0x2D5),
        ([authorize(&[], &[], &name, &good), vec![0]].concat(), 0x095),
        (Vec::new(), 0x1DA),
    ] {
        let refused = policy_authorize(&mut device, &session, &parameters);
        assert_eq!(refused, Err(expected));
    }
    assert_eq!(digest(&mut device, &session), INITIAL);
    // A name with SHA-384 is a name; no ticket of this device can match it, so only a trial session gets past.
    let wide: [u8; 48] = Sha384::digest(b"a key").into();
    let wide = [&[0, 0x0C][..], &wide].concat();
    let parameters = authorize(&[9; 32], b"r", &wide, &good);
    policy_authorize(&mut device, &session, &parameters).unwrap();
    let wanted = update(&INITIAL, CC_AUTHORIZE, &wide, b"r");
    assert_eq!(digest(&mut device, &session), wanted);
    let asked = start(&mut device, POLICY);
    let made = ticket(OWNER, &[1; 32]);
    let parameters = authorize(&INITIAL, b"r", &wide, &made);
    let refused = policy_authorize(&mut device, &asked, &parameters);
    assert_eq!(refused, Err(0x4C4));
}

#[test]
fn what_was_required_before_policy_authorize_is_still_required() {
    let mut device = started();
    let authority = Signer::new();
    let wanted = update(&INITIAL, CC_AUTHORIZE, &authority.name(), &[]);
    let signer = key(&mut device, POLICY_ONLY, &wanted, &[]);
    // A policy that allows TPM2_PolicySecret only.
    let code = [CC_COMMAND_CODE, CC_SECRET].map(u32::to_be_bytes).concat();
    let approved = hash(&[&INITIAL, &code]);
    let made = authority.ticket(&mut device, OWNER, &approved);
    let session = start(&mut device, POLICY);
    let bound = CC_SECRET.to_be_bytes();
    assertion(&mut device, CC_COMMAND_CODE, &session, &bound);
    let parameters = authorize(&approved, &[], &authority.name(), &made);
    policy_authorize(&mut device, &session, &parameters).unwrap();
    assert_eq!(digest(&mut device, &session), wanted);
    let refused = sign_by_policy(&mut device, &signer, &session, b"message");
    assert_eq!(refused, Err(POLICY_CC));
}
