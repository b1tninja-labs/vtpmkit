//! Sealed data objects, `TPM2_Unseal` and `TPM2_ObjectChangeAuth`, with `tpmkit` building the commands and splitting the
//! responses.
//!
//! Policy digests and HMACs are computed here from Part 1 19.6 and 19.7 and Part 3 23.7 and 23.11 over `sha2`, with
//! FIPS 198-1 written out. Response codes are written as their values and templates are laid out from Part 2. Nothing is
//! a result about any other TPM.

use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const PW: u32 = 0x4000_0009;
const NULL: u32 = 0x4000_0007;
const PRIMARY: u32 = 0x8000_0000;
const PERSISTENT: u32 = 0x8100_0000;

const EVICT: CommandCode = CommandCode(0x120);
const OBJECT_CHANGE_AUTH: CommandCode = CommandCode(0x150);
const HMAC: CommandCode = CommandCode(0x155);
const HMAC_START: CommandCode = CommandCode(0x15B);
const SIGN_CC: CommandCode = CommandCode(0x15D);
const UNSEAL: CommandCode = CommandCode(0x15E);
const POLICY_COMMAND_CODE: CommandCode = CommandCode(0x16C);

const FIXED: u32 = 0x0012;
const USER_WITH_AUTH: u32 = 0x0040;
const ADMIN_WITH_POLICY: u32 = 0x0080;
const NO_DA: u32 = 0x0400;
/// A sealed object that its password opens, outside dictionary attack protection.
const PLAIN: u32 = FIXED | USER_WITH_AUTH | NO_DA;
const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;
const HMAC_KEY: u32 = 0x0004_0472;

const SECRET: &[u8] = b"the sealed secret\0\0";

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().to_vec()
}

/// FIPS 198-1 for a key no longer than a block.
fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |x: u8| block.map(|b| b ^ x);
    let inner = hash(&[&[&pad(0x36)[..]], parts].concat());
    hash(&[&pad(0x5C), &inner])
}

fn sized(contents: &[u8]) -> Vec<u8> {
    let n = u16::try_from(contents.len()).unwrap();
    [&n.to_be_bytes()[..], contents].concat()
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

fn name_of(public: &[u8]) -> Vec<u8> {
    [words(&[0x000B]), hash(&[public])].concat()
}

/// A keyedHash template with the given `TPMT_KEYEDHASH_SCHEME`.
fn keyed(attributes: u32, policy: &[u8], scheme: &[u16]) -> Vec<u8> {
    let mut t = words(&[0x0008, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    t.extend(words(scheme));
    t.extend(sized(&[]));
    t
}

fn sealed(attributes: u32, policy: &[u8]) -> Vec<u8> {
    keyed(attributes, policy, &[0x0010])
}

fn hmac_key() -> Vec<u8> {
    keyed(HMAC_KEY, &[], &[0x0005, 0x000B])
}

fn ecc(attributes: u32) -> Vec<u8> {
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(&[]));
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

fn creation(auth: &[u8], data: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(data)].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

fn password(value: &[u8]) -> AuthorizationCommand<'_> {
    AuthorizationCommand {
        session_handle: PW,
        nonce: &[],
        attributes: 0,
        hmac: value,
    }
}

struct Reply {
    handles: Vec<u32>,
    parameters: Vec<u8>,
}

fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Result<Reply, u32> {
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let limits = FramingLimits::unbounded();
    let mut command = vec![0; 2048];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let returned = usize::from(
        [
            CommandCode::CREATE_PRIMARY,
            CommandCode::LOAD,
            CommandCode::START_AUTH_SESSION,
            CommandCode::LOAD_EXTERNAL,
            HMAC_START,
        ]
        .contains(&code),
    );
    match parse_response(&reply, returned, &limits).unwrap() {
        Response::Success(s) => Ok(Reply {
            handles: s.handles.iter().collect(),
            parameters: s.parameters.to_vec(),
        }),
        Response::Error(e) => Err(e.code.0),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, CommandCode::STARTUP, &[], &[], &clear).unwrap();
    assert_eq!(primary(&mut device, &ecc(STORAGE), &[]), Ok(PRIMARY));
    device
}

fn primary(device: &mut Device, public: &[u8], data: &[u8]) -> Result<u32, u32> {
    let parameters = creation(&[], data, public);
    let auth = [password(&[])];
    exchange(
        device,
        CommandCode::CREATE_PRIMARY,
        &[OWNER],
        &auth,
        &parameters,
    )
    .map(|r| r.handles[0])
}

/// `outPrivate` and `outPublic`.
type Blob = (Vec<u8>, Vec<u8>);

fn create(
    device: &mut Device,
    parent: u32,
    public: &[u8],
    auth: &[u8],
    data: &[u8],
) -> Result<Blob, u32> {
    let parameters = creation(auth, data, public);
    let session = [password(&[])];
    let reply = exchange(
        device,
        CommandCode::CREATE,
        &[parent],
        &session,
        &parameters,
    )?;
    let mut r = Reader::new(&reply.parameters);
    Ok((take_sized(&mut r), take_sized(&mut r)))
}

fn load(device: &mut Device, parent: u32, blob: &Blob) -> Result<u32, u32> {
    let parameters = [sized(&blob.0), sized(&blob.1)].concat();
    let session = [password(&[])];
    exchange(device, CommandCode::LOAD, &[parent], &session, &parameters).map(|r| r.handles[0])
}

struct Object {
    handle: u32,
    name: Vec<u8>,
    blob: Blob,
}

fn object(device: &mut Device, public: &[u8], auth: &[u8], data: &[u8]) -> Object {
    let blob = create(device, PRIMARY, public, auth, data).unwrap();
    let handle = load(device, PRIMARY, &blob).unwrap();
    Object {
        handle,
        name: name_of(&blob.1),
        blob,
    }
}

fn flush(device: &mut Device, handle: u32) {
    let handle = handle.to_be_bytes();
    exchange(device, CommandCode::FLUSH_CONTEXT, &[], &[], &handle).unwrap();
}

fn unseal_with(
    device: &mut Device,
    handle: u32,
    auth: AuthorizationCommand<'_>,
) -> Result<Vec<u8>, u32> {
    let reply = exchange(device, UNSEAL, &[handle], &[auth], &[])?;
    let mut r = Reader::new(&reply.parameters);
    let data = take_sized(&mut r);
    r.finish().unwrap();
    Ok(data)
}

fn unseal(device: &mut Device, handle: u32, auth: &[u8]) -> Result<Vec<u8>, u32> {
    unseal_with(device, handle, password(auth))
}

struct Session {
    handle: u32,
    nonce: Vec<u8>,
}

fn session(device: &mut Device, kind: u8) -> Session {
    let mut parameters = sized(&[9; 16]);
    parameters.extend(sized(&[]));
    parameters.push(kind);
    parameters.extend(words(&[0x0010, 0x000B]));
    let reply = exchange(
        device,
        CommandCode::START_AUTH_SESSION,
        &[NULL, NULL],
        &[],
        &parameters,
    )
    .unwrap();
    let mut r = Reader::new(&reply.parameters);
    Session {
        handle: reply.handles[0],
        nonce: take_sized(&mut r),
    }
}

impl Session {
    /// A block with no HMAC, which an empty key allows.
    fn bare(&self) -> AuthorizationCommand<'_> {
        AuthorizationCommand {
            session_handle: self.handle,
            nonce: &[],
            attributes: 0,
            hmac: &[],
        }
    }

    /// The HMAC of a command under the key `auth` (Part 1 19.6).
    fn tag(&self, auth: &[u8], code: CommandCode, names: &[&[u8]], parameters: &[u8]) -> Vec<u8> {
        let cp = hash(&[&code.0.to_be_bytes(), &names.concat(), parameters]);
        hmac(auth, &[&cp, &[7; 16], &self.nonce, &[0]])
    }

    fn keyed<'a>(&self, tag: &'a [u8]) -> AuthorizationCommand<'a> {
        AuthorizationCommand {
            session_handle: self.handle,
            nonce: &[7; 16],
            attributes: 0,
            hmac: tag,
        }
    }
}

/// PCR 16 as the policy reads it.
fn selection() -> Vec<u8> {
    [&[0, 0, 0, 1][..], &[0, 0x0B, 3, 0, 0, 1]].concat()
}

fn policy_pcr(device: &mut Device, session: &Session) {
    let parameters = [sized(&[]), selection()].concat();
    let code = CommandCode::POLICY_PCR;
    exchange(device, code, &[session.handle], &[], &parameters).unwrap();
}

fn policy_auth_value(device: &mut Device, session: &Session) {
    let code = CommandCode::POLICY_AUTH_VALUE;
    exchange(device, code, &[session.handle], &[], &[]).unwrap();
}

fn policy_command_code(device: &mut Device, session: &Session, code: CommandCode) {
    let parameters = code.0.to_be_bytes();
    let handles = [session.handle];
    exchange(device, POLICY_COMMAND_CODE, &handles, &[], &parameters).unwrap();
}

/// The digest that a trial session holds after `run`.
fn trial(device: &mut Device, run: impl Fn(&mut Device, &Session)) -> Vec<u8> {
    let trial = session(device, 3);
    run(device, &trial);
    let code = CommandCode::POLICY_GET_DIGEST;
    let reply = exchange(device, code, &[trial.handle], &[], &[]).unwrap();
    flush(device, trial.handle);
    take_sized(&mut Reader::new(&reply.parameters))
}

fn extend_pcr_16(device: &mut Device) {
    let parameters = [&[0, 0, 0, 1, 0, 0x0B][..], &[1; 32]].concat();
    let auth = [password(&[])];
    exchange(device, CommandCode::PCR_EXTEND, &[16], &auth, &parameters).unwrap();
}

#[test]
fn sealed_data_is_returned_as_it_was_given() {
    let mut device = started();
    // Trailing zeros are part of the data, and 1 and 128 octets are the ends.
    for data in [SECRET, &[0], &[5; 128]] {
        let object = object(&mut device, &sealed(PLAIN, &[]), b"pass", data);
        assert_eq!(
            unseal(&mut device, object.handle, b"pass"),
            Ok(data.to_vec())
        );
        let code = CommandCode::READ_PUBLIC;
        let public = exchange(&mut device, code, &[object.handle], &[], &[]).unwrap();
        let mut r = Reader::new(&public.parameters);
        assert_eq!(take_sized(&mut r), object.blob.1);
        assert_eq!(take_sized(&mut r), object.name);
        // unique is salted: it is not the digest of the data alone.
        assert_ne!(object.blob.1[object.blob.1.len() - 32..], hash(&[data]));
        flush(&mut device, object.handle);
    }
}

#[test]
fn a_wrong_password_and_hmac_session_authorization() {
    let mut device = started();
    let object = object(&mut device, &sealed(PLAIN, &[]), b"pass", SECRET);
    assert_eq!(unseal(&mut device, object.handle, b"word"), Err(0x9A2));
    let hmac_session = session(&mut device, 0);
    let tag = hmac_session.tag(b"word", UNSEAL, &[&object.name], &[]);
    let answer = unseal_with(&mut device, object.handle, hmac_session.keyed(&tag));
    assert_eq!(answer, Err(0x9A2));
    let tag = hmac_session.tag(b"pass", UNSEAL, &[&object.name], &[]);
    let answer = unseal_with(&mut device, object.handle, hmac_session.keyed(&tag));
    assert_eq!(answer, Ok(SECRET.to_vec()));
}

#[test]
fn without_no_da_wrong_passwords_lock_the_device() {
    let mut device = started();
    let protected = sealed(FIXED | USER_WITH_AUTH, &[]);
    let object = object(&mut device, &protected, b"pass", SECRET);
    for _ in 0..3 {
        assert_eq!(unseal(&mut device, object.handle, b"word"), Err(0x98E));
    }
    assert_eq!(unseal(&mut device, object.handle, b"pass"), Err(0x921));
}

#[test]
fn a_pcr_policy_opens_a_sealed_object() {
    let mut device = started();
    let policy = trial(&mut device, policy_pcr);
    // userWithAuth CLEAR, and no noDA: the policy uses no authValue, so nothing is counted.
    let object = object(&mut device, &sealed(FIXED, &policy), b"pass", SECRET);
    for _ in 0..4 {
        assert_eq!(unseal(&mut device, object.handle, b"pass"), Err(0x99D));
    }
    let hmac_session = session(&mut device, 0);
    let tag = hmac_session.tag(b"pass", UNSEAL, &[&object.name], &[]);
    let answer = unseal_with(&mut device, object.handle, hmac_session.keyed(&tag));
    assert_eq!(answer, Err(0x99D));

    let fresh = session(&mut device, 1);
    let answer = unseal_with(&mut device, object.handle, fresh.bare());
    assert_eq!(answer, Err(0x99D));
    policy_pcr(&mut device, &fresh);
    let answer = unseal_with(&mut device, object.handle, fresh.bare());
    assert_eq!(answer, Ok(SECRET.to_vec()));
    flush(&mut device, hmac_session.handle);

    // The PCR changes after the assertion, and then before it.
    let early = session(&mut device, 1);
    policy_pcr(&mut device, &early);
    extend_pcr_16(&mut device);
    // PCR 16 does not advance the update counter, so the session holds the old value and still opens the object.
    let answer = unseal_with(&mut device, object.handle, early.bare());
    assert_eq!(answer, Ok(SECRET.to_vec()));
    let late = session(&mut device, 1);
    policy_pcr(&mut device, &late);
    let answer = unseal_with(&mut device, object.handle, late.bare());
    assert_eq!(answer, Err(0x99D));
}

#[test]
fn a_policy_that_asks_for_the_auth_value_needs_it() {
    let mut device = started();
    let both = |device: &mut Device, session: &Session| {
        policy_pcr(device, session);
        policy_auth_value(device, session);
    };
    let policy = trial(&mut device, both);
    let object = object(
        &mut device,
        &sealed(FIXED | NO_DA, &policy),
        b"pass",
        SECRET,
    );
    let policy_session = session(&mut device, 1);
    both(&mut device, &policy_session);
    let answer = unseal_with(&mut device, object.handle, policy_session.bare());
    assert_eq!(answer, Err(0x9A2));
    let tag = policy_session.tag(b"pass", UNSEAL, &[&object.name], &[]);
    let answer = unseal_with(&mut device, object.handle, policy_session.keyed(&tag));
    assert_eq!(answer, Ok(SECRET.to_vec()));
}

#[test]
fn a_sealed_primary_depends_on_its_data() {
    let mut device = started();
    let public = |device: &mut Device, data: &[u8]| {
        let handle = primary(device, &sealed(PLAIN, &[]), data).unwrap();
        assert_eq!(unseal(device, handle, &[]), Ok(data.to_vec()));
        let code = CommandCode::READ_PUBLIC;
        let reply = exchange(device, code, &[handle], &[], &[]).unwrap();
        flush(device, handle);
        take_sized(&mut Reader::new(&reply.parameters))
    };
    let first = public(&mut device, SECRET);
    assert_eq!(public(&mut device, SECRET), first);
    assert_ne!(public(&mut device, b"another"), first);
}

#[test]
fn a_persistent_sealed_object_unseals_after_a_reset() {
    let mut device = started();
    let object = object(&mut device, &sealed(PLAIN, &[]), b"pass", SECRET);
    let auth = [password(&[])];
    let target = PERSISTENT.to_be_bytes();
    exchange(&mut device, EVICT, &[OWNER, object.handle], &auth, &target).unwrap();
    device.tpm_init();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, CommandCode::STARTUP, &[], &[], &clear).unwrap();
    assert_eq!(
        unseal(&mut device, PERSISTENT, b"pass"),
        Ok(SECRET.to_vec())
    );
}

#[test]
fn what_is_no_sealed_object_template_is_refused() {
    let mut device = started();
    let mut refused = |public: &[u8], data: &[u8]| {
        create(&mut device, PRIMARY, public, &[], data)
            .map(|_| ())
            .unwrap_err()
    };
    let plain = sealed(PLAIN, &[]);
    assert_eq!(refused(&plain, &[]), 0x2C2);
    assert_eq!(refused(&plain, &[1; 129]), 0x1D5);
    // sensitiveDataOrigin, a missing fixedTPM or fixedParent, restricted and a reserved bit.
    for attributes in [
        PLAIN | 0x20,
        PLAIN & !0x02,
        PLAIN & !0x10,
        PLAIN | 0x0001_0000,
        PLAIN | 0x0100,
    ] {
        assert_eq!(refused(&sealed(attributes, &[]), SECRET), 0x2C2);
    }
    // A data object has no scheme.
    for scheme in [&[0x0005, 0x000B][..], &[0x000A, 0x000B, 0x0022]] {
        assert_eq!(refused(&keyed(PLAIN, &[], scheme), SECRET), 0x2D2);
    }
    // A key takes no data.
    assert_eq!(refused(&hmac_key(), SECRET), 0x1C2);
    // A policy that is no digest.
    assert_eq!(refused(&sealed(PLAIN, &[1; 20]), SECRET), 0x2D5);
}

#[test]
fn only_a_sealed_object_unseals_and_it_does_nothing_else() {
    let mut device = started();
    assert_eq!(unseal(&mut device, PRIMARY, &[]), Err(0x18A));
    let signing = object(&mut device, &ecc(SIGNING), &[], &[]);
    assert_eq!(unseal(&mut device, signing.handle, &[]), Err(0x18A));
    flush(&mut device, signing.handle);
    let mac = object(&mut device, &hmac_key(), &[], &[]);
    assert_eq!(unseal(&mut device, mac.handle, &[]), Err(0x182));
    flush(&mut device, mac.handle);

    let data = object(&mut device, &sealed(PLAIN, &[]), &[], &[3; 32]);
    let auth = [password(&[])];
    let handles = [data.handle];
    let trailing = exchange(&mut device, UNSEAL, &handles, &auth, &[0]);
    assert_eq!(trailing.map(|_| ()), Err(0x095));
    let message = [sized(b"data"), words(&[0x0010])].concat();
    let answer = exchange(&mut device, HMAC, &handles, &auth, &message);
    assert_eq!(answer.map(|_| ()), Err(0x19C));
    let start = [sized(&[]), words(&[0x0010])].concat();
    let answer = exchange(&mut device, HMAC_START, &handles, &auth, &start);
    assert_eq!(answer.map(|_| ()), Err(0x19C));
    let answer = exchange(&mut device, SIGN_CC, &handles, &auth, &sized(&[0; 32]));
    assert_eq!(answer.map(|_| ()), Err(0x19C));
    let signature = [sized(&[0; 32]), words(&[0x0018, 0x000B, 0, 0])].concat();
    let code = CommandCode::VERIFY_SIGNATURE;
    let answer = exchange(&mut device, code, &handles, &[], &signature);
    assert_eq!(answer.map(|_| ()), Err(0x182));
    let code = CommandCode::LOAD;
    let child = [sized(&data.blob.0), sized(&data.blob.1)].concat();
    let answer = exchange(&mut device, code, &handles, &auth, &child);
    assert_eq!(answer.map(|_| ()), Err(0x18A));
}

#[test]
fn a_sealed_blob_loads_only_as_it_was_made() {
    let mut device = started();
    let data = [3; 32];
    let blob = create(&mut device, PRIMARY, &sealed(PLAIN, &[]), b"pass", &data).unwrap();
    // Another parent.
    let other = create(&mut device, PRIMARY, &ecc(STORAGE), &[], &[]).unwrap();
    let other = load(&mut device, PRIMARY, &other).unwrap();
    assert_eq!(load(&mut device, other, &blob), Err(0x1DF));
    // Another public area: as an HMAC key, or with another attribute or policy.
    let unique = blob.1[blob.1.len() - 34..].to_vec();
    for template in [
        hmac_key(),
        sealed(PLAIN | ADMIN_WITH_POLICY, &[]),
        sealed(PLAIN & !NO_DA, &[]),
        sealed(PLAIN, &[1; 32]),
    ] {
        let public = [&template[..template.len() - 2], &unique].concat();
        let changed = (blob.0.clone(), public);
        assert_eq!(load(&mut device, PRIMARY, &changed), Err(0x1DF));
    }
    assert!(load(&mut device, PRIMARY, &blob).is_ok());
    // Nor as a public key alone.
    let parameters = [sized(&[]), sized(&blob.1), OWNER.to_be_bytes().to_vec()].concat();
    let code = CommandCode::LOAD_EXTERNAL;
    let answer = exchange(&mut device, code, &[], &[], &parameters);
    assert_eq!(answer.map(|_| ()), Err(0x2CA));
}

fn change(
    device: &mut Device,
    handle: u32,
    parent: u32,
    auth: AuthorizationCommand<'_>,
    new: &[u8],
) -> Result<Vec<u8>, u32> {
    let handles = [handle, parent];
    let reply = exchange(device, OBJECT_CHANGE_AUTH, &handles, &[auth], &sized(new))?;
    Ok(take_sized(&mut Reader::new(&reply.parameters)))
}

/// Changes the value of a loaded object, loads the new blob in its place and returns its handle.
fn changed(device: &mut Device, object: &Object, old: &[u8], new: &[u8]) -> u32 {
    let private = change(device, object.handle, PRIMARY, password(old), new).unwrap();
    assert_ne!(private, object.blob.0);
    flush(device, object.handle);
    load(device, PRIMARY, &(private, object.blob.1.clone())).unwrap()
}

#[test]
fn a_new_auth_value_is_in_the_new_private_area_only() {
    let mut device = started();
    // ADMIN role with adminWithPolicy CLEAR: the authValue serves, though userWithAuth is CLEAR.
    let object = object(&mut device, &sealed(FIXED | NO_DA, &[]), b"old", SECRET);
    let answer = change(
        &mut device,
        object.handle,
        PRIMARY,
        password(b"bad"),
        b"new",
    );
    assert_eq!(answer, Err(0x9A2));
    let handle = changed(&mut device, &object, b"old", b"new\0");
    // The new value, its trailing zero gone, and not the old one. userWithAuth is still CLEAR for Unseal.
    assert_eq!(unseal(&mut device, handle, b"new"), Err(0x99D));
    assert_eq!(
        change(&mut device, handle, PRIMARY, password(b"old"), b"x"),
        Err(0x9A2)
    );
    assert!(change(&mut device, handle, PRIMARY, password(b"new"), b"x").is_ok());
    // The loaded object is as it was, and so is the old blob.
    flush(&mut device, handle);
    let handle = load(&mut device, PRIMARY, &object.blob).unwrap();
    assert!(change(&mut device, handle, PRIMARY, password(b"old"), b"y").is_ok());
    assert!(change(&mut device, handle, PRIMARY, password(b"old"), b"y").is_ok());
}

#[test]
fn every_kind_of_child_takes_a_new_value() {
    let mut device = started();
    let mac = object(&mut device, &hmac_key(), b"old", &[]);
    let of = |device: &mut Device, handle: u32, auth: &[u8]| {
        let message = [sized(b"data"), words(&[0x0010])].concat();
        exchange(device, HMAC, &[handle], &[password(auth)], &message).map(|r| r.parameters)
    };
    let before = of(&mut device, mac.handle, b"old").unwrap();
    let handle = changed(&mut device, &mac, b"old", b"new");
    assert_eq!(of(&mut device, handle, b"new"), Ok(before));
    flush(&mut device, handle);

    let data = object(&mut device, &sealed(PLAIN, &[]), b"old", SECRET);
    let handle = changed(&mut device, &data, b"old", b"new");
    assert_eq!(unseal(&mut device, handle, b"new"), Ok(SECRET.to_vec()));
    flush(&mut device, handle);

    let signing = object(&mut device, &ecc(SIGNING), b"old", &[]);
    changed(&mut device, &signing, b"old", b"new");

    let mut device = started();
    let parent = object(&mut device, &ecc(STORAGE), b"old", &[]);
    let child = create(&mut device, parent.handle, &sealed(PLAIN, &[]), &[], SECRET);
    // The parent's password.
    assert_eq!(child, Err(0x9A2));
    let handle = changed(&mut device, &parent, b"old", b"");
    // Its seedValue is the same: a child made under the changed parent loads under it.
    let child = create(&mut device, handle, &sealed(PLAIN, &[]), &[], SECRET).unwrap();
    assert!(load(&mut device, handle, &child).is_ok());
}

#[test]
fn admin_with_policy_takes_only_a_policy_that_names_the_command() {
    let mut device = started();
    let change_auth_code = |device: &mut Device, session: &Session| {
        policy_command_code(device, session, OBJECT_CHANGE_AUTH);
    };
    let policy = trial(&mut device, change_auth_code);
    let public = sealed(PLAIN | ADMIN_WITH_POLICY, &policy);
    let guarded = object(&mut device, &public, b"old", SECRET);
    let handle = guarded.handle;
    assert_eq!(
        change(&mut device, handle, PRIMARY, password(b"old"), b"new"),
        Err(0x124)
    );
    let hmac_session = session(&mut device, 0);
    let parent_name = {
        let code = CommandCode::READ_PUBLIC;
        let reply = exchange(&mut device, code, &[PRIMARY], &[], &[]).unwrap();
        let mut r = Reader::new(&reply.parameters);
        take_sized(&mut r);
        take_sized(&mut r)
    };
    let names: [&[u8]; 2] = [&guarded.name, &parent_name];
    let tag = hmac_session.tag(b"old", OBJECT_CHANGE_AUTH, &names, &sized(b"new"));
    let auth = hmac_session.keyed(&tag);
    assert_eq!(
        change(&mut device, handle, PRIMARY, auth, b"new"),
        Err(0x124)
    );
    // USER role actions are not affected.
    assert_eq!(unseal(&mut device, handle, b"old"), Ok(SECRET.to_vec()));
    let policy_session = session(&mut device, 1);
    change_auth_code(&mut device, &policy_session);
    assert!(change(&mut device, handle, PRIMARY, policy_session.bare(), b"new").is_ok());
    // The command code binds the session, so it opens nothing else. The first session ended with its use.
    let policy_session = session(&mut device, 1);
    change_auth_code(&mut device, &policy_session);
    let answer = unseal_with(&mut device, handle, policy_session.bare());
    assert_eq!(answer, Err(0x9A4));
}

#[test]
fn a_policy_session_without_the_command_code_has_no_admin_role() {
    let mut device = started();
    let policy = trial(&mut device, policy_pcr);
    // adminWithPolicy CLEAR: a password would do, but a policy session still has to name the command.
    let object = object(&mut device, &sealed(PLAIN, &policy), b"old", SECRET);
    let policy_session = session(&mut device, 1);
    policy_pcr(&mut device, &policy_session);
    let auth = policy_session.bare();
    assert_eq!(
        change(&mut device, object.handle, PRIMARY, auth, b"new"),
        Err(0x99D)
    );
    // The same session still unseals.
    let answer = unseal_with(&mut device, object.handle, policy_session.bare());
    assert_eq!(answer, Ok(SECRET.to_vec()));
}

#[test]
fn an_hmac_session_covers_both_names() {
    let mut device = started();
    let object = object(&mut device, &sealed(PLAIN, &[]), b"old", SECRET);
    let code = CommandCode::READ_PUBLIC;
    let reply = exchange(&mut device, code, &[PRIMARY], &[], &[]).unwrap();
    let mut r = Reader::new(&reply.parameters);
    take_sized(&mut r);
    let parent_name = take_sized(&mut r);
    let hmac_session = session(&mut device, 0);
    let names: [&[u8]; 2] = [&object.name, &parent_name];
    let tag = hmac_session.tag(b"old", OBJECT_CHANGE_AUTH, &names, &sized(b"new"));
    let auth = hmac_session.keyed(&tag);
    assert!(change(&mut device, object.handle, PRIMARY, auth, b"new").is_ok());
}

#[test]
fn a_new_value_needs_the_parent_and_a_child() {
    let mut device = started();
    let object = object(&mut device, &sealed(PLAIN, &[]), b"old", SECRET);
    let other = create(&mut device, PRIMARY, &ecc(STORAGE), &[], &[]).unwrap();
    let other = load(&mut device, PRIMARY, &other).unwrap();
    let handle = object.handle;
    let old = password(b"old");
    assert_eq!(change(&mut device, handle, other, old, b"n"), Err(0x28A));
    assert_eq!(change(&mut device, handle, handle, old, b"n"), Err(0x28A));
    assert_eq!(change(&mut device, handle, OWNER, old, b"n"), Err(0x284));
    assert_eq!(
        change(&mut device, handle, PRIMARY, old, &[1; 33]),
        Err(0x1D5)
    );
    assert!(change(&mut device, handle, PRIMARY, old, &[1; 32]).is_ok());
    // Trailing zeros are not counted against the length.
    let padded = [&[1; 32][..], &[0]].concat();
    assert!(change(&mut device, handle, PRIMARY, old, &padded).is_ok());
    // A primary object is no key's child.
    let empty = password(&[]);
    assert_eq!(change(&mut device, PRIMARY, other, empty, b"n"), Err(0x28A));
    flush(&mut device, other);
    // No object in the slot that `other` had.
    assert_eq!(change(&mut device, handle, other, old, b"n"), Err(0x911));
    // Nor does a sequence have a private area.
    let start = [sized(&[]), words(&[0x000B])].concat();
    let code = CommandCode::HASH_SEQUENCE_START;
    let answer = exchange(&mut device, code, &[], &[], &start);
    let sequence = 0x8000_0002;
    assert!(answer.is_ok());
    assert_eq!(
        change(&mut device, sequence, PRIMARY, empty, b"n"),
        Err(0x18A)
    );
}
