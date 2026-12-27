//! `TPM2_EvictControl` (Library Rev 01.59 Part 3 28.5), with `tpmkit` building the commands and splitting the
//! responses, and `ring` verifying a signature.
//!
//! "Persistent" here is for the life of the process: the device writes nothing to disk. The HMACs are computed here from
//! FIPS 198-1's definition, and response codes are written as their values. Nothing is a result about any other TPM.

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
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
const EVICT: CommandCode = CommandCode(0x120);

const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;
/// `SIGNING` without `userWithAuth`.
const POLICY_ONLY: u32 = 0x0004_0432;

const FIRST: u32 = 0x8100_0000;
const SECOND: u32 = 0x8100_0001;
const OWNERS_LAST: u32 = 0x817F_FFFF;
const PLATFORMS_FIRST: u32 = 0x8180_0000;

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

fn name_of(public: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &hash(&[public])].concat()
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
) -> Result<Reply, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 1024];
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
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
        }),
        Response::Error(e) => Err(e.code),
    }
}

fn password(value: &[u8]) -> AuthorizationCommand<'_> {
    AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: value,
    }
}

/// A command whose first handle is authorized with a password.
fn run(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: &[u8],
    parameters: &[u8],
) -> Result<Reply, ResponseCode> {
    exchange(device, code, handles, &[password(auth)], parameters)
}

fn startup(device: &mut Device, kind: StartupType) {
    let kind = kind.0.to_be_bytes();
    exchange(device, CommandCode::STARTUP, &[], &[], &kind).unwrap();
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR);
    device
}

/// The result of `TPM2_EvictControl` with a password, as the response code.
fn evict_with(
    device: &mut Device,
    by: u32,
    auth: &[u8],
    object: u32,
    persistent: u32,
) -> Result<(), u32> {
    let parameters = persistent.to_be_bytes();
    run(device, EVICT, &[by, object], auth, &parameters)
        .map(|_| ())
        .map_err(|e| e.0)
}

fn evict(device: &mut Device, object: u32, persistent: u32) -> Result<(), u32> {
    evict_with(device, OWNER, &[], object, persistent)
}

fn flush(device: &mut Device, handle: u32) -> Result<(), u32> {
    let parameters = handle.to_be_bytes();
    exchange(device, CommandCode::FLUSH_CONTEXT, &[], &[], &parameters)
        .map(|_| ())
        .map_err(|e| e.0)
}

/// The handles that `TPM_CAP_HANDLES` lists from `first`.
fn listed(device: &mut Device, first: u32) -> Vec<u32> {
    let parameters = [1u32, first, 32].map(u32::to_be_bytes).concat();
    let code = CommandCode::GET_CAPABILITY;
    let reply = exchange(device, code, &[], &[], &parameters).unwrap();
    let mut r = Reader::new(&reply.parameters);
    assert_eq!(r.u8().unwrap(), 0, "moreData");
    assert_eq!(r.u32().unwrap(), 1);
    let count = r.u32().unwrap();
    (0..count).map(|_| r.u32().unwrap()).collect()
}

/// `TPMT_PUBLIC` for an ECC P-256 key with SHA-256 names and an empty point.
fn template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let words = |w: &[u16]| w.iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<_>>();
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

fn creation(auth: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(&[])].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

/// A storage primary, its handle and public area.
fn primary(device: &mut Device) -> (u32, Vec<u8>) {
    let parameters = creation(&[], &template(STORAGE, &[]));
    let reply = run(
        device,
        CommandCode::CREATE_PRIMARY,
        &[OWNER],
        &[],
        &parameters,
    )
    .unwrap();
    let public = take_sized(&mut Reader::new(&reply.parameters));
    (reply.handles[0], public)
}

struct Child {
    private: Vec<u8>,
    public: Vec<u8>,
}

fn create(device: &mut Device, parent: u32, auth: &[u8], public: &[u8]) -> Child {
    let parameters = creation(auth, public);
    let reply = run(device, CommandCode::CREATE, &[parent], &[], &parameters).unwrap();
    let mut r = Reader::new(&reply.parameters);
    Child {
        private: take_sized(&mut r),
        public: take_sized(&mut r),
    }
}

fn load(device: &mut Device, parent: u32, child: &Child) -> Result<u32, u32> {
    let parameters = [sized(&child.private), sized(&child.public)].concat();
    run(device, CommandCode::LOAD, &[parent], &[], &parameters)
        .map(|r| r.handles[0])
        .map_err(|e| e.0)
}

/// A signing key with `auth`, loaded under a primary that is then flushed.
fn signing_key(device: &mut Device, auth: &[u8], public: &[u8]) -> (u32, Child) {
    let (parent, _) = primary(device);
    let child = create(device, parent, auth, public);
    let handle = load(device, parent, &child).unwrap();
    flush(device, parent).unwrap();
    (handle, child)
}

fn digest() -> [u8; 32] {
    hash(&[b"signed by a persistent key"])
}

/// The digest, the key's own scheme and the null ticket.
fn sign_parameters() -> Vec<u8> {
    let mut p = sized(&digest());
    p.extend_from_slice(&[0, 0x10, 0x80, 0x24]);
    p.extend_from_slice(&PermanentHandle::NULL.0.to_be_bytes());
    p.extend(sized(&[]));
    p
}

/// Whether `reply` to `TPM2_Sign` verifies with the key in `public`.
fn verifies(public: &[u8], reply: &[u8]) -> bool {
    let mut r = Reader::new(reply);
    r.u32().unwrap();
    let signature = [take_sized(&mut r), take_sized(&mut r)].concat();
    let at = public.len() - 68;
    let point = [&[4][..], &public[at + 2..at + 34], &public[at + 36..]].concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(b"signed by a persistent key", &signature)
        .is_ok()
}

fn sign(device: &mut Device, key: u32, auth: &[u8]) -> Result<Vec<u8>, u32> {
    let parameters = sign_parameters();
    run(device, CommandCode::SIGN, &[key], auth, &parameters)
        .map(|r| r.parameters)
        .map_err(|e| e.0)
}

fn read_public(device: &mut Device, handle: u32) -> Result<Vec<u8>, u32> {
    exchange(device, CommandCode::READ_PUBLIC, &[handle], &[], &[])
        .map(|r| r.parameters)
        .map_err(|e| e.0)
}

struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
}

fn start_session(device: &mut Device, kind: SessionType) -> Session {
    let mut p = sized(&[9; 16]);
    p.extend_from_slice(&[0, 0, kind.0, 0, 0x10, 0, 0x0B]);
    let null = PermanentHandle::NULL.0;
    let code = CommandCode::START_AUTH_SESSION;
    let reply = exchange(device, code, &[null, null], &[], &p).unwrap();
    Session {
        handle: reply.handles[0],
        nonce_tpm: take_sized(&mut Reader::new(&reply.parameters)),
    }
}

/// A command authorized by an HMAC session, or by a policy session that wants the `authValue` in the HMAC.
fn with_hmac(
    device: &mut Device,
    session: &Session,
    key: &[u8],
    code: CommandCode,
    handles: &[u32],
    names: &[&[u8]],
    parameters: &[u8],
) -> Result<Reply, ResponseCode> {
    let code_octets = code.0.to_be_bytes();
    let names = names.concat();
    let cp_hash = hash(&[&code_octets, &names, parameters]);
    let caller = [7; 16];
    let mac = hmac(key, &[&cp_hash, &caller, &session.nonce_tpm, &[0]]);
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce: &caller,
        attributes: 0,
        hmac: &mac,
    };
    exchange(device, code, handles, &[auth], parameters)
}

#[test]
fn a_persisted_key_works_wherever_a_loaded_one_does() {
    let mut device = started();
    let (parent, parent_public) = primary(&mut device);
    let child = create(&mut device, parent, b"secret", &template(SIGNING, &[]));
    evict(&mut device, parent, FIRST).unwrap();
    let loaded = load(&mut device, parent, &child).unwrap();
    evict(&mut device, loaded, SECOND).unwrap();
    let shown = [parent, loaded].map(|h| read_public(&mut device, h).unwrap());
    // Both handles name the object until the loaded one is flushed (Part 3 28.5).
    assert_eq!(read_public(&mut device, FIRST).unwrap(), shown[0]);
    assert_eq!(read_public(&mut device, SECOND).unwrap(), shown[1]);
    flush(&mut device, parent).unwrap();
    flush(&mut device, loaded).unwrap();
    assert_eq!(read_public(&mut device, FIRST).unwrap(), shown[0]);
    assert_eq!(
        take_sized(&mut Reader::new(&shown[0])),
        parent_public,
        "the primary's public area"
    );

    let reply = sign(&mut device, SECOND, b"secret").unwrap();
    assert!(verifies(&child.public, &reply));
    assert_eq!(sign(&mut device, SECOND, b"wrong"), Err(0x9A2));
    assert_eq!(sign(&mut device, FIRST, &[]), Err(0x19C), "a storage key");

    let another = create(&mut device, FIRST, &[], &template(SIGNING, &[]));
    let handle = load(&mut device, FIRST, &another).unwrap();
    let reply = sign(&mut device, handle, &[]).unwrap();
    assert!(verifies(&another.public, &reply));
    let parameters = [sized(&another.private), sized(&another.public)].concat();
    let refused = run(
        &mut device,
        CommandCode::LOAD,
        &[SECOND],
        b"secret",
        &parameters,
    );
    assert_eq!(
        refused.map(|_| ()).map_err(|e| e.0),
        Err(0x18A),
        "a signing key"
    );
}

#[test]
fn an_hmac_session_and_a_policy_authorize_a_persistent_key() {
    let mut device = started();
    let (key, child) = signing_key(&mut device, b"secret", &template(SIGNING, &[]));
    evict(&mut device, key, FIRST).unwrap();
    let session = start_session(&mut device, SessionType::HMAC);
    let name = name_of(&child.public);
    let reply = with_hmac(
        &mut device,
        &session,
        b"secret",
        CommandCode::SIGN,
        &[FIRST],
        &[&name],
        &sign_parameters(),
    )
    .unwrap();
    assert!(verifies(&child.public, &reply.parameters));

    // The digest of a new policy session extended by TPM_CC_PolicyAuthValue.
    let policy = hash(&[&[0; 32], &0x16B_u32.to_be_bytes()]);
    let (key, child) = signing_key(&mut device, b"pin", &template(POLICY_ONLY, &policy));
    evict(&mut device, key, SECOND).unwrap();
    flush(&mut device, key).unwrap();
    assert_eq!(sign(&mut device, SECOND, b"pin"), Err(0x99D));
    let session = start_session(&mut device, SessionType::POLICY);
    let handle = session.handle.to_be_bytes();
    let code = CommandCode(0x16B);
    exchange(&mut device, code, &[session.handle], &[], &[]).unwrap_or_else(|e| {
        panic!("PolicyAuthValue on {handle:?}: {e:?}");
    });
    let name = name_of(&child.public);
    let reply = with_hmac(
        &mut device,
        &session,
        b"pin",
        CommandCode::SIGN,
        &[SECOND],
        &[&name],
        &sign_parameters(),
    )
    .unwrap();
    assert!(verifies(&child.public, &reply.parameters));
}

#[test]
fn an_hmac_for_evict_control_covers_the_objects_name() {
    let mut device = started();
    let owner = OWNER.to_be_bytes();
    let change = CommandCode::HIERARCHY_CHANGE_AUTH;
    run(&mut device, change, &[OWNER], &[], &sized(b"own")).unwrap();
    let parameters = creation(&[], &template(STORAGE, &[]));
    let code = CommandCode::CREATE_PRIMARY;
    let reply = run(&mut device, code, &[OWNER], b"own", &parameters).unwrap();
    let key = reply.handles[0];
    let name = name_of(&take_sized(&mut Reader::new(&reply.parameters)));
    let wanted = FIRST.to_be_bytes();

    let authorized = |device: &mut Device, names: &[&[u8]]| {
        let session = start_session(device, SessionType::HMAC);
        let handles = [OWNER, key];
        with_hmac(device, &session, b"own", EVICT, &handles, names, &wanted)
            .map(|_| ())
            .map_err(|e| e.0)
    };
    assert_eq!(authorized(&mut device, &[&owner]), Err(0x9A2));
    authorized(&mut device, &[&owner, &name]).unwrap();
    assert_eq!(listed(&mut device, FIRST), [FIRST]);
}

#[test]
fn persistent_objects_are_listed_and_outlast_every_startup_but_no_device() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    let child = create(&mut device, parent, &[], &template(SIGNING, &[]));
    assert_eq!(listed(&mut device, FIRST), Vec::<u32>::new());
    evict(&mut device, parent, OWNERS_LAST).unwrap();
    evict(&mut device, parent, FIRST).unwrap();
    assert_eq!(listed(&mut device, FIRST), [FIRST, OWNERS_LAST]);
    assert_eq!(listed(&mut device, FIRST + 1), [OWNERS_LAST]);
    assert_eq!(listed(&mut device, 0x8000_0000), [parent]);

    // TPM Reset, then TPM Resume: the loaded object goes, the persistent ones stay.
    device.tpm_init();
    startup(&mut device, StartupType::CLEAR);
    assert_eq!(listed(&mut device, 0x8000_0000), Vec::<u32>::new());
    assert_eq!(listed(&mut device, FIRST), [FIRST, OWNERS_LAST]);
    let kind = StartupType::STATE.0.to_be_bytes();
    exchange(&mut device, CommandCode::SHUTDOWN, &[], &[], &kind).unwrap();
    device.tpm_init();
    startup(&mut device, StartupType::STATE);
    assert_eq!(listed(&mut device, FIRST), [FIRST, OWNERS_LAST]);
    assert!(load(&mut device, FIRST, &child).is_ok());

    assert_eq!(listed(&mut started(), FIRST), Vec::<u32>::new());
}

#[test]
fn eviction_removes_the_persistent_object_only() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    evict(&mut device, parent, FIRST).unwrap();
    evict(&mut device, parent, SECOND).unwrap();
    // FlushContext does not take a persistent handle (Part 2 TPMI_DH_CONTEXT).
    assert_eq!(flush(&mut device, FIRST), Err(0x1C4));
    assert_eq!(evict(&mut device, FIRST, SECOND), Err(0x28B));
    assert_eq!(listed(&mut device, FIRST), [FIRST, SECOND]);

    evict(&mut device, FIRST, FIRST).unwrap();
    assert_eq!(listed(&mut device, FIRST), [SECOND]);
    assert_eq!(read_public(&mut device, FIRST), Err(0x18B));
    assert_eq!(evict(&mut device, FIRST, FIRST), Err(0x28B));
    assert!(read_public(&mut device, parent).is_ok());
    // The platform may evict what the owner persisted.
    evict_with(&mut device, PLATFORM, &[], SECOND, SECOND).unwrap();
    assert_eq!(listed(&mut device, FIRST), Vec::<u32>::new());
}

#[test]
fn what_evict_control_refuses_changes_nothing() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    let empty = [sized(&[]), vec![0, 0x0B]].concat();
    let code = CommandCode::HASH_SEQUENCE_START;
    let sequence = exchange(&mut device, code, &[], &[], &empty)
        .unwrap()
        .handles[0];
    for (by, object, wanted, expected) in [
        (LOCKOUT, parent, FIRST, 0x184),
        (OWNER, 0x0100_0000, FIRST, 0x284),
        (OWNER, PermanentHandle::NULL.0, FIRST, 0x284),
        (OWNER, 0x8000_0002, FIRST, 0x911),
        (OWNER, FIRST, FIRST, 0x28B),
        (OWNER, sequence, FIRST, 0x282),
        // Only the platform's own hierarchy, of which there is no key, could it persist.
        (PLATFORM, parent, PLATFORMS_FIRST, 0x285),
        (PLATFORM, parent, FIRST, 0x285),
        (OWNER, parent, PLATFORMS_FIRST, 0x1CD),
        (OWNER, parent, 0x81FF_FFFF, 0x1CD),
        (OWNER, parent, 0x8000_0000, 0x1C4),
        (OWNER, parent, 0x8200_0000, 0x1C4),
    ] {
        let refused = evict_with(&mut device, by, &[], object, wanted);
        assert_eq!(refused, Err(expected), "{by:#x} {object:#x} {wanted:#x}");
    }
    assert_eq!(
        evict_with(&mut device, OWNER, b"no", parent, FIRST),
        Err(0x9A2)
    );
    let handles = [OWNER, parent];
    let code = |r: Result<Reply, ResponseCode>| r.map(|_| ()).map_err(|e| e.0);
    let wanted = FIRST.to_be_bytes();
    let refused = exchange(&mut device, EVICT, &handles, &[], &wanted);
    assert_eq!(code(refused), Err(0x125));
    let refused = run(&mut device, EVICT, &handles, &[], &wanted[..3]);
    assert_eq!(code(refused), Err(0x1DA));
    let long = [&wanted[..], &[0]].concat();
    let refused = run(&mut device, EVICT, &handles, &[], &long);
    assert_eq!(code(refused), Err(0x095));
    assert_eq!(listed(&mut device, FIRST), Vec::<u32>::new());

    evict(&mut device, parent, FIRST).unwrap();
    assert_eq!(evict(&mut device, parent, FIRST), Err(0x14C));
    // A sequence command on a persistent key: it is no sequence.
    let update = CommandCode::SEQUENCE_UPDATE;
    let refused = run(&mut device, update, &[FIRST], &[], &sized(b"x"));
    assert_eq!(code(refused), Err(0x189));
}

#[test]
fn at_most_seven_objects_are_persistent_and_none_takes_a_slot() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    for n in 0..7 {
        evict(&mut device, parent, FIRST + n).unwrap();
    }
    assert_eq!(evict(&mut device, parent, FIRST + 7), Err(0x14B));
    // A handle in use is said before the lack of room.
    assert_eq!(evict(&mut device, parent, FIRST), Err(0x14C));
    assert_eq!(listed(&mut device, FIRST).len(), 7);
    evict(&mut device, FIRST, FIRST).unwrap();
    evict(&mut device, parent, FIRST + 7).unwrap();

    // With the three slots full, persistent objects are still used.
    let child = create(&mut device, FIRST + 1, &[], &template(SIGNING, &[]));
    primary(&mut device);
    primary(&mut device);
    assert_eq!(load(&mut device, FIRST + 1, &child), Err(0x902));
    assert!(read_public(&mut device, FIRST + 1).is_ok());
}

#[test]
fn a_clear_evicts_the_owners_persistent_objects() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    evict(&mut device, parent, FIRST).unwrap();
    let control = CommandCode::CLEAR_CONTROL;
    run(&mut device, control, &[PLATFORM], &[], &[1]).unwrap();
    let refused = run(&mut device, CommandCode::CLEAR, &[PLATFORM], &[], &[]);
    assert_eq!(refused.map(|_| ()).map_err(|e| e.0), Err(0x120));
    assert_eq!(listed(&mut device, FIRST), [FIRST]);
    run(&mut device, control, &[PLATFORM], &[], &[0]).unwrap();
    run(&mut device, CommandCode::CLEAR, &[PLATFORM], &[], &[]).unwrap();
    assert_eq!(listed(&mut device, FIRST), Vec::<u32>::new());
    assert_eq!(read_public(&mut device, FIRST), Err(0x18B));
}

#[test]
fn every_truncation_and_single_octet_change_of_an_evict_control_is_answered() {
    let mut device = started();
    let (parent, _) = primary(&mut device);
    let limits = FramingLimits::unbounded();
    let mut command = [0; 64];
    let n = build_command(
        &mut command,
        SessionsTag::Sessions,
        EVICT,
        &[OWNER, parent],
        &[password(&[])],
        &FIRST.to_be_bytes(),
        &limits,
    )
    .unwrap();
    for length in 0..n {
        let mut cut = command[..length].to_vec();
        if length >= 6 {
            cut[2..6].copy_from_slice(&u32::try_from(length).unwrap().to_be_bytes());
        }
        assert_ne!(device.execute(&cut)[6..10], [0; 4], "cut to {length}");
    }
    for at in 0..n {
        for flip in [1, 0x80, 0xFF] {
            let mut changed = command[..n].to_vec();
            changed[at] ^= flip;
            assert!(device.execute(&changed).len() >= 10);
        }
    }
}
