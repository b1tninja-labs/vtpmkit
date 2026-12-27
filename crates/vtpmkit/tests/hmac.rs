//! HMAC keys, `TPM2_HMAC` and HMAC sequences, with `tpmkit` building the commands and splitting the responses.
//!
//! The device makes every key's secret and never shows it, so no other implementation can recompute these HMACs here: the
//! unit tests of `keys.rs` compare them with `ring`'s. Response codes are written as their values, and templates are laid
//! out from Part 2. Nothing is a result about any other TPM.

use ring::hmac;
use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const PW: u32 = 0x4000_0009;
const LOCKOUT: u32 = 0x4000_000A;
const FIRST: u32 = 0x8000_0000;
const PERSISTENT: u32 = 0x8100_0000;

const HMAC: CommandCode = CommandCode(0x155);
const HMAC_START: CommandCode = CommandCode(0x15B);
const EVICT: CommandCode = CommandCode(0x120);

const SHA256_ID: u16 = 0x000B;
const NULL_ID: u16 = 0x0010;

const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;
/// `SIGNING` without `noDA`.
const PROTECTED: u32 = 0x0004_0072;
/// `SIGNING` without `userWithAuth`.
const POLICY_ONLY: u32 = 0x0004_0432;

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().to_vec()
}

fn sized(contents: &[u8]) -> Vec<u8> {
    let mut out = u16::try_from(contents.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(contents);
    out
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

fn name_of(public: &[u8]) -> Vec<u8> {
    [words(&[SHA256_ID]), hash(&[public])].concat()
}

fn password(auth: &[u8]) -> AuthorizationCommand<'_> {
    AuthorizationCommand {
        session_handle: PW,
        nonce: &[],
        attributes: 0,
        hmac: auth,
    }
}

fn command(
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Vec<u8> {
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = vec![0; 4096];
    let limits = FramingLimits::unbounded();
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    command.truncate(n);
    command
}

struct Reply {
    handles: Vec<u32>,
    parameters: Vec<u8>,
    /// `nonceTPM` of the first session, empty for a password.
    nonce: Vec<u8>,
}

fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Result<Reply, u32> {
    let reply = device.execute(&command(code, handles, auth, parameters));
    let returned = usize::from(
        [
            CommandCode::CREATE_PRIMARY,
            CommandCode::LOAD,
            CommandCode::START_AUTH_SESSION,
            HMAC_START,
        ]
        .contains(&code),
    );
    match parse_response(&reply, returned, &FramingLimits::unbounded()).unwrap() {
        Response::Success(s) => Ok(Reply {
            handles: s.handles.iter().collect(),
            parameters: s.parameters.to_vec(),
            nonce: s
                .authorizations
                .iter()
                .map(|a| a.nonce.to_vec())
                .next()
                .unwrap_or_default(),
        }),
        Response::Error(e) => Err(e.code.0),
    }
}

/// A command whose first handle is authorized with a password.
fn run(
    device: &mut Device,
    code: CommandCode,
    handle: u32,
    auth: &[u8],
    parameters: &[u8],
) -> Result<Reply, u32> {
    exchange(device, code, &[handle], &[password(auth)], parameters)
}

/// A command with no session.
fn open(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    parameters: &[u8],
) -> Result<Reply, u32> {
    exchange(device, code, handles, &[], parameters)
}

fn startup(device: &mut Device, kind: StartupType) {
    open(device, CommandCode::STARTUP, &[], &kind.0.to_be_bytes()).unwrap();
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR);
    device
}

/// `TPMT_PUBLIC` of a keyedHash object, `scheme` being the words of its `TPMT_KEYEDHASH_SCHEME`.
fn keyed(attributes: u32, policy: &[u8], scheme: &[u16], unique: &[u8]) -> Vec<u8> {
    let mut t = words(&[0x0008, SHA256_ID]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    t.extend(words(scheme));
    t.extend(sized(unique));
    t
}

fn template(attributes: u32) -> Vec<u8> {
    keyed(attributes, &[], &[0x0005, SHA256_ID], &[])
}

/// An ECC P-256 storage parent or signing key.
fn ecc(attributes: u32) -> Vec<u8> {
    let mut t = words(&[0x0023, SHA256_ID]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(&[]));
    if attributes == STORAGE {
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    } else {
        t.extend(words(&[0x0010, 0x0018, SHA256_ID]));
    }
    t.extend(words(&[0x0003, 0x0010, 0, 0]));
    t
}

fn creation(auth: &[u8], data: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(data)].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

/// The handle, `outPublic` and `name` of a primary.
fn create_primary(
    device: &mut Device,
    auth: &[u8],
    public: &[u8],
) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
    let p = creation(auth, &[], public);
    let reply = run(device, CommandCode::CREATE_PRIMARY, OWNER, &[], &p)?;
    let mut r = Reader::new(&reply.parameters);
    let out = take_sized(&mut r);
    let _data = take_sized(&mut r);
    let _hash = take_sized(&mut r);
    r.bytes(6).unwrap();
    let _ticket = take_sized(&mut r);
    let name = take_sized(&mut r);
    r.finish().unwrap();
    Ok((reply.handles[0], out, name))
}

fn primary(device: &mut Device, auth: &[u8], public: &[u8]) -> u32 {
    create_primary(device, auth, public).unwrap().0
}

struct Child {
    private: Vec<u8>,
    public: Vec<u8>,
}

fn create(device: &mut Device, parent: u32, auth: &[u8], public: &[u8]) -> Child {
    let p = creation(auth, &[], public);
    let reply = run(device, CommandCode::CREATE, parent, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let private = take_sized(&mut r);
    let public = take_sized(&mut r);
    Child { private, public }
}

fn load(device: &mut Device, parent: u32, child: &Child) -> Result<u32, u32> {
    let p = [sized(&child.private), sized(&child.public)].concat();
    run(device, CommandCode::LOAD, parent, &[], &p).map(|r| r.handles[0])
}

fn flush(device: &mut Device, handle: u32) {
    let p = handle.to_be_bytes();
    open(device, CommandCode::FLUSH_CONTEXT, &[], &p).unwrap();
}

/// The one sized value of a `TPM2_HMAC` response.
fn outer(parameters: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(parameters);
    let value = take_sized(&mut r);
    r.finish().unwrap();
    assert_eq!(value.len(), 32);
    value
}

fn mac_parameters(data: &[u8], alg: u16) -> Vec<u8> {
    [sized(data), words(&[alg])].concat()
}

fn mac_with(
    device: &mut Device,
    key: u32,
    auth: &[u8],
    data: &[u8],
    alg: u16,
) -> Result<Vec<u8>, u32> {
    let p = mac_parameters(data, alg);
    run(device, HMAC, key, auth, &p).map(|r| outer(&r.parameters))
}

fn mac(device: &mut Device, key: u32, data: &[u8]) -> Vec<u8> {
    mac_with(device, key, &[], data, NULL_ID).unwrap()
}

fn start(
    device: &mut Device,
    key: u32,
    key_auth: &[u8],
    auth: &[u8],
    alg: u16,
) -> Result<u32, u32> {
    let p = [sized(auth), words(&[alg])].concat();
    run(device, HMAC_START, key, key_auth, &p).map(|r| {
        assert_eq!(r.parameters, []);
        r.handles[0]
    })
}

fn update(device: &mut Device, sequence: u32, auth: &[u8], data: &[u8]) -> Result<(), u32> {
    let code = CommandCode::SEQUENCE_UPDATE;
    run(device, code, sequence, auth, &sized(data)).map(|_| ())
}

/// The result of `TPM2_SequenceComplete`, checked to come with the null ticket.
fn complete(
    device: &mut Device,
    sequence: u32,
    auth: &[u8],
    data: &[u8],
    hierarchy: u32,
) -> Result<Vec<u8>, u32> {
    let p = [sized(data), hierarchy.to_be_bytes().to_vec()].concat();
    let code = CommandCode::SEQUENCE_COMPLETE;
    let reply = run(device, code, sequence, auth, &p)?;
    let mut r = Reader::new(&reply.parameters);
    let value = take_sized(&mut r);
    assert_eq!(r.u16().unwrap(), 0x8024);
    assert_eq!(r.u32().unwrap(), NULL, "no ticket for an HMAC");
    assert_eq!(take_sized(&mut r), []);
    r.finish().unwrap();
    Ok(value)
}

#[test]
fn a_primary_hmac_key_has_the_public_area_of_its_template_and_a_unique() {
    let mut device = started();
    let asked = template(SIGNING);
    let (handle, public, name) = create_primary(&mut device, &[], &asked).unwrap();
    let head = &asked[..asked.len() - 2];
    assert_eq!(public[..head.len()], *head);
    assert_eq!(public[head.len()..head.len() + 2], [0, 32]);
    assert_eq!(public.len(), head.len() + 34);
    assert_ne!(public[head.len() + 2..], [0; 32]);
    assert_eq!(name, name_of(&public));
    let p = handle.to_be_bytes();
    let reply = open(&mut device, CommandCode::READ_PUBLIC, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    assert_eq!(take_sized(&mut r), public);
    assert_eq!(take_sized(&mut r), name);
}

#[test]
fn an_hmac_depends_on_its_key_and_its_data() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    let first = mac(&mut device, key, b"data");
    assert_eq!(mac(&mut device, key, b"data"), first);
    // Naming the key's hash is the same as naming none.
    let named = mac_with(&mut device, key, &[], b"data", SHA256_ID);
    assert_eq!(named.unwrap(), first);
    assert_ne!(mac(&mut device, key, b"datb"), first);
    assert_ne!(mac(&mut device, key, b""), first);
    // The same template is the same key, another unique another one, and so is another device.
    flush(&mut device, key);
    let again = primary(&mut device, &[], &template(SIGNING));
    assert_eq!(mac(&mut device, again, b"data"), first);
    let other = keyed(SIGNING, &[], &[0x0005, SHA256_ID], b"other");
    let other = primary(&mut device, &[], &other);
    assert_ne!(mac(&mut device, other, b"data"), first);
    let mut second = started();
    let elsewhere = primary(&mut second, &[], &template(SIGNING));
    assert_ne!(mac(&mut second, elsewhere, b"data"), first);
}

#[test]
fn a_created_hmac_key_loads_under_its_parent_and_keeps_its_secret() {
    let mut device = started();
    let parent = primary(&mut device, &[], &ecc(STORAGE));
    let child = create(&mut device, parent, b"secret", &template(SIGNING));
    let other = create(&mut device, parent, b"secret", &template(SIGNING));
    assert_ne!(child.public, other.public);
    let key = load(&mut device, parent, &child).unwrap();
    let first = mac_with(&mut device, key, b"secret", b"data", NULL_ID).unwrap();
    assert_eq!(
        mac_with(&mut device, key, b"wrong", b"data", NULL_ID),
        Err(0x9A2)
    );
    flush(&mut device, key);
    let key = load(&mut device, parent, &child).unwrap();
    let again = mac_with(&mut device, key, b"secret", b"data", NULL_ID).unwrap();
    assert_eq!(again, first);
    flush(&mut device, key);
    let key = load(&mut device, parent, &other).unwrap();
    let another = mac_with(&mut device, key, b"secret", b"data", NULL_ID).unwrap();
    assert_ne!(another, first);
    flush(&mut device, key);
    // The private area is bound to the public one.
    let mixed = Child {
        private: child.private.clone(),
        public: other.public.clone(),
    };
    assert_eq!(load(&mut device, parent, &mixed), Err(0x1DF));
    let mut altered = child.private.clone();
    *altered.last_mut().unwrap() ^= 1;
    let altered = Child {
        private: altered,
        public: child.public,
    };
    assert_eq!(load(&mut device, parent, &altered), Err(0x1DF));
}

#[test]
fn a_sequence_gives_the_hmac_of_all_its_data_and_no_ticket() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    let whole = mac(&mut device, key, b"one two three");
    for hierarchy in [OWNER, NULL] {
        for alg in [NULL_ID, SHA256_ID] {
            let sequence = start(&mut device, key, &[], b"pw", alg).unwrap();
            assert_eq!(update(&mut device, sequence, b"no", b"x"), Err(0x9A2));
            update(&mut device, sequence, b"pw", b"one ").unwrap();
            update(&mut device, sequence, b"pw", b"two ").unwrap();
            let value = complete(&mut device, sequence, b"pw", b"three", hierarchy);
            assert_eq!(value.unwrap(), whole);
            // Completion flushed it.
            assert_eq!(update(&mut device, sequence, b"pw", b"x"), Err(0x910));
        }
    }
    // Data that would be unsafe to sign makes no difference.
    let generated = [0xFF, 0x54, 0x43, 0x47, 1];
    let sequence = start(&mut device, key, &[], &[], NULL_ID).unwrap();
    let value = complete(&mut device, sequence, &[], &generated, OWNER).unwrap();
    assert_eq!(value, mac(&mut device, key, &generated));
}

#[test]
fn a_sequence_outlives_its_key_and_takes_a_slot() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    let whole = mac(&mut device, key, b"data");
    let sequence = start(&mut device, key, &[], &[], NULL_ID).unwrap();
    flush(&mut device, key);
    let value = complete(&mut device, sequence, &[], b"data", NULL);
    assert_eq!(value.unwrap(), whole);

    let key = primary(&mut device, &[], &template(SIGNING));
    start(&mut device, key, &[], &[], NULL_ID).unwrap();
    start(&mut device, key, &[], &[], NULL_ID).unwrap();
    assert_eq!(start(&mut device, key, &[], &[], NULL_ID), Err(0x902));
}

#[test]
fn only_the_keys_hash_is_taken() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    // SHA-384 is a hash, but not the key's; 0x0004 is SHA-1, which the device does not have.
    for (alg, code) in [(0x000C, 0x2C4), (0x0004, 0x2C3), (0x0005, 0x2C3)] {
        assert_eq!(mac_with(&mut device, key, &[], b"d", alg), Err(code));
        assert_eq!(start(&mut device, key, &[], &[], alg), Err(code));
    }
    let p = mac_parameters(&[0; 1025], NULL_ID);
    assert_eq!(run(&mut device, HMAC, key, &[], &p).err(), Some(0x1D5));
    mac(&mut device, key, &[0; 1024]);
    let long = [sized(&[1; 49]), words(&[NULL_ID])].concat();
    assert_eq!(
        run(&mut device, HMAC_START, key, &[], &long).err(),
        Some(0x1D5)
    );
    let mut extra = mac_parameters(b"d", NULL_ID);
    extra.push(0);
    assert_eq!(run(&mut device, HMAC, key, &[], &extra).err(), Some(0x095));
    // Nothing that was refused took a slot.
    start(&mut device, key, &[], &[], NULL_ID).unwrap();
    start(&mut device, key, &[], &[], NULL_ID).unwrap();
}

#[test]
fn each_command_takes_only_its_own_kind_of_key() {
    let mut device = started();
    let storage = primary(&mut device, &[], &ecc(STORAGE));
    let signer = primary(&mut device, &[], &ecc(SIGNING));
    for handle in [storage, signer] {
        assert_eq!(
            mac_with(&mut device, handle, &[], b"d", NULL_ID),
            Err(0x18A)
        );
        assert_eq!(start(&mut device, handle, &[], &[], NULL_ID), Err(0x18A));
    }
    flush(&mut device, storage);
    flush(&mut device, signer);
    let key = primary(&mut device, &[], &template(SIGNING));
    let sequence = start(&mut device, key, &[], &[], NULL_ID).unwrap();
    assert_eq!(
        mac_with(&mut device, sequence, &[], b"d", NULL_ID),
        Err(0x18A)
    );
    assert_eq!(update(&mut device, key, &[], b"d"), Err(0x189));
    // TPM2_Sign and TPM2_VerifySignature do not take an HMAC key here.
    let ticket = [words(&[0x8024]), NULL.to_be_bytes().to_vec(), sized(&[])].concat();
    let p = [sized(&[1; 32]), words(&[0x0010]), ticket].concat();
    let sign = run(&mut device, CommandCode::SIGN, key, &[], &p);
    assert_eq!(sign.err(), Some(0x19C));
    let signature = [
        words(&[0x0018, SHA256_ID]),
        sized(&[1; 32]),
        sized(&[1; 32]),
    ]
    .concat();
    let p = [sized(&[1; 32]), signature].concat();
    let verify = open(&mut device, CommandCode(0x177), &[key], &p);
    assert_eq!(verify.err(), Some(0x2D2));
}

#[test]
fn only_an_hmac_key_that_only_signs_with_its_own_secret_is_made() {
    let mut device = started();
    let scheme: &[u16] = &[0x0005, SHA256_ID];
    let sign = |scheme: &[u16]| keyed(SIGNING, &[], scheme, &[]);
    let cases = [
        // No scheme, XOR, a scheme of another kind, and HMAC with SHA-384.
        (sign(&[0x0010]), 0x2D2),
        (sign(&[0x000A, SHA256_ID, 0x0022]), 0x2D2),
        (sign(&[0x0018, SHA256_ID]), 0x2C4),
        (sign(&[0x0005, 0x000C]), 0x2C3),
        // A sealed data object, a key that decrypts, one that does both, a restricted one and a derivation parent.
        (template(0x0000_0472), 0x2C2),
        (template(0x0002_0472), 0x2C2),
        (template(0x0006_0472), 0x2C2),
        (template(0x0005_0472), 0x2C2),
        (template(0x0003_0472), 0x2C2),
        // The caller as the source of the secret, and a key that could leave its TPM.
        (template(0x0004_0452), 0x2C2),
        (template(0x0004_0460), 0x2C2),
        (keyed(SIGNING, &[1; 20], scheme, &[]), 0x2D5),
        (keyed(SIGNING, &[], scheme, &[1; 33]), 0x2D5),
        ([sign(scheme), vec![0]].concat(), 0x2D5),
    ];
    for (public, code) in cases {
        let made = create_primary(&mut device, &[], &public);
        assert_eq!(made.err(), Some(code), "{public:02x?}");
    }
    let p = [1u32, FIRST, 8].map(u32::to_be_bytes).concat();
    let loaded = open(&mut device, CommandCode::GET_CAPABILITY, &[], &p).unwrap();
    assert_eq!(loaded.parameters[5..], [0; 4]);

    // The caller's own secret is refused, whatever the template says about its source.
    let p = creation(&[], b"a chosen key", &template(SIGNING));
    let made = run(&mut device, CommandCode::CREATE_PRIMARY, OWNER, &[], &p);
    assert_eq!(made.err(), Some(0x1C2));
    let parent = primary(&mut device, &[], &ecc(STORAGE));
    let made = run(&mut device, CommandCode::CREATE, parent, &[], &p);
    assert_eq!(made.err(), Some(0x1C2));
}

/// The HMAC that a ticket is, over what the ticket covers: a key of the device cannot make it (Part 2 10.7).
#[test]
fn an_hmac_key_makes_no_ticket() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    let data = b"not from the TPM";
    let p = [
        sized(data),
        words(&[SHA256_ID]),
        OWNER.to_be_bytes().to_vec(),
    ]
    .concat();
    let reply = open(&mut device, CommandCode::HASH, &[], &p).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let digest = take_sized(&mut r);
    r.bytes(6).unwrap();
    let ticket = take_sized(&mut r);
    assert_eq!(ticket.len(), 32);
    let covered = [words(&[0x8024, SHA256_ID]), digest].concat();
    assert_ne!(mac(&mut device, key, &covered), ticket);
}

#[test]
fn a_protected_hmac_key_counts_wrong_values_and_is_locked_out() {
    let mut device = started();
    let key = primary(&mut device, b"pw", &template(PROTECTED));
    let free = primary(&mut device, b"pw", &template(SIGNING));
    let sequence = start(&mut device, key, b"pw", b"seq", NULL_ID).unwrap();
    for _ in 0..3 {
        assert_eq!(start(&mut device, key, b"no", &[], NULL_ID), Err(0x98E));
    }
    assert_eq!(mac_with(&mut device, key, b"pw", b"d", NULL_ID), Err(0x921));
    assert_eq!(start(&mut device, key, b"pw", &[], NULL_ID), Err(0x921));
    // Neither a key with noDA nor a sequence is protected.
    mac_with(&mut device, free, b"pw", b"d", NULL_ID).unwrap();
    assert_eq!(update(&mut device, sequence, b"no", b"d"), Err(0x9A2));
    update(&mut device, sequence, b"seq", b"d").unwrap();
    let code = CommandCode(0x139);
    run(&mut device, code, LOCKOUT, &[], &[]).unwrap();
    mac_with(&mut device, key, b"pw", b"d", NULL_ID).unwrap();
}

fn session(device: &mut Device, kind: u8) -> (u32, Vec<u8>) {
    let mut p = sized(&[7; 16]);
    p.extend(sized(&[]));
    p.push(kind);
    p.extend(words(&[0x0010, SHA256_ID]));
    let reply = open(device, CommandCode::START_AUTH_SESSION, &[NULL, NULL], &p).unwrap();
    let nonce = take_sized(&mut Reader::new(&reply.parameters));
    (reply.handles[0], nonce)
}

#[test]
fn an_hmac_session_authorizes_both_commands_over_the_keys_name() {
    let mut device = started();
    let (key, _, name) = create_primary(&mut device, b"pw", &template(SIGNING)).unwrap();
    let expected = mac_with(&mut device, key, b"pw", b"data", NULL_ID).unwrap();
    let (handle, mut tpm) = session(&mut device, 0);
    for (code, parameters) in [
        (HMAC, mac_parameters(b"data", NULL_ID)),
        (HMAC_START, [sized(&[]), words(&[NULL_ID])].concat()),
    ] {
        let cp = hash(&[&code.0.to_be_bytes(), &name, &parameters]);
        let key_of = hmac::Key::new(hmac::HMAC_SHA256, b"pw");
        let caller = [9; 16];
        let value = hmac::sign(&key_of, &[&cp[..], &caller, &tpm, &[1]].concat());
        let auth = AuthorizationCommand {
            session_handle: handle,
            nonce: &caller,
            attributes: 1,
            hmac: value.as_ref(),
        };
        let reply = exchange(&mut device, code, &[key], &[auth], &parameters).unwrap();
        tpm = reply.nonce;
        if code == HMAC {
            assert_eq!(outer(&reply.parameters), expected);
        }
    }
}

#[test]
fn a_policy_bound_to_the_command_authorizes_a_key_that_allows_no_password() {
    let mut device = started();
    // TPM2_PolicyCommandCode(TPM_CC_HMAC).
    let policy = hash(&[&[0; 32], &0x16Cu32.to_be_bytes(), &0x155u32.to_be_bytes()]);
    let public = keyed(POLICY_ONLY, &policy, &[0x0005, SHA256_ID], &[]);
    let key = primary(&mut device, &[], &public);
    assert_eq!(mac_with(&mut device, key, &[], b"d", NULL_ID), Err(0x99D));
    let (handle, _) = session(&mut device, 1);
    let p = HMAC.0.to_be_bytes();
    open(&mut device, CommandCode(0x16C), &[handle], &p).unwrap();
    let auth = AuthorizationCommand {
        session_handle: handle,
        nonce: &[9; 16],
        attributes: 1,
        hmac: &[],
    };
    let start = [sized(&[]), words(&[NULL_ID])].concat();
    let refused = exchange(&mut device, HMAC_START, &[key], &[auth], &start);
    assert_eq!(refused.err(), Some(0x9A4));
    let p = mac_parameters(b"d", NULL_ID);
    let reply = exchange(&mut device, HMAC, &[key], &[auth], &p).unwrap();
    outer(&reply.parameters);
}

#[test]
fn a_persistent_hmac_key_outlasts_a_reset_and_goes_with_a_clear() {
    let mut device = started();
    let loaded = primary(&mut device, b"pw", &template(SIGNING));
    let before = mac_with(&mut device, loaded, b"pw", b"data", NULL_ID).unwrap();
    let p = PERSISTENT.to_be_bytes();
    exchange(&mut device, EVICT, &[OWNER, loaded], &[password(&[])], &p).unwrap();
    device.tpm_init();
    startup(&mut device, StartupType::CLEAR);
    let after = mac_with(&mut device, PERSISTENT, b"pw", b"data", NULL_ID).unwrap();
    assert_eq!(after, before);
    let sequence = start(&mut device, PERSISTENT, b"pw", &[], NULL_ID).unwrap();
    let value = complete(&mut device, sequence, &[], b"data", NULL);
    assert_eq!(value.unwrap(), before);

    let platform = 0x4000_000C;
    run(&mut device, CommandCode(0x126), platform, &[], &[]).unwrap();
    assert_eq!(
        mac_with(&mut device, PERSISTENT, b"pw", b"d", NULL_ID),
        Err(0x18B)
    );
    let renewed = primary(&mut device, b"pw", &template(SIGNING));
    let renewed = mac_with(&mut device, renewed, b"pw", b"data", NULL_ID).unwrap();
    assert_ne!(renewed, before);
}

#[test]
fn every_truncation_and_single_octet_change_of_an_hmac_command_is_answered() {
    let mut device = started();
    let key = primary(&mut device, &[], &template(SIGNING));
    let start = [sized(b"a"), words(&[NULL_ID])].concat();
    for (code, parameters) in [
        (HMAC, mac_parameters(b"data", SHA256_ID)),
        (HMAC_START, start),
    ] {
        let whole = command(code, &[key], &[password(&[])], &parameters);
        for n in 0..whole.len() {
            let mut short = whole[..n].to_vec();
            if let Some(size) = short.get_mut(2..6) {
                size.copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
            }
            let reply = device.execute(&short);
            assert_ne!(reply[6..10], [0; 4], "{n} octets of {code:?}");
        }
        for i in 0..whole.len() {
            let mut changed = whole.clone();
            changed[i] ^= 0xFF;
            assert!(device.execute(&changed).len() >= 10);
            // A start that still succeeded is flushed, to leave the slots free.
            for sequence in [FIRST + 1, FIRST + 2] {
                let p = sequence.to_be_bytes();
                let _ = open(&mut device, CommandCode::FLUSH_CONTEXT, &[], &p);
            }
        }
    }
}
