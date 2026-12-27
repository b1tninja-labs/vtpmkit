//! `TPM2_LoadExternal` of a public key and `TPM2_VerifySignature`, with `tpmkit` building the commands and `ring` making
//! the keys and signatures.
//!
//! The device verifies with another implementation of ECDSA than `ring`. Response codes are written out from Part 2 of
//! the TCG TPM 2.0 Library Rev 01.59. Nothing is a result about any other TPM.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, SessionType, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const FIRST: u32 = 0x8000_0000;

const LOAD_EXTERNAL: CommandCode = CommandCode(0x167);
const VERIFY_SIGNATURE: CommandCode = CommandCode(0x177);

/// `sign` and `userWithAuth`.
const SIGN_KEY: u32 = 0x0004_0040;

const BAD_SIGNATURE: u32 = 0x2DB;
const AUTH_UNAVAILABLE: u32 = 0x12F;

fn sized(contents: &[u8]) -> Vec<u8> {
    let n = u16::try_from(contents.len()).unwrap();
    [&n.to_be_bytes()[..], contents].concat()
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn run(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let limits = FramingLimits::unbounded();
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = [0; 1024];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 0, &limits).unwrap() {
        // With no response handle named, `parameters` is all that follows the header, or the parameters of a reply
        // with sessions.
        Response::Success(s) => Ok(s.parameters.to_vec()),
        Response::Error(e) => Err(e.code.0),
    }
}

/// A command with a response handle and a password session, or none.
fn with_handle(
    device: &mut Device,
    code: CommandCode,
    handle: u32,
    parameters: &[u8],
) -> (u32, Vec<u8>) {
    let limits = FramingLimits::unbounded();
    let auth = [password()];
    let mut command = [0; 1024];
    let tag = SessionsTag::Sessions;
    let n = build_command(
        &mut command,
        tag,
        code,
        &[handle],
        &auth,
        parameters,
        &limits,
    )
    .unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 1, &limits).unwrap() {
        Response::Success(s) => (s.handles.iter().next().unwrap(), s.parameters.to_vec()),
        Response::Error(e) => panic!("{:#x}", e.code.0),
    }
}

fn password() -> AuthorizationCommand<'static> {
    AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device);
    device
}

fn startup(device: &mut Device) {
    let clear = StartupType::CLEAR.0.to_be_bytes();
    run(device, CommandCode::STARTUP, &[], &[], &clear).unwrap();
}

/// A key of `ring`'s.
struct Signer(EcdsaKeyPair);

impl Signer {
    fn new() -> Self {
        let random = SystemRandom::new();
        let algorithm = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let document = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(algorithm, document.as_ref(), &random).unwrap())
    }

    fn x(&self) -> &[u8] {
        &self.0.public_key().as_ref()[1..33]
    }

    fn y(&self) -> &[u8] {
        &self.0.public_key().as_ref()[33..]
    }

    /// `r` and `s` over the SHA-256 of `message`.
    fn sign(&self, message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let signature = self.0.sign(&SystemRandom::new(), message).unwrap();
        let (r, s) = signature.as_ref().split_at(32);
        (r.to_vec(), s.to_vec())
    }

    fn public(&self) -> Vec<u8> {
        area(SIGN_KEY, &[], &[0x0010, 0x0010], self.x(), self.y())
    }
}

/// `TPMT_PUBLIC`; `middle` is the symmetric algorithm and the scheme.
fn area(attributes: u32, policy: &[u8], middle: &[u16], x: &[u8], y: &[u8]) -> Vec<u8> {
    [
        words(&[0x0023, 0x000B]),
        attributes.to_be_bytes().to_vec(),
        sized(policy),
        words(middle),
        words(&[0x0003, 0x0010]),
        sized(x),
        sized(y),
    ]
    .concat()
}

fn external_parameters(private: &[u8], public: &[u8], hierarchy: u32) -> Vec<u8> {
    [
        sized(private),
        sized(public),
        hierarchy.to_be_bytes().to_vec(),
    ]
    .concat()
}

fn name_of(public: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &Sha256::digest(public)].concat()
}

/// The handle of a loaded public area; the Name is checked here.
fn load(device: &mut Device, public: &[u8], hierarchy: u32) -> Result<u32, u32> {
    let parameters = external_parameters(&[], public, hierarchy);
    let reply = run(device, LOAD_EXTERNAL, &[], &[], &parameters)?;
    assert_eq!(reply[4..], sized(&name_of(public)));
    Ok(u32::from_be_bytes(reply[..4].try_into().unwrap()))
}

fn signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    [words(&[0x0018, 0x000B]), sized(r), sized(s)].concat()
}

fn verify_raw(device: &mut Device, handle: u32, parameters: &[u8]) -> Result<Vec<u8>, u32> {
    run(device, VERIFY_SIGNATURE, &[handle], &[], parameters)
}

fn verify(
    device: &mut Device,
    handle: u32,
    message: &[u8],
    (r, s): &(Vec<u8>, Vec<u8>),
) -> Result<Vec<u8>, u32> {
    let parameters = [sized(&Sha256::digest(message)), signature(r, s)].concat();
    verify_raw(device, handle, &parameters)
}

/// The hierarchy and HMAC of a `TPMT_TK_VERIFIED`.
fn ticket(reply: &[u8]) -> (u32, Vec<u8>) {
    assert_eq!(reply[..2], [0x80, 0x22], "TPM_ST_VERIFIED");
    let hierarchy = u32::from_be_bytes(reply[2..6].try_into().unwrap());
    let proof = reply[8..].to_vec();
    assert_eq!(reply[6..8], words(&[u16::try_from(proof.len()).unwrap()]));
    (hierarchy, proof)
}

fn flush(device: &mut Device, handle: u32) {
    let parameters = handle.to_be_bytes();
    let code = CommandCode::FLUSH_CONTEXT;
    run(device, code, &[], &[], &parameters).unwrap();
}

/// `TPM2_CreatePrimary` of a key of `attributes`, with `middle` as for [`area`].
fn primary(device: &mut Device, attributes: u32, middle: &[u16]) -> (u32, Vec<u8>) {
    let public = area(attributes, &[], middle, &[], &[]);
    let sensitive = [sized(&[]), sized(&[])].concat();
    let parameters = [sized(&sensitive), sized(&public), sized(&[]), vec![0; 4]].concat();
    let (handle, reply) = with_handle(device, CommandCode::CREATE_PRIMARY, OWNER, &parameters);
    let size = usize::from(u16::from_be_bytes([reply[0], reply[1]]));
    (handle, reply[2..2 + size].to_vec())
}

fn device_signing_key(device: &mut Device) -> (u32, Vec<u8>) {
    primary(device, 0x0004_0472, &[0x0010, 0x0018, 0x000B])
}

fn device_storage_key(device: &mut Device) -> u32 {
    primary(device, 0x0003_0472, &[0x0006, 128, 0x0043, 0x0010]).0
}

fn sign(
    device: &mut Device,
    handle: u32,
    digest: &[u8],
    tag: u16,
    hierarchy: u32,
    proof: &[u8],
) -> Result<Vec<u8>, u32> {
    let parameters = [
        sized(digest),
        words(&[0x0010, tag]),
        hierarchy.to_be_bytes().to_vec(),
        sized(proof),
    ]
    .concat();
    run(
        device,
        CommandCode::SIGN,
        &[handle],
        &[password()],
        &parameters,
    )
}

#[test]
fn a_signature_of_another_library_verifies_and_the_ticket_names_the_hierarchy() {
    let theirs = Signer::new();
    let made = theirs.sign(b"message");
    for hierarchy in [OWNER, PLATFORM, ENDORSEMENT] {
        let mut device = started();
        let handle = load(&mut device, &theirs.public(), hierarchy).unwrap();
        let (named, proof) = ticket(&verify(&mut device, handle, b"message", &made).unwrap());
        assert_eq!((named, proof.len()), (hierarchy, 32));
        // The same digest and key make the same ticket, whatever the signature.
        let again = theirs.sign(b"message");
        let reply = verify(&mut device, handle, b"message", &again).unwrap();
        assert_eq!(ticket(&reply).1, proof);
        // Another digest makes another.
        let other = theirs.sign(b"other");
        let reply = verify(&mut device, handle, b"other", &other).unwrap();
        assert_ne!(ticket(&reply).1, proof);
        // Another Name, for the same point, makes another.
        let renamed = area(0x0004_0000, &[], &[0x0010, 0x0010], theirs.x(), theirs.y());
        let handle = load(&mut device, &renamed, hierarchy).unwrap();
        let reply = verify(&mut device, handle, b"message", &made).unwrap();
        assert_ne!(ticket(&reply).1, proof);
    }
}

#[test]
fn a_key_in_the_null_hierarchy_gets_the_null_ticket() {
    let mut device = started();
    let theirs = Signer::new();
    let handle = load(&mut device, &theirs.public(), NULL).unwrap();
    let made = theirs.sign(b"message");
    let reply = verify(&mut device, handle, b"message", &made).unwrap();
    assert_eq!(ticket(&reply), (NULL, Vec::new()));
    assert_eq!(
        verify(&mut device, handle, b"other", &made),
        Err(BAD_SIGNATURE)
    );
}

#[test]
fn an_external_key_shows_its_name_as_its_qualified_name() {
    let mut device = started();
    let public = Signer::new().public();
    let handle = load(&mut device, &public, OWNER).unwrap();
    let reply = run(&mut device, CommandCode::READ_PUBLIC, &[handle], &[], &[]).unwrap();
    let name = sized(&name_of(&public));
    assert_eq!(reply, [sized(&public), name.clone(), name].concat());
}

#[test]
fn a_key_of_the_devices_own_verifies_what_it_signed() {
    let mut device = started();
    let (handle, _) = device_signing_key(&mut device);
    let digest = Sha256::digest(b"message");
    let reply = sign(&mut device, handle, &digest, 0x8024, NULL, &[]).unwrap();
    // TPMT_SIGNATURE goes back as it came.
    let parameters = [sized(&digest), reply].concat();
    let reply = verify_raw(&mut device, handle, &parameters).unwrap();
    assert_eq!(ticket(&reply).0, OWNER);
}

#[test]
fn only_a_genuine_signature_verifies() {
    let mut device = started();
    let theirs = Signer::new();
    let handle = load(&mut device, &theirs.public(), OWNER).unwrap();
    let (r, s) = theirs.sign(b"message");
    let other = Signer::new().sign(b"message");
    let flipped = |v: &[u8]| {
        let mut v = v.to_vec();
        v[31] ^= 1;
        v
    };
    for (r, s) in [
        other,
        (flipped(&r), s.clone()),
        (r.clone(), flipped(&s)),
        (s.clone(), r.clone()),
        (vec![0; 32], s.clone()),
        (r.clone(), vec![0; 32]),
        (vec![0xFF; 32], s.clone()),
        (r.clone(), vec![0xFF; 32]),
        (Vec::new(), s.clone()),
    ] {
        let got = verify(&mut device, handle, b"message", &(r, s));
        assert_eq!(got, Err(BAD_SIGNATURE));
    }
}

#[test]
fn a_scalar_may_leave_out_its_leading_zeros() {
    let mut device = started();
    let theirs = Signer::new();
    let handle = load(&mut device, &theirs.public(), NULL).unwrap();
    // About one signature in 256 has an r that starts with a zero octet.
    let (r, s) = (0..100_000)
        .map(|_| theirs.sign(b"message"))
        .find(|(r, _)| r[0] == 0)
        .unwrap();
    let short = (r[1..].to_vec(), s);
    verify(&mut device, handle, b"message", &short).unwrap();
}

#[test]
fn a_signature_or_digest_of_another_shape_is_refused() {
    let mut device = started();
    let theirs = Signer::new();
    let handle = load(&mut device, &theirs.public(), OWNER).unwrap();
    let (r, s) = theirs.sign(b"message");
    let digest = sized(&Sha256::digest(b"message"));
    let good = signature(&r, &s);
    let long = [0; 33];
    for (digest, sig, code) in [
        (sized(&[0; 31]), good.clone(), 0x1D5),
        (sized(&[0; 48]), good.clone(), 0x1D5),
        (digest.clone(), words(&[0x0010]), 0x2D2),
        // RSASSA, HMAC, and ECDSA with SHA-384.
        (digest.clone(), words(&[0x0014, 0x000B]), 0x2D2),
        (digest.clone(), words(&[0x0005, 0x000B]), 0x2D2),
        (digest.clone(), words(&[0x0018, 0x000C]), 0x2D2),
        (digest.clone(), signature(&long, &s), 0x2D5),
        (digest.clone(), signature(&r, &long), 0x2D5),
        (digest.clone(), [good.clone(), vec![0]].concat(), 0x095),
    ] {
        let parameters = [digest, sig].concat();
        assert_eq!(verify_raw(&mut device, handle, &parameters), Err(code));
    }
    let whole = [digest, good].concat();
    for n in 0..whole.len() {
        let got = verify_raw(&mut device, handle, &whole[..n]);
        assert!(matches!(got, Err(0x1DA | 0x2DA)), "{n}: {got:?}");
    }
}

#[test]
fn only_a_loaded_signing_key_verifies() {
    let mut device = started();
    let storage = device_storage_key(&mut device);
    // TPM2_HashSequenceStart, empty auth, SHA-256.
    let started = run(
        &mut device,
        CommandCode(0x186),
        &[],
        &[],
        &words(&[0, 0x000B]),
    )
    .unwrap();
    let sequence = u32::from_be_bytes(started[..4].try_into().unwrap());
    let parameters = [sized(&[0; 32]), signature(&[1; 32], &[1; 32])].concat();
    for (handle, code) in [
        (storage, 0x182),
        (sequence, 0x182),
        (FIRST + 2, 0x910),
        (0x8100_0000, 0x18B),
        (NULL, 0x184),
    ] {
        let got = verify_raw(&mut device, handle, &parameters);
        assert_eq!(got, Err(code), "{handle:#x}");
    }
    let got = run(&mut device, VERIFY_SIGNATURE, &[], &[], &[]);
    assert_eq!(got, Err(0x19A));
    // A session may decrypt the digest, which a password does not.
    let got = run(
        &mut device,
        VERIFY_SIGNATURE,
        &[storage],
        &[password()],
        &parameters,
    );
    assert_eq!(got, Err(0x98B));
}

#[test]
fn a_private_part_is_refused() {
    let mut device = started();
    let public = Signer::new().public();
    // TPM_RC_HIERARCHY outside the null hierarchy; TPM_RC_SIZE of inPrivate within it.
    for (hierarchy, code) in [
        (OWNER, 0x3C5),
        (PLATFORM, 0x3C5),
        (ENDORSEMENT, 0x3C5),
        (NULL, 0x1D5),
    ] {
        let parameters = external_parameters(&[0; 40], &public, hierarchy);
        let got = run(&mut device, LOAD_EXTERNAL, &[], &[], &parameters);
        assert_eq!(got, Err(code), "{hierarchy:#x}");
    }
}

#[test]
fn only_a_public_p256_signing_key_is_taken() {
    let mut device = started();
    let theirs = Signer::new();
    let (x, y) = (theirs.x(), theirs.y());
    let none: &[u16] = &[0x0010, 0x0010];
    let ecdsa: &[u16] = &[0x0010, 0x0018, 0x000B];
    let shaped = |attributes, middle| area(attributes, &[], middle, x, y);

    // Restricted with a scheme, a policy, x509sign, and a key that could be fixed to a TPM.
    for public in [
        shaped(SIGN_KEY, ecdsa),
        shaped(0x0005_0000, ecdsa),
        shaped(0x000C_0000, none),
        shaped(0x0004_0C92, none),
        area(SIGN_KEY, &[7; 32], none, x, y),
    ] {
        let handle = load(&mut device, &public, OWNER).unwrap();
        flush(&mut device, handle);
    }

    let mut off_curve = y.to_vec();
    off_curve[31] ^= 1;
    let changed = |at: usize, value: u8| {
        let mut public = theirs.public();
        public[at] = value;
        public
    };
    let trailing = [theirs.public(), vec![0]].concat();
    for (public, code) in [
        (changed(1, 0x01), 0x2CA),
        (changed(3, 0x0C), 0x2C3),
        (changed(3, 0x10), 0x2C3),
        (shaped(SIGN_KEY | 1, none), 0x2E1),
        (shaped(SIGN_KEY | 1 << 8, none), 0x2E1),
        (shaped(SIGN_KEY | 1 << 20, none), 0x2E1),
        (area(SIGN_KEY, &[7; 31], none, x, y), 0x2D5),
        (shaped(SIGN_KEY, &[0x0006, 0x0010]), 0x2D6),
        (shaped(SIGN_KEY, &[0x0010, 0x0014]), 0x2D2),
        (shaped(SIGN_KEY, &[0x0010, 0x0018, 0x000C]), 0x2C3),
        // The curve, then the KDF.
        (changed(15, 0x04), 0x2E6),
        (changed(17, 0x20), 0x2CC),
        (trailing, 0x2D5),
        // No sign, decrypt too, decrypt only.
        (shaped(0x0000_0040, none), 0x2C2),
        (shaped(0x0006_0040, none), 0x2C2),
        (shaped(0x0002_0040, none), 0x2C2),
        (shaped(0x0005_0040, none), 0x2D2),
        (area(SIGN_KEY, &[], none, &x[1..], y), 0x2DC),
        (area(SIGN_KEY, &[], none, x, &y[1..]), 0x2DC),
        (area(SIGN_KEY, &[], none, x, &off_curve), 0x2E7),
        (area(SIGN_KEY, &[], none, &[0; 32], &[0; 32]), 0x2E7),
    ] {
        let got = load(&mut device, &public, OWNER);
        assert_eq!(got, Err(code), "{public:02x?}");
    }
    // Not a hierarchy, then octets left over.
    assert_eq!(load(&mut device, &theirs.public(), 0x4000_000A), Err(0x3C4));
    let mut parameters = external_parameters(&[], &theirs.public(), OWNER);
    parameters.push(0);
    let got = run(&mut device, LOAD_EXTERNAL, &[], &[], &parameters);
    assert_eq!(got, Err(0x095));
    parameters.pop();
    for n in 0..parameters.len() {
        let got = run(&mut device, LOAD_EXTERNAL, &[], &[], &parameters[..n]);
        assert!(got.is_err(), "{n}");
    }
    // Nothing that was refused took a slot.
    for _ in 0..3 {
        load(&mut device, &theirs.public(), OWNER).unwrap();
    }
    assert_eq!(load(&mut device, &theirs.public(), OWNER), Err(0x902));
}

#[test]
fn an_external_key_authorizes_nothing_and_signs_nothing() {
    let mut device = started();
    let theirs = Signer::new();
    // The authPolicy of a new policy session, which would satisfy it if a policy could.
    let public = area(
        SIGN_KEY,
        &[0; 32],
        &[0x0010, 0x0010],
        theirs.x(),
        theirs.y(),
    );
    let handle = load(&mut device, &public, NULL).unwrap();
    let got = sign(&mut device, handle, &[0; 32], 0x8024, NULL, &[]);
    assert_eq!(got, Err(AUTH_UNAVAILABLE));
    // Nor is it a parent.
    for code in [CommandCode::CREATE, CommandCode::LOAD] {
        let got = run(&mut device, code, &[handle], &[password()], &[]);
        assert_eq!(got, Err(AUTH_UNAVAILABLE));
    }
    // TPM2_StartAuthSession: no key, no bind, a 16-octet nonce, no salt, a policy session, no symmetric, SHA-256.
    let parameters = [
        sized(&[1; 16]),
        sized(&[]),
        vec![SessionType::POLICY.0],
        words(&[0x0010, 0x000B]),
    ]
    .concat();
    let code = CommandCode::START_AUTH_SESSION;
    let reply = run(&mut device, code, &[NULL, NULL], &[], &parameters).unwrap();
    let session = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let auth = AuthorizationCommand {
        session_handle: session,
        nonce: &[1; 16],
        attributes: 1,
        hmac: &[],
    };
    let parameters = [
        sized(&[0; 32]),
        words(&[0x0018, 0x000B, 0x8024]),
        NULL.to_be_bytes().to_vec(),
        sized(&[]),
    ]
    .concat();
    let got = run(
        &mut device,
        CommandCode::SIGN,
        &[handle],
        &[auth],
        &parameters,
    );
    assert_eq!(got, Err(AUTH_UNAVAILABLE));
}

#[test]
fn a_verified_ticket_is_no_hash_check_ticket() {
    let mut device = started();
    let (key, _) = device_signing_key(&mut device);
    let digest = Sha256::digest(b"message");
    let theirs = Signer::new();
    let external = load(&mut device, &theirs.public(), OWNER).unwrap();
    let made = theirs.sign(b"message");
    let reply = verify(&mut device, external, b"message", &made).unwrap();
    let (hierarchy, proof) = ticket(&reply);
    // As it is, and with its tag rewritten.
    for tag in [0x8022, 0x8024] {
        let got = sign(&mut device, key, &digest, tag, hierarchy, &proof);
        assert_eq!(got, Err(0x3E0), "{tag:#x}");
    }
}

#[test]
fn clear_takes_the_owners_and_endorsements_keys_and_startup_takes_all() {
    let theirs = Signer::new();
    for (hierarchy, stays) in [
        (OWNER, false),
        (ENDORSEMENT, false),
        (PLATFORM, true),
        (NULL, true),
    ] {
        let mut device = started();
        let handle = load(&mut device, &theirs.public(), hierarchy).unwrap();
        let made = theirs.sign(b"message");
        let before = verify(&mut device, handle, b"message", &made).unwrap();
        run(
            &mut device,
            CommandCode::CLEAR,
            &[PLATFORM],
            &[password()],
            &[],
        )
        .unwrap();
        let after = verify(&mut device, handle, b"message", &made);
        if stays {
            // The platform proof is not changed.
            assert_eq!(after, Ok(before));
        } else {
            assert_eq!(after, Err(0x910));
        }
        device.tpm_init();
        startup(&mut device);
        assert_eq!(verify(&mut device, handle, b"message", &made), Err(0x910));
    }
}

#[test]
fn a_key_with_only_its_public_part_is_not_made_persistent() {
    let mut device = started();
    let external = load(&mut device, &Signer::new().public(), OWNER).unwrap();
    let persistent = 0x8100_0000_u32.to_be_bytes();
    let got = run(
        &mut device,
        CommandCode(0x120),
        &[OWNER, external],
        &[password()],
        &persistent,
    );
    assert_eq!(got, Err(0x282));
}

#[test]
fn an_external_key_is_refused_as_a_second_handle_too() {
    let mut device = started();
    let external = load(&mut device, &Signer::new().public(), OWNER).unwrap();
    // TPM2_EventSequenceComplete on the null PCR, with the key where the sequence goes.
    let got = run(
        &mut device,
        CommandCode(0x185),
        &[NULL, external],
        &[password(), password()],
        &sized(&[]),
    );
    assert_eq!(got, Err(AUTH_UNAVAILABLE));
}
