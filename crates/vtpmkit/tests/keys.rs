//! ROADMAP rung 5: keys, with `tpmkit` building the commands and `ring` verifying the signatures.
//!
//! `ring` is another implementation of ECDSA than the one the device signs with. Templates and the other structures are
//! laid out here from Part 2; the HMAC is computed from FIPS 198-1's definition. Nothing is a result about any other TPM.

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

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// `TPMT_PUBLIC` for an ECC P-256 key with SHA-256 names; `unique_x` is the template's choice.
fn template(attributes: u32, unique_x: &[u8]) -> Vec<u8> {
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(words(&[0]));
    if attributes == STORAGE {
        // AES, 128, CFB; no scheme.
        t.extend(words(&[0x0006, 128, 0x0043, 0x0010]));
    } else {
        // No symmetric; ECDSA with SHA-256.
        t.extend(words(&[0x0010, 0x0018, 0x000B]));
    }
    t.extend(words(&[0x0003, 0x0010]));
    t.extend(sized(unique_x));
    t.extend(sized(&[]));
    t
}

/// The parameters of `TPM2_Create` and `TPM2_CreatePrimary`.
fn creation(auth: &[u8], public: &[u8], outside: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(&[])].concat();
    [sized(&sensitive), sized(public), sized(outside), vec![0; 4]].concat()
}

fn exchange(
    device: &mut Device,
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    response_handles: usize,
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 1024];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok((s.handles.iter().collect(), s.parameters.to_vec())),
        Response::Error(e) => Err(e.code),
    }
}

/// A command authorized with a password.
fn with_password(
    device: &mut Device,
    code: CommandCode,
    handle: u32,
    password: &[u8],
    parameters: &[u8],
    response_handles: usize,
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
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
        &[handle],
        &[auth],
        parameters,
        response_handles,
    )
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
        0,
    )
    .unwrap();
    device
}

fn flush(device: &mut Device, handle: u32) -> Result<(), ResponseCode> {
    let code = CommandCode::FLUSH_CONTEXT;
    let parameters = handle.to_be_bytes();
    exchange(
        device,
        SessionsTag::NoSessions,
        code,
        &[],
        &[],
        &parameters,
        0,
    )
    .map(|_| ())
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

/// What `TPM2_Create` or `TPM2_CreatePrimary` returned.
struct Created {
    private: Vec<u8>,
    public: Vec<u8>,
    data: Vec<u8>,
    name: Vec<u8>,
}

fn name_of(public: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &hash(&[public])].concat()
}

/// The fields after any private part, checked against one another.
fn read_creation(r: &mut Reader<'_>, private: Vec<u8>) -> Created {
    let public = take_sized(r);
    let data = take_sized(r);
    assert_eq!(take_sized(r), hash(&[&data]), "creationHash");
    assert_eq!(r.u16().unwrap(), 0x8021, "TPM_ST_CREATION");
    assert_eq!(r.u32().unwrap(), OWNER);
    assert_eq!(take_sized(r).len(), 32);
    let name = name_of(&public);
    Created {
        private,
        public,
        data,
        name,
    }
}

fn primary(device: &mut Device, unique: &[u8]) -> (u32, Created) {
    let parameters = creation(&[], &template(STORAGE, unique), b"seen");
    let code = CommandCode::CREATE_PRIMARY;
    let (handles, reply) = with_password(device, code, OWNER, &[], &parameters, 1).unwrap();
    let mut r = Reader::new(&reply);
    let created = read_creation(&mut r, Vec::new());
    assert_eq!(take_sized(&mut r), created.name);
    r.finish().unwrap();
    (handles[0], created)
}

fn create(device: &mut Device, parent: u32, auth: &[u8]) -> Created {
    let parameters = creation(auth, &template(SIGNING, &[]), &[]);
    let (_, reply) =
        with_password(device, CommandCode::CREATE, parent, &[], &parameters, 0).unwrap();
    let mut r = Reader::new(&reply);
    let private = take_sized(&mut r);
    let created = read_creation(&mut r, private);
    r.finish().unwrap();
    created
}

fn load(
    device: &mut Device,
    parent: u32,
    private: &[u8],
    public: &[u8],
) -> Result<(u32, Vec<u8>), ResponseCode> {
    let parameters = [sized(private), sized(public)].concat();
    let (handles, reply) = with_password(device, CommandCode::LOAD, parent, &[], &parameters, 1)?;
    let mut r = Reader::new(&reply);
    let name = take_sized(&mut r);
    r.finish().unwrap();
    Ok((handles[0], name))
}

/// A primary, and a signing key created and loaded under it.
fn signing_key(device: &mut Device, auth: &[u8]) -> (u32, Created) {
    let (parent, _) = primary(device, &[]);
    let child = create(device, parent, auth);
    let (handle, name) = load(device, parent, &child.private, &child.public).unwrap();
    assert_eq!(name, child.name);
    (handle, child)
}

/// `digest`, the key's own scheme, and the null ticket.
fn sign_parameters(digest: &[u8]) -> Vec<u8> {
    let mut p = sized(digest);
    p.extend(words(&[0x0010, 0x8024]));
    p.extend_from_slice(&PermanentHandle::NULL.0.to_be_bytes());
    p.extend(sized(&[]));
    p
}

/// `r` and `s` out of a `TPMT_SIGNATURE`.
fn signature(reply: &[u8]) -> Vec<u8> {
    let mut r = Reader::new(reply);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x0018, 0x000B));
    let (first, second) = (take_sized(&mut r), take_sized(&mut r));
    r.finish().unwrap();
    assert_eq!((first.len(), second.len()), (32, 32));
    [first, second].concat()
}

fn verifies(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    // The point is the two sized buffers that end a TPMT_PUBLIC.
    let at = public.len() - 68;
    let point = [&[4][..], &public[at + 2..at + 34], &public[at + 36..]].concat();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(message, signature)
        .is_ok()
}

fn name(code: ResponseCode) -> String {
    code.base_name().unwrap().to_owned()
}

#[test]
fn a_created_and_loaded_key_signs_and_an_independent_library_verifies() {
    let mut device = started();
    let (handle, key) = signing_key(&mut device, &[]);
    let message = b"signed by a virtual device";
    let parameters = sign_parameters(&hash(&[message]));
    let (_, reply) =
        with_password(&mut device, CommandCode::SIGN, handle, &[], &parameters, 0).unwrap();
    let signed = signature(&reply);
    assert!(verifies(&key.public, message, &signed));
    assert!(!verifies(&key.public, b"something else", &signed));
}

#[test]
fn a_primary_key_comes_from_the_seed_and_the_template() {
    let mut device = started();
    let (first, a) = primary(&mut device, &[]);
    assert_eq!(first, PRIMARY);
    let (_, again) = primary(&mut device, &[]);
    assert_eq!(a.public, again.public);
    flush(&mut device, PRIMARY).unwrap();
    let (_, other) = primary(&mut device, b"different");
    assert_ne!(a.public, other.public);
    let (_, elsewhere) = primary(&mut started(), &[]);
    assert_ne!(
        a.public, elsewhere.public,
        "another device has another seed"
    );
}

#[test]
fn creation_data_names_the_parent_and_its_qualified_name() {
    let mut device = started();
    let (parent, top) = primary(&mut device, &[]);
    let owner = OWNER.to_be_bytes();
    let expected = [
        &[0, 0, 0, 0, 0, 0, 1, 0, 0x10][..],
        &sized(&owner),
        &sized(&owner),
        &sized(b"seen"),
    ]
    .concat();
    assert_eq!(top.data, expected);

    let child = create(&mut device, parent, &[]);
    let qualified = [&[0, 0x0B][..], &hash(&[&owner, &top.name])].concat();
    let expected = [
        &[0, 0, 0, 0, 0, 0, 1, 0, 0x0B][..],
        &sized(&top.name),
        &sized(&qualified),
        &sized(&[]),
    ]
    .concat();
    assert_eq!(child.data, expected);
}

#[test]
fn a_private_area_loads_only_unaltered_with_its_public_area_and_parent() {
    let mut device = started();
    let (parent, _) = primary(&mut device, &[]);
    let (other_parent, _) = primary(&mut device, b"other");
    let child = create(&mut device, parent, b"secret");
    let second = create(&mut device, parent, &[]);
    assert_ne!(child.public, second.public);
    assert!(
        !child.private.windows(6).any(|w| w == b"secret"),
        "the authValue is encrypted"
    );

    for at in [2, 40, child.private.len() - 1] {
        let mut altered = child.private.clone();
        altered[at] ^= 1;
        let code = load(&mut device, parent, &altered, &child.public).unwrap_err();
        assert_eq!(name(code), "TPM_RC_INTEGRITY", "octet {at}");
    }
    let code = load(&mut device, parent, &child.private, &second.public).unwrap_err();
    assert_eq!(name(code), "TPM_RC_INTEGRITY");
    let code = load(&mut device, other_parent, &child.private, &child.public).unwrap_err();
    assert_eq!(name(code), "TPM_RC_INTEGRITY");
    assert!(load(&mut device, parent, &child.private, &child.public).is_ok());
}

/// Signs with a fresh HMAC session, computing the HMAC under `key`, or sending none.
fn sign_in_a_session(
    device: &mut Device,
    handle: u32,
    key_name: &[u8],
    key: Option<&[u8]>,
) -> Result<Vec<u8>, ResponseCode> {
    let null = PermanentHandle::NULL.0;
    let mut start = sized(&[7; 32]);
    start.extend(words(&[0]));
    start.push(SessionType::HMAC.0);
    start.extend(words(&[0x0010, 0x000B]));
    let code = CommandCode::START_AUTH_SESSION;
    let (handles, reply) = exchange(
        device,
        SessionsTag::NoSessions,
        code,
        &[null, null],
        &[],
        &start,
        1,
    )
    .unwrap();
    let session = handles[0];
    let nonce_tpm = take_sized(&mut Reader::new(&reply));

    let parameters = sign_parameters(&[5; 32]);
    let cp = hash(&[&CommandCode::SIGN.0.to_be_bytes(), key_name, &parameters]);
    let mac = key.map(|k| hmac(k, &[&cp, &[9; 16], &nonce_tpm, &[0]]));
    let auth = AuthorizationCommand {
        session_handle: session,
        nonce: &[9; 16],
        attributes: 0,
        hmac: mac.as_ref().map_or(&[], |m| m),
    };
    let tag = SessionsTag::Sessions;
    let out = exchange(
        device,
        tag,
        CommandCode::SIGN,
        &[handle],
        &[auth],
        &parameters,
        0,
    );
    if out.is_err() {
        flush(device, session).unwrap();
    }
    out.map(|(_, reply)| reply)
}

#[test]
fn a_key_with_a_password_needs_it() {
    let mut device = started();
    // Trailing zeros are not part of it.
    let (handle, key) = signing_key(&mut device, b"correct horse\0\0");
    let parameters = sign_parameters(&[5; 32]);
    for wrong in [&b""[..], b"correct", b"correct horsf"] {
        let code = with_password(
            &mut device,
            CommandCode::SIGN,
            handle,
            wrong,
            &parameters,
            0,
        )
        .unwrap_err();
        assert_eq!(name(code), "TPM_RC_BAD_AUTH");
    }
    assert!(
        with_password(
            &mut device,
            CommandCode::SIGN,
            handle,
            b"correct horse",
            &parameters,
            0
        )
        .is_ok()
    );

    for wrong in [None, Some(&b""[..]), Some(b"correct")] {
        let code = sign_in_a_session(&mut device, handle, &key.name, wrong).unwrap_err();
        assert_eq!(name(code), "TPM_RC_BAD_AUTH", "{wrong:?}");
    }
    assert!(sign_in_a_session(&mut device, handle, &key.name, Some(b"correct horse")).is_ok());
}

#[test]
fn only_the_two_shapes_of_key_are_taken() {
    let mut device = started();
    let code = CommandCode::CREATE_PRIMARY;
    let good = template(SIGNING, &[]);
    let edit = |at: usize, octet: u8| {
        let mut t = good.clone();
        t[at] = octet;
        t
    };
    for (public, expected) in [
        (edit(1, 0x01), "TPM_RC_TYPE"),
        (edit(3, 0x0C), "TPM_RC_HASH"),
        // fixedTPM cleared.
        (edit(7, 0x70), "TPM_RC_ATTRIBUTES"),
        (template(SIGNING | 0x0001_0000, &[]), "TPM_RC_ATTRIBUTES"),
        (edit(17, 0x04), "TPM_RC_CURVE"),
        (edit(19, 0x20), "TPM_RC_KDF"),
    ] {
        let parameters = creation(&[], &public, &[]);
        let refused = with_password(&mut device, code, OWNER, &[], &parameters, 1).unwrap_err();
        assert_eq!(name(refused), expected);
    }
    // Only the owner hierarchy, and its password is empty.
    let parameters = creation(&[], &good, &[]);
    let platform = with_password(&mut device, code, 0x4000_000C, &[], &parameters, 1).unwrap_err();
    assert_eq!(name(platform), "TPM_RC_VALUE");
    // There is no endorsement hierarchy, so no endorsement key to take for a vendor's.
    let endorsement =
        with_password(&mut device, code, 0x4000_000B, &[], &parameters, 1).unwrap_err();
    assert_eq!(name(endorsement), "TPM_RC_VALUE");
    let wrong = with_password(&mut device, code, OWNER, b"x", &parameters, 1).unwrap_err();
    assert_eq!(name(wrong), "TPM_RC_BAD_AUTH");
}

#[test]
fn keys_are_used_only_for_what_they_are() {
    let mut device = started();
    let (handle, key) = signing_key(&mut device, &[]);
    let parameters = sign_parameters(&[5; 32]);
    let code =
        with_password(&mut device, CommandCode::SIGN, PRIMARY, &[], &parameters, 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_KEY");
    let child = creation(&[], &template(SIGNING, &[]), &[]);
    let code = with_password(&mut device, CommandCode::CREATE, handle, &[], &child, 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_TYPE");
    let code = load(&mut device, handle, &key.private, &key.public).unwrap_err();
    assert_eq!(name(code), "TPM_RC_TYPE");
    let short = sign_parameters(&[5; 20]);
    let code = with_password(&mut device, CommandCode::SIGN, handle, &[], &short, 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SIZE");
    let mut ticket = parameters.clone();
    // The ticket's hierarchy, now a value that is none.
    ticket[39] = 0x01;
    let code = with_password(&mut device, CommandCode::SIGN, handle, &[], &ticket, 0).unwrap_err();
    assert_eq!(name(code), "TPM_RC_VALUE");
}

#[test]
fn three_objects_load_and_flush_frees_one() {
    let mut device = started();
    let (handle, _) = signing_key(&mut device, &[]);
    primary(&mut device, &[]);
    let parameters = creation(&[], &template(STORAGE, &[]), &[]);
    let code = CommandCode::CREATE_PRIMARY;
    let full = with_password(&mut device, code, OWNER, &[], &parameters, 1).unwrap_err();
    assert_eq!(name(full), "TPM_RC_OBJECT_MEMORY");
    flush(&mut device, handle).unwrap();
    assert_eq!(
        name(flush(&mut device, handle).unwrap_err()),
        "TPM_RC_HANDLE"
    );
    let sign = sign_parameters(&[5; 32]);
    let gone = with_password(&mut device, CommandCode::SIGN, handle, &[], &sign, 0).unwrap_err();
    assert_eq!(gone, ResponseCode::REFERENCE_H0);
    assert_eq!(primary(&mut device, &[]).0, handle);
}

#[test]
fn every_truncation_and_single_octet_change_of_a_key_command_is_answered() {
    let limits = FramingLimits::unbounded();
    let mut device = started();
    let (parent, _) = primary(&mut device, &[]);
    let child = create(&mut device, parent, &[]);
    let signer = load(&mut device, parent, &child.private, &child.public).unwrap();
    let password = AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    for (code, handle, parameters) in [
        (
            CommandCode::CREATE,
            parent,
            creation(&[], &template(SIGNING, &[]), &[]),
        ),
        (
            CommandCode::LOAD,
            parent,
            [sized(&child.private), sized(&child.public)].concat(),
        ),
        (CommandCode::SIGN, signer.0, sign_parameters(&[5; 32])),
    ] {
        let mut command = [0; 1024];
        let tag = SessionsTag::Sessions;
        let n = build_command(
            &mut command,
            tag,
            code,
            &[handle],
            &[password],
            &parameters,
            &limits,
        )
        .unwrap();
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
                // Keep a slot free, so that a load goes on doing its whole work.
                let _ = flush(&mut device, PRIMARY + 2);
            }
        }
    }
}

#[test]
fn printing_a_device_shows_no_secret() {
    let mut device = started();
    signing_key(&mut device, b"correct horse");
    let shown = format!("{device:?}");
    assert!(shown.contains("loaded: 2"), "{shown}");
    // How a byte vector prints, for the start of the password.
    assert!(!shown.contains("99, 111, 114"), "{shown}");
    for word in ["seed", "proof", "auth"] {
        assert!(!shown.contains(word), "{shown}");
    }
}

#[test]
fn the_length_of_a_password_does_not_show_in_the_private_area() {
    let mut device = started();
    let (parent, _) = primary(&mut device, &[]);
    let lengths: Vec<_> = [&b""[..], b"abc", &[7; 32]]
        .iter()
        .map(|auth| create(&mut device, parent, auth).private.len())
        .collect();
    assert_eq!(lengths, [lengths[0]; 3]);
}

#[test]
fn a_persistent_handle_names_nothing_here() {
    let mut device = started();
    let parameters = sign_parameters(&[5; 32]);
    let code = CommandCode::SIGN;
    let refused = with_password(&mut device, code, 0x8100_0000, &[], &parameters, 0).unwrap_err();
    assert_eq!(refused.0, 0x18B);
}

/// `TPM2_ReadPublic`: no sessions, one handle. `trailing` is what follows the handle.
fn read_public(device: &mut Device, handle: u32, trailing: &[u8]) -> Result<Vec<u8>, ResponseCode> {
    exchange(
        device,
        SessionsTag::NoSessions,
        CommandCode::READ_PUBLIC,
        &[handle],
        &[],
        trailing,
        0,
    )
    .map(|(_, reply)| reply)
}

/// `outPublic`, `name` and `qualifiedName`.
fn public_area(reply: &[u8]) -> [Vec<u8>; 3] {
    let mut r = Reader::new(reply);
    let parts = [(); 3].map(|()| take_sized(&mut r));
    r.finish().unwrap();
    parts
}

fn qualified(parent: &[u8], name: &[u8]) -> Vec<u8> {
    [&[0, 0x0B][..], &hash(&[parent, name])].concat()
}

#[test]
fn a_loaded_object_shows_its_public_area_and_names_without_authorization() {
    let mut device = started();
    let (parent, top) = primary(&mut device, &[]);
    let top_qualified = qualified(&OWNER.to_be_bytes(), &top.name);
    let reply = read_public(&mut device, parent, &[]).unwrap();
    assert_eq!(
        public_area(&reply),
        [top.public, top.name, top_qualified.clone()]
    );

    // A key with a password shows the same without it.
    let child = create(&mut device, parent, b"secret");
    let (handle, _) = load(&mut device, parent, &child.private, &child.public).unwrap();
    let reply = read_public(&mut device, handle, &[]).unwrap();
    let expected = qualified(&top_qualified, &child.name);
    assert_eq!(public_area(&reply), [child.public, child.name, expected]);
}

#[test]
fn only_a_loaded_object_has_a_public_area_to_read() {
    let mut device = started();
    let (handle, _) = primary(&mut device, &[]);
    for (wrong, expected) in [
        (OWNER, 0x184),
        (PermanentHandle::NULL.0, 0x184),
        (0x0100_0000, 0x184),
        (0x8100_0000, 0x18B),
        (handle + 1, 0x910),
    ] {
        let code = read_public(&mut device, wrong, &[]).unwrap_err();
        assert_eq!(code, ResponseCode(expected), "{wrong:#x}");
    }
    assert_eq!(
        read_public(&mut device, handle, &[0]),
        Err(ResponseCode::SIZE)
    );
    // A command that ends inside its handle.
    let short = [0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x73, 0x80, 0];
    assert_eq!(device.execute(&short)[6..], [0, 0, 0x01, 0x9A]);
    flush(&mut device, handle).unwrap();
    assert_eq!(
        read_public(&mut device, handle, &[]),
        Err(ResponseCode::REFERENCE_H0)
    );
}

/// An ECC `TPMT_PUBLIC` with SHA-256 names; `parameters` runs from the symmetric algorithm to the KDF.
fn shaped(attributes: u32, policy: &[u8], parameters: &[u16], x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut t = words(&[0x0023, 0x000B]);
    t.extend_from_slice(&attributes.to_be_bytes());
    t.extend(sized(policy));
    t.extend(words(parameters));
    t.extend(sized(x));
    t.extend(sized(y));
    t
}

/// AES-128-CFB, no scheme, P-256, no KDF.
const PARENT: &[u16] = &[0x0006, 128, 0x0043, 0x0010, 0x0003, 0x0010];
/// No symmetric, ECDSA with SHA-256.
const SIGNER: &[u16] = &[0x0010, 0x0018, 0x000B, 0x0003, 0x0010];
/// No symmetric, no scheme.
const UNSCHEMED: &[u16] = &[0x0010, 0x0010, 0x0003, 0x0010];

/// The name of what `TPM2_CreatePrimary` answers to these parameters.
fn refusal(device: &mut Device, parameters: &[u8]) -> String {
    let code = CommandCode::CREATE_PRIMARY;
    name(with_password(device, code, OWNER, &[], parameters, 1).unwrap_err())
}

/// A primary from this template, with this password.
fn primary_from(device: &mut Device, auth: &[u8], public: &[u8]) -> u32 {
    let parameters = creation(auth, public, &[]);
    let code = CommandCode::CREATE_PRIMARY;
    with_password(device, code, OWNER, &[], &parameters, 1)
        .unwrap()
        .0[0]
}

#[test]
fn each_private_area_has_its_own_iv() {
    let mut device = started();
    let (parent, _) = primary(&mut device, &[]);
    // The outer HMAC is a TPM2B of 32, then the IV is a TPM2B of 16.
    let iv = |c: Created| {
        assert_eq!(c.private[34..36], [0, 16]);
        c.private[36..52].to_vec()
    };
    let first = iv(create(&mut device, parent, &[]));
    let second = iv(create(&mut device, parent, &[]));
    assert_ne!(first, second);
}

#[test]
fn a_template_of_another_shape_is_refused() {
    let mut device = started();
    let with = |parameters: &[u16], at: usize, value: u16| {
        let mut p = parameters.to_vec();
        p[at] = value;
        p
    };
    let scheme = [0x0006, 128, 0x0043, 0x0018, 0x000B, 0x0003, 0x0010];
    let symmetric = [0x0006, 128, 0x0043, 0x0018, 0x000B, 0x0003, 0x0010];
    for (attributes, policy, parameters, expected) in [
        (STORAGE, &[1; 32][..], PARENT.to_vec(), "TPM_RC_VALUE"),
        (STORAGE, &[], with(PARENT, 1, 256), "TPM_RC_SYMMETRIC"),
        // TPM_ALG_CTR.
        (STORAGE, &[], with(PARENT, 2, 0x0040), "TPM_RC_SYMMETRIC"),
        (SIGNING, &[], symmetric.to_vec(), "TPM_RC_SYMMETRIC"),
        (STORAGE, &[], scheme.to_vec(), "TPM_RC_SCHEME"),
        (SIGNING, &[], with(SIGNER, 2, 0x000C), "TPM_RC_HASH"),
    ] {
        let public = shaped(attributes, policy, &parameters, &[], &[]);
        let refused = refusal(&mut device, &creation(&[], &public, &[]));
        assert_eq!(refused, expected, "{attributes:#x} {parameters:x?}");
    }
}

#[test]
fn what_is_too_long_is_a_size_error() {
    let mut device = started();
    let good = shaped(SIGNING, &[], SIGNER, &[], &[]);
    let long_x = shaped(SIGNING, &[], SIGNER, &[1; 33], &[]);
    let long_y = shaped(SIGNING, &[], SIGNER, &[], &[1; 33]);
    for parameters in [
        creation(&[], &long_x, &[]),
        creation(&[], &long_y, &[]),
        creation(&[1; 33], &good, &[]),
        creation(&[], &good, &[1; 51]),
    ] {
        assert_eq!(refusal(&mut device, &parameters), "TPM_RC_SIZE");
    }
    let longest = shaped(SIGNING, &[], SIGNER, &[1; 32], &[1; 32]);
    let parameters = creation(&[1; 32], &longest, &[1; 50]);
    let code = CommandCode::CREATE_PRIMARY;
    with_password(&mut device, code, OWNER, &[], &parameters, 1).unwrap();
}

#[test]
fn a_key_takes_no_data_and_no_creation_pcr() {
    let mut device = started();
    let public = sized(&template(SIGNING, &[]));
    let outer =
        |sensitive: &[u8], pcr: &[u8]| [&sized(sensitive)[..], &public, &sized(&[]), pcr].concat();
    let empty = [sized(&[]), sized(&[])].concat();
    let extra = [&empty[..], &[0]].concat();
    let data = [sized(&[]), sized(b"data")].concat();
    // One selection: SHA-256, three octets, none selected.
    let selection = [0, 0, 0, 1, 0, 0x0B, 3, 0, 0, 0];
    for (parameters, expected) in [
        (outer(&extra, &[0; 4]), "TPM_RC_SIZE"),
        (outer(&data, &[0; 4]), "TPM_RC_VALUE"),
        (outer(&empty, &selection), "TPM_RC_VALUE"),
    ] {
        assert_eq!(refusal(&mut device, &parameters), expected);
    }
}

#[test]
fn octets_left_over_are_a_size_error() {
    let mut device = started();
    let (parent, _) = primary(&mut device, &[]);
    let child = create(&mut device, parent, &[]);
    let (signer, _) = load(&mut device, parent, &child.private, &child.public).unwrap();
    flush(&mut device, signer).unwrap();
    let trail = |octets: &[u8]| [octets, &[0]].concat();

    let public = trail(&template(SIGNING, &[]));
    let in_public = creation(&[], &public, &[]);
    assert_eq!(refusal(&mut device, &in_public), "TPM_RC_SIZE");
    let code = load(&mut device, parent, &child.private, &trail(&child.public)).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SIZE");

    let good = creation(&[], &template(SIGNING, &[]), &[]);
    assert_eq!(refusal(&mut device, &trail(&good)), "TPM_RC_SIZE");
    let loading = [sized(&child.private), sized(&child.public)].concat();
    let (signer, _) = load(&mut device, parent, &child.private, &child.public).unwrap();
    for (code, handle, parameters) in [
        (CommandCode::CREATE, parent, good),
        (CommandCode::LOAD, parent, loading),
        (CommandCode::SIGN, signer, sign_parameters(&[5; 32])),
    ] {
        let refused = with_password(&mut device, code, handle, &[], &trail(&parameters), 0);
        assert_eq!(name(refused.unwrap_err()), "TPM_RC_SIZE", "{code:?}");
    }
}

/// `TPM2_Sign` under `scheme`, with the null ticket under this tag.
fn sign_as(
    device: &mut Device,
    key: u32,
    digest: &[u8],
    scheme: &[u16],
    tag: u16,
) -> Result<(), ResponseCode> {
    let mut p = sized(digest);
    p.extend(words(scheme));
    p.extend(words(&[tag]));
    p.extend_from_slice(&PermanentHandle::NULL.0.to_be_bytes());
    p.extend(sized(&[]));
    with_password(device, CommandCode::SIGN, key, &[], &p, 0).map(|_| ())
}

#[test]
fn sign_takes_only_ecdsa_with_sha256() {
    let mut device = started();
    let schemed = primary_from(&mut device, &[], &shaped(SIGNING, &[], SIGNER, &[], &[]));
    let unschemed = primary_from(&mut device, &[], &shaped(SIGNING, &[], UNSCHEMED, &[], &[]));
    for key in [schemed, unschemed] {
        let code = sign_as(&mut device, key, &[5; 32], &[0x0018, 0x000C], 0x8024).unwrap_err();
        assert_eq!(name(code), "TPM_RC_SCHEME");
        sign_as(&mut device, key, &[5; 32], &[0x0018, 0x000B], 0x8024).unwrap();
    }
    let code = sign_as(&mut device, unschemed, &[5; 32], &[0x0010], 0x8024).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SCHEME");
}

#[test]
fn sign_takes_a_digest_of_32_octets_and_a_hash_check_ticket() {
    let mut device = started();
    let key = primary_from(&mut device, &[], &template(SIGNING, &[]));
    let code = sign_as(&mut device, key, &[5; 33], &[0x0010], 0x8024).unwrap_err();
    assert_eq!(name(code), "TPM_RC_SIZE");
    // TPM_ST_CREATION.
    let code = sign_as(&mut device, key, &[5; 32], &[0x0010], 0x8021).unwrap_err();
    assert_eq!(name(code), "TPM_RC_TICKET");
}

#[test]
fn trailing_zeros_of_a_primarys_password_are_dropped() {
    let mut device = started();
    let key = primary_from(&mut device, b"pw\0", &template(SIGNING, &[]));
    let parameters = sign_parameters(&[5; 32]);
    let code = CommandCode::SIGN;
    with_password(&mut device, code, key, b"pw", &parameters, 0).unwrap();
}
