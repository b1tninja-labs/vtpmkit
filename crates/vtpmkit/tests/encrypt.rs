//! Bound sessions and parameter encryption (Rev 01.59 Part 1 19.6, 19.8 and 21).
//!
//! Two clients drive the device. `tpmkit`'s own session code starts bound sessions and encrypts and decrypts for them.
//! The other, below, also does what `tpmkit` does not: policy sessions, a password next to an encrypting session, and
//! deliberately wrong keys. It takes `KDFa`, CFB and XOR from `tpmkit`, never from the device. Nothing is a result about any
//! other TPM. Salted sessions are at the end.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use ring::hmac;
use sha2::{Digest, Sha256};
use tpmkit::auth::AuthValue;
use tpmkit::commands::CommandLimits;
use tpmkit::constants::{Alg, CommandCode, SessionType};
use tpmkit::crypto::{
    AES_BLOCK_SIZE, CFB_SEGMENT_FULL_BLOCK, Crypto, CryptoError, SessionKdf, cfb_decrypt,
    cfb_encrypt, kdfa_secret, xor_obfuscate,
};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::handles::{Handle, Name};
use tpmkit::session::{
    AuthTarget, AuthTrim, Bind, CommandParts, EmptyKeyHmac, HmacSession, ParameterKnobs, Salt,
    SessionAttributes, SessionEntry, SessionKnobs, SessionRole, SessionStart, SessionSymmetric,
    StartParameters, XorHash, authorize_command,
};
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const PW: u32 = 0x4000_0009;
const LOCKOUT: u32 = 0x4000_000A;
const ENDORSEMENT: u32 = 0x4000_000B;
const INDEX: u32 = 0x0100_0001;
const OTHER: u32 = 0x0100_0002;

const OWNERWRITE: u32 = 1 << 1;
const AUTHWRITE: u32 = 1 << 2;
const OWNERREAD: u32 = 1 << 17;
const AUTHREAD: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const PLAIN_INDEX: u32 = OWNERWRITE | OWNERREAD | AUTHWRITE | AUTHREAD | NO_DA;
const PROTECTED_INDEX: u32 = PLAIN_INDEX & !NO_DA;

/// ECDSA signing key with `noDA`, and the same without.
const SIGNING: u32 = 0x0004_0472;
const PROTECTED: u32 = 0x0004_0072;

const CONTINUE: u8 = 0x01;
const DECRYPT: u8 = 0x20;
const ENCRYPT: u8 = 0x40;

const CFB: u8 = 1;
const XOR: u8 = 2;

fn code(value: u32) -> CommandCode {
    CommandCode(value)
}
const EVICT: u32 = 0x120;
const CHANGE_AUTH: u32 = 0x129;
const NV_DEFINE: u32 = 0x12A;
const CREATE_PRIMARY: u32 = 0x131;
const NV_WRITE: u32 = 0x137;
const DA_PARAMETERS: u32 = 0x13A;
const EVENT_COMPLETE: u32 = 0x185;
const STARTUP: u32 = 0x144;
const NV_READ: u32 = 0x14E;
const SIGN: u32 = 0x15D;
const FLUSH: u32 = 0x165;
const LOAD_EXTERNAL: u32 = 0x167;
const NV_READ_PUBLIC: u32 = 0x169;
const POLICY_AUTH_VALUE: u32 = 0x16B;
const POLICY_COMMAND_CODE: u32 = 0x16C;
const READ_PUBLIC: u32 = 0x173;
const START: u32 = 0x176;
const CAPABILITY: u32 = 0x17A;
const RANDOM: u32 = 0x17B;
const HASH: u32 = 0x17D;
const PCR_READ: u32 = 0x17E;
const PCR_EXTEND: u32 = 0x182;
const HASH_START: u32 = 0x186;
const POLICY_DIGEST: u32 = 0x189;

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().to_vec()
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, &parts.concat()).as_ref().to_vec()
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

/// The data of the `TPM2B` at the start, and what follows it.
fn split(from: &[u8]) -> (&[u8], &[u8]) {
    let n = usize::from(u16::from_be_bytes([from[0], from[1]]));
    from[2..].split_at(n)
}

/// `tpmkit`'s constructions over `ring`'s HMAC and the `aes` cipher.
struct Backend(u8);

impl Crypto for Backend {
    fn digest_size(&self, _: Alg) -> Result<usize, CryptoError> {
        Ok(32)
    }

    fn hash(&self, _: Alg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        out.copy_from_slice(&hash(parts));
        Ok(())
    }

    fn hmac(&self, _: Alg, key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        out.copy_from_slice(&mac(key, parts));
        Ok(())
    }

    fn aes_encrypt_block(
        &self,
        key: &[u8],
        block: &mut [u8; AES_BLOCK_SIZE],
    ) -> Result<(), CryptoError> {
        let cipher = Aes128::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyLength)?;
        cipher.encrypt_block(block.into());
        Ok(())
    }

    fn random(&mut self, out: &mut [u8]) -> Result<(), CryptoError> {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
        Ok(())
    }
}

/// Parameter encryption or decryption of the data of the first parameter.
fn crypt(kind: u8, value: &[u8], newer: &[u8], older: &[u8], area: &mut [u8], encrypt: bool) {
    let n = usize::from(u16::from_be_bytes([area[0], area[1]]));
    let data = &mut area[2..2 + n];
    let kdf = SessionKdf {
        hash: Alg::SHA256,
        session_value: value,
        nonce_newer: newer,
        nonce_older: older,
    };
    let backend = Backend(0);
    match kind {
        CFB if encrypt => cfb_encrypt(&backend, &kdf, 128, CFB_SEGMENT_FULL_BLOCK, data),
        CFB => cfb_decrypt(&backend, &kdf, 128, CFB_SEGMENT_FULL_BLOCK, data),
        _ => xor_obfuscate(&backend, &kdf, data),
    }
    .unwrap();
}

fn command_octets(
    number: u32,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Vec<u8> {
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = vec![0; 8192];
    let limits = FramingLimits::unbounded();
    let n = build_command(
        &mut command,
        tag,
        code(number),
        handles,
        auth,
        parameters,
        &limits,
    )
    .unwrap();
    command.truncate(n);
    command
}

fn has_handle(number: u32) -> usize {
    usize::from([CREATE_PRIMARY, LOAD, LOAD_EXTERNAL, START, HASH_START].contains(&number))
}

/// A command with no session.
fn open(
    device: &mut Device,
    number: u32,
    handles: &[u32],
    parameters: &[u8],
) -> Result<(Vec<u32>, Vec<u8>), u32> {
    let reply = device.execute(&command_octets(number, handles, &[], parameters));
    match parse_response(&reply, has_handle(number), &FramingLimits::unbounded()).unwrap() {
        Response::Success(s) => Ok((s.handles.iter().collect(), s.parameters.to_vec())),
        Response::Error(e) => Err(e.code.0),
    }
}

/// A command whose first handle is authorized with a password.
fn with_password(
    device: &mut Device,
    number: u32,
    handles: &[u32],
    auth: &[u8],
    parameters: &[u8],
) -> Result<Vec<u8>, u32> {
    let mut uses = [Use::Pw(auth)];
    run(device, number, handles, &[], &mut uses, parameters).map(|r| r.parameters)
}

struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
    nonce_caller: Vec<u8>,
    /// `sessionKey`.
    key: Vec<u8>,
    kind: u8,
    /// Uses, which make each `nonceCaller` new.
    count: u8,
}

fn symmetric_octets(kind: u8) -> Vec<u8> {
    match kind {
        CFB => words(&[0x0006, 128, 0x0043]),
        XOR => words(&[0x000A, 0x000B]),
        _ => words(&[0x0010]),
    }
}

fn start_parameters(session_type: u8, symmetric: &[u8]) -> Vec<u8> {
    [
        sized(&[0x5A; 16]),
        sized(&[]),
        vec![session_type],
        symmetric.to_vec(),
        words(&[0x000B]),
    ]
    .concat()
}

/// Starts a session, bound if `bind` names an entity, whose `authValue` is then `auth`.
fn start(device: &mut Device, bind: u32, auth: &[u8], session_type: u8, kind: u8) -> Session {
    let parameters = start_parameters(session_type, &symmetric_octets(kind));
    let (handles, reply) = open(device, START, &[NULL, bind], &parameters).unwrap();
    let nonce_tpm = split(&reply).0.to_vec();
    let key = if bind == NULL {
        Vec::new()
    } else {
        kdfa_secret(
            &Backend(0),
            Alg::SHA256,
            auth,
            b"ATH\0",
            &nonce_tpm,
            &[0x5A; 16],
            256,
        )
        .unwrap()
        .expose()
        .to_vec()
    };
    Session {
        handle: handles[0],
        nonce_tpm,
        nonce_caller: vec![0x5A; 16],
        key,
        kind,
        count: 0,
    }
}

/// An unbound HMAC session.
fn unbound(device: &mut Device, kind: u8) -> Session {
    start(device, NULL, &[], 0x00, kind)
}

/// A bound HMAC session.
fn bound(device: &mut Device, bind: u32, auth: &[u8], kind: u8) -> Session {
    start(device, bind, auth, 0x00, kind)
}

enum Use<'a> {
    Pw(&'a [u8]),
    /// A session that authorizes a handle. `key` is the `authValue` in its HMAC key (empty for a bound entity) and
    /// `value` the one in its `sessionValue`.
    Auth {
        session: &'a mut Session,
        attributes: u8,
        key: &'a [u8],
        value: &'a [u8],
    },
    /// A session that only encrypts or decrypts.
    Extra {
        session: &'a mut Session,
        attributes: u8,
    },
}

struct Reply {
    handles: Vec<u32>,
    /// In the clear.
    parameters: Vec<u8>,
    /// As they were on the wire.
    sent: Vec<u8>,
    received: Vec<u8>,
}

/// What a test does differently from a good client.
#[derive(Default)]
struct Twist<'a> {
    /// Leaves the other sessions' nonces out of the first HMAC.
    no_extra_nonces: bool,
    /// The `authValue` of the first authorization in the response HMAC, where a command changes it.
    after: Option<&'a [u8]>,
}

fn run(
    device: &mut Device,
    number: u32,
    handles: &[u32],
    names: &[&[u8]],
    uses: &mut [Use<'_>],
    parameters: &[u8],
) -> Result<Reply, u32> {
    twisted(
        device,
        number,
        handles,
        names,
        uses,
        parameters,
        &Twist::default(),
    )
}

/// Sends a command with these sessions; `names` are those of the handles, for `cpHash`. Checks every response HMAC and
/// nonce of a success.
#[expect(clippy::too_many_lines)] // one client, in the order of a command and then its response
fn twisted(
    device: &mut Device,
    number: u32,
    handles: &[u32],
    names: &[&[u8]],
    uses: &mut [Use<'_>],
    parameters: &[u8],
    twist: &Twist<'_>,
) -> Result<Reply, u32> {
    let names = names.concat();
    let mut wire = parameters.to_vec();
    for u in uses.iter_mut() {
        if let Use::Auth { session, .. } | Use::Extra { session, .. } = u {
            session.count += 1;
            session.nonce_caller = vec![session.count; 16];
        }
    }
    let (mut decrypt, mut encrypt) = (None, None);
    for (i, u) in uses.iter().enumerate() {
        let (attributes, session, value): (u8, &Session, &[u8]) = match u {
            Use::Pw(_) => continue,
            Use::Auth {
                session,
                attributes,
                value,
                ..
            } => (*attributes, session, value),
            Use::Extra {
                session,
                attributes,
            } => (*attributes, session, &[]),
        };
        if attributes & DECRYPT != 0 {
            decrypt = Some(i);
            let value = [session.key.as_slice(), value].concat();
            let (newer, older) = (&session.nonce_caller, &session.nonce_tpm);
            crypt(session.kind, &value, newer, older, &mut wire, true);
        }
        if attributes & ENCRYPT != 0 {
            encrypt = Some(i);
        }
    }
    let mut extra = Vec::new();
    if matches!(uses.first(), Some(Use::Auth { .. })) && !twist.no_extra_nonces {
        let second = encrypt.filter(|n| Some(*n) != decrypt);
        for n in [decrypt, second].into_iter().flatten().filter(|n| *n != 0) {
            if let Use::Auth { session, .. } | Use::Extra { session, .. } = &uses[n] {
                extra.extend_from_slice(&session.nonce_tpm);
            }
        }
    }
    let cp = hash(&[&number.to_be_bytes(), &names, &wire]);
    let mut blocks: Vec<(u32, Vec<u8>, u8, Vec<u8>)> = Vec::new();
    for (i, u) in uses.iter().enumerate() {
        let (session, attributes, auth): (&Session, u8, &[u8]) = match u {
            Use::Pw(password) => {
                blocks.push((PW, Vec::new(), CONTINUE, password.to_vec()));
                continue;
            }
            Use::Auth {
                session,
                attributes,
                key,
                ..
            } => (session, *attributes, key),
            Use::Extra {
                session,
                attributes,
            } => (session, *attributes, &[]),
        };
        let key = [session.key.as_slice(), auth].concat();
        let extra: &[u8] = if i == 0 { &extra } else { &[] };
        let parts: [&[u8]; 5] = [
            &cp,
            &session.nonce_caller,
            &session.nonce_tpm,
            extra,
            &[attributes],
        ];
        let tag = if key.is_empty() {
            Vec::new()
        } else {
            mac(&key, &parts)
        };
        blocks.push((
            session.handle,
            session.nonce_caller.clone(),
            attributes,
            tag,
        ));
    }
    let auth: Vec<AuthorizationCommand<'_>> = blocks
        .iter()
        .map(|(handle, nonce, attributes, tag)| AuthorizationCommand {
            session_handle: *handle,
            nonce,
            attributes: *attributes,
            hmac: tag,
        })
        .collect();
    let reply = device.execute(&command_octets(number, handles, &auth, &wire));
    let success =
        match parse_response(&reply, has_handle(number), &FramingLimits::unbounded()).unwrap() {
            Response::Success(s) => s,
            Response::Error(e) => {
                // An error is a header and nothing else.
                assert_eq!(reply.len(), 10);
                return Err(e.code.0);
            }
        };
    let received = success.parameters.to_vec();
    let rp = hash(&[&[0; 4], &number.to_be_bytes(), &received]);
    let answers: Vec<_> = success.authorizations.iter().collect();
    assert_eq!(answers.len(), uses.len());
    let mut clear = received.clone();
    for (i, (u, answer)) in uses.iter_mut().zip(answers).enumerate() {
        let (session, attributes, auth, value): (&mut Session, u8, &[u8], &[u8]) = match u {
            Use::Pw(_) => continue,
            Use::Auth {
                session,
                attributes,
                key,
                value,
            } => {
                let after = twist.after.filter(|_| i == 0);
                (
                    session,
                    *attributes,
                    after.unwrap_or(key),
                    after.unwrap_or(value),
                )
            }
            Use::Extra {
                session,
                attributes,
            } => (session, *attributes, &[], &[]),
        };
        let nonce = answer.nonce.to_vec();
        assert_ne!(nonce, session.nonce_tpm);
        let key = [session.key.as_slice(), auth].concat();
        let parts: [&[u8]; 4] = [&rp, &nonce, &session.nonce_caller, &[attributes]];
        let tag = if key.is_empty() {
            Vec::new()
        } else {
            mac(&key, &parts)
        };
        assert_eq!(answer.hmac, tag.as_slice(), "response HMAC of session {i}");
        session.nonce_tpm = nonce;
        if attributes & ENCRYPT != 0 {
            let value = [session.key.as_slice(), value].concat();
            let (newer, older) = (&session.nonce_tpm, &session.nonce_caller);
            crypt(session.kind, &value, newer, older, &mut clear, false);
        }
    }
    Ok(Reply {
        handles: success.handles.iter().collect(),
        parameters: clear,
        sent: wire,
        received,
    })
}

fn started() -> Device {
    let mut device = Device::new();
    open(&mut device, STARTUP, &[], &[0, 0]).unwrap();
    device
}

/// A tagged property, for the dictionary attack counter (0x20E) and `TPMA_PERMANENT` (0x200).
fn property(device: &mut Device, tag: u32) -> u32 {
    let parameters = [6u32, tag, 1].map(u32::to_be_bytes).concat();
    let (_, reply) = open(device, CAPABILITY, &[], &parameters).unwrap();
    u32::from_be_bytes(reply[13..17].try_into().unwrap())
}

fn counter(device: &mut Device) -> u32 {
    property(device, 0x20E)
}

fn change_auth(device: &mut Device, who: u32, old: &[u8], new: &[u8]) {
    with_password(device, CHANGE_AUTH, &[who], old, &sized(new)).unwrap();
}

fn public_index(handle: u32, attributes: u32) -> Vec<u8> {
    let mut out = handle.to_be_bytes().to_vec();
    out.extend(words(&[0x000B]));
    out.extend_from_slice(&attributes.to_be_bytes());
    out.extend(words(&[0, 64]));
    out
}

fn define(device: &mut Device, handle: u32, attributes: u32, auth: &[u8]) {
    let parameters = [sized(auth), sized(&public_index(handle, attributes))].concat();
    with_password(device, NV_DEFINE, &[OWNER], &[], &parameters).unwrap();
}

fn index_name(device: &mut Device, handle: u32) -> Vec<u8> {
    let (_, reply) = open(device, NV_READ_PUBLIC, &[handle], &[]).unwrap();
    split(split(&reply).1).0.to_vec()
}

fn write_parameters(data: &[u8]) -> Vec<u8> {
    [sized(data), words(&[0])].concat()
}

/// A primary ECC signing key: its handle and Name.
fn primary(device: &mut Device, attributes: u32, auth: &[u8], policy: &[u8]) -> (u32, Vec<u8>) {
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&attributes.to_be_bytes());
    template.extend(sized(policy));
    template.extend(words(&[0x0010, 0x0018, 0x000B, 0x0003, 0x0010, 0, 0]));
    let sensitive = [sized(auth), sized(&[])].concat();
    let parameters = [sized(&sensitive), sized(&template), sized(&[]), vec![0; 4]].concat();
    let mut uses = [Use::Pw(&[])];
    let reply = run(
        device,
        CREATE_PRIMARY,
        &[OWNER],
        &[],
        &mut uses,
        &parameters,
    )
    .unwrap();
    let handle = reply.handles[0];
    let (_, public) = open(device, READ_PUBLIC, &[handle], &[]).unwrap();
    (handle, split(split(&public).1).0.to_vec())
}

fn sign_parameters() -> Vec<u8> {
    [
        sized(&[7; 32]),
        words(&[0x0010, 0x8024]),
        NULL.to_be_bytes().to_vec(),
        words(&[0]),
    ]
    .concat()
}

fn owner_name() -> [u8; 4] {
    OWNER.to_be_bytes()
}

/// Writes an index with the owner's authorization through `session`, and returns the result.
fn owner_writes(device: &mut Device, session: &mut Session, key: &[u8]) -> Result<(), u32> {
    let name = index_name(device, INDEX);
    let mut uses = [Use::Auth {
        session,
        attributes: CONTINUE,
        key,
        value: key,
    }];
    run(
        device,
        NV_WRITE,
        &[OWNER, INDEX],
        &[&owner_name(), &name],
        &mut uses,
        &write_parameters(b"x"),
    )
    .map(|_| ())
}

fn knobs() -> SessionKnobs {
    SessionKnobs {
        kdf_bind_auth: AuthTrim::Strip,
        empty_key_hmac: EmptyKeyHmac::Omit,
    }
}

fn client_session(
    device: &mut Device,
    crypto: &mut Backend,
    bind: (u32, &Name, &AuthValue),
    symmetric: SessionSymmetric,
) -> HmacSession {
    let limits = CommandLimits::unbounded();
    let parameters = StartParameters {
        session_type: SessionType::HMAC,
        auth_hash: Alg::SHA256,
        bind: Bind::Entity {
            handle: Handle(bind.0),
            name: *bind.1,
            auth_value: bind.2,
        },
        salt: Salt::None,
    };
    let start = SessionStart::new(crypto, knobs(), &parameters, 32)
        .unwrap()
        .with_symmetric(symmetric)
        .unwrap();
    let mut command = [0; 256];
    let n = start.build(&mut command, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    start.finish(crypto, &reply, &limits).unwrap()
}

/// One command of `tpmkit`'s client with a single bound session that authorizes, and encrypts as `attributes` say.
#[allow(clippy::too_many_arguments)]
fn client_command(
    device: &mut Device,
    crypto: &mut Backend,
    session: &mut HmacSession,
    number: u32,
    handles: &[u32],
    names: &[Name],
    parameters: &[u8],
    auth: &AuthValue,
    target: AuthTarget,
    attributes: (bool, bool),
) -> (Vec<u8>, Vec<u8>) {
    let parts = CommandParts {
        code: code(number),
        names,
        parameters,
    };
    let attributes = SessionAttributes::NONE
        .with_continue_session(true)
        .with_decrypt(attributes.0)
        .with_encrypt(attributes.1);
    let mut entries = [SessionEntry {
        session,
        role: SessionRole::Authorization {
            auth_value: auth,
            target,
        },
        attributes,
        nonce_len: 32,
    }];
    let knobs = ParameterKnobs {
        session_value_auth: AuthTrim::Strip,
        xor_hash: XorHash::SessionHash,
        cfb_segment_bits: CFB_SEGMENT_FULL_BLOCK,
    };
    let protected = authorize_command(crypto, knobs, &parts, &mut entries).unwrap();
    let blocks: Vec<_> = protected.authorizations.iter().map(|a| a.block()).collect();
    let wire = protected.parameters.expose().to_vec();
    let reply = device.execute(&command_octets(number, handles, &blocks, &wire));
    let response = parse_response(&reply, 0, &FramingLimits::unbounded()).unwrap();
    let clear = protected
        .response
        .verify(crypto, &response, &mut [session])
        .unwrap();
    (wire, clear.expose().to_vec())
}

#[test]
fn tpmkit_drives_a_bound_session_that_encrypts_both_ways() {
    for symmetric in [
        SessionSymmetric::AesCfb { key_bits: 128 },
        SessionSymmetric::Xor { hash: Alg::SHA256 },
    ] {
        let mut device = started();
        let crypto = &mut Backend(0);
        change_auth(&mut device, OWNER, &[], b"owner-password");
        let owner = Name::from_bytes(&owner_name()).unwrap();
        let auth = AuthValue::from_raw(b"owner-password".to_vec());
        let bind = (OWNER, &owner, &auth);
        let mut session = client_session(&mut device, crypto, bind, symmetric);

        // Defines an index, its authValue encrypted.
        let secret = b"an index password that must not travel";
        let define = [
            sized(&secret[..32]),
            sized(&public_index(INDEX, PLAIN_INDEX)),
        ]
        .concat();
        let (wire, _) = client_command(
            &mut device,
            crypto,
            &mut session,
            NV_DEFINE,
            &[OWNER],
            &[owner],
            &define,
            &auth,
            AuthTarget::BoundEntity,
            (true, false),
        );
        assert!(!wire.windows(8).any(|w| w == &secret[..8]));
        // The device decrypted it: the index takes that password.
        let name = index_name(&mut device, INDEX);
        let data = b"forty octets of data that stay secret!!!";
        let write = write_parameters(data);
        with_password(
            &mut device,
            NV_WRITE,
            &[INDEX, INDEX],
            &secret[..32],
            &write,
        )
        .unwrap();
        assert_ne!(name, index_name(&mut device, INDEX));

        // Reads it back, the response encrypted.
        let names = [
            owner,
            Name::from_bytes(&index_name(&mut device, INDEX)).unwrap(),
        ];
        let (_, clear) = client_command(
            &mut device,
            crypto,
            &mut session,
            NV_READ,
            &[OWNER, INDEX],
            &names,
            &words(&[40, 0]),
            &auth,
            AuthTarget::BoundEntity,
            (false, true),
        );
        assert_eq!(clear, sized(data));

        // Changes the bound authValue, encrypted; the session is then bound to nothing.
        let new = AuthValue::from_raw(b"a new owner password".to_vec());
        client_command(
            &mut device,
            crypto,
            &mut session,
            CHANGE_AUTH,
            &[OWNER],
            &[owner],
            &sized(new.expose()),
            &auth,
            AuthTarget::BoundEntity,
            (true, false),
        );
        assert!(!session.is_bound_to(&owner, &new));
        client_command(
            &mut device,
            crypto,
            &mut session,
            NV_READ,
            &[OWNER, INDEX],
            &names,
            &words(&[40, 0]),
            &new,
            AuthTarget::OtherEntity,
            (false, true),
        );
    }
}

#[test]
fn the_bound_entity_is_left_out_of_the_hmac_key_and_no_other() {
    let mut device = started();
    define(&mut device, INDEX, PLAIN_INDEX, b"owner");
    define(&mut device, OTHER, PLAIN_INDEX, b"owner");
    change_auth(&mut device, OWNER, &[], b"owner");

    let mut session = bound(&mut device, OWNER, b"owner", 0);
    assert_eq!(
        owner_writes(&mut device, &mut session, b"owner"),
        Err(0x9A2)
    );
    owner_writes(&mut device, &mut session, &[]).unwrap();
    owner_writes(&mut device, &mut session, &[]).unwrap();

    // Bound to an index with the same authValue: the owner is another entity.
    let mut session = bound(&mut device, OTHER, b"owner", 0);
    assert_eq!(owner_writes(&mut device, &mut session, &[]), Err(0x9A2));
    owner_writes(&mut device, &mut session, b"owner").unwrap();
}

#[test]
fn a_session_stays_bound_only_while_name_and_auth_value_stay() {
    let mut device = started();
    define(&mut device, INDEX, PLAIN_INDEX, b"index");
    change_auth(&mut device, OWNER, &[], b"first");
    let mut session = bound(&mut device, OWNER, b"first", 0);
    owner_writes(&mut device, &mut session, &[]).unwrap();
    change_auth(&mut device, OWNER, b"first", b"second");
    assert_eq!(owner_writes(&mut device, &mut session, &[]), Err(0x9A2));
    owner_writes(&mut device, &mut session, b"second").unwrap();
    // Changed back, it is bound again: the binding is to the value, not to a moment.
    change_auth(&mut device, OWNER, b"second", b"first");
    owner_writes(&mut device, &mut session, &[]).unwrap();

    // The command that changes the value answers without the new one, having had none of the old.
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: &[],
        value: &[],
    }];
    run(
        &mut device,
        CHANGE_AUTH,
        &[OWNER],
        &[&owner_name()],
        &mut uses,
        &sized(b"third"),
    )
    .unwrap();
    // One that was not bound answers with the new one.
    let mut session = unbound(&mut device, 0);
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: b"third",
        value: b"third",
    }];
    let twist = Twist {
        after: Some(b"fourth"),
        ..Twist::default()
    };
    twisted(
        &mut device,
        CHANGE_AUTH,
        &[OWNER],
        &[&owner_name()],
        &mut uses,
        &sized(b"fourth"),
        &twist,
    )
    .unwrap();
}

#[test]
fn the_first_write_of_an_index_ends_the_binding_after_that_command() {
    let mut device = started();
    define(&mut device, INDEX, PLAIN_INDEX, b"index");
    let mut session = bound(&mut device, INDEX, b"index", CFB);
    let unwritten = index_name(&mut device, INDEX);
    let mut write = |device: &mut Device, name: &[u8], key: &[u8]| {
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT,
            key,
            // Encryption takes the authValue whether the session is bound or not.
            value: b"index",
        }];
        let data = write_parameters(b"secret data");
        run(
            device,
            NV_WRITE,
            &[INDEX, INDEX],
            &[name, name],
            &mut uses,
            &data,
        )
        .map(|_| ())
    };
    write(&mut device, &unwritten, &[]).unwrap();
    let written = index_name(&mut device, INDEX);
    assert_ne!(written, unwritten);
    assert_eq!(write(&mut device, &written, &[]), Err(0x9A2));
    write(&mut device, &written, b"index").unwrap();
    let got = with_password(
        &mut device,
        NV_READ,
        &[INDEX, INDEX],
        b"index",
        &words(&[11, 0]),
    );
    assert_eq!(got, Ok(sized(b"secret data")));
}

#[test]
fn objects_pcrs_and_hierarchies_can_be_bound() {
    let mut device = started();
    let (key, name) = primary(&mut device, SIGNING, b"key", &[]);
    let mut session = bound(&mut device, key, b"key", 0);
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: &[],
        value: &[],
    }];
    run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    )
    .unwrap();

    // A persistent object, the same key under another handle.
    let persistent: u32 = 0x8100_0000;
    let to = persistent.to_be_bytes();
    with_password(&mut device, EVICT, &[OWNER, key], &[], &to).unwrap();
    bound(&mut device, persistent, b"key", 0);
    open(&mut device, FLUSH, &[], &key.to_be_bytes()).unwrap();

    // An empty authValue still makes a session key, so the HMAC cannot be left out (19.6.10 NOTE 2).
    // A wrong key on lockoutAuth's binding shuts it, which its own test shows.
    for entity in [OWNER, ENDORSEMENT, 0x4000_000C, 7] {
        let mut session = bound(&mut device, entity, &[], 0);
        assert_eq!(session.key.len(), 32);
        let key = std::mem::take(&mut session.key);
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE,
            key: &[],
            value: &[],
        }];
        let extend = [1u32.to_be_bytes().to_vec(), words(&[0x000B]), vec![1; 32]].concat();
        let pcr = 7u32.to_be_bytes();
        let extend_with = |device: &mut Device, uses: &mut [Use<'_>]| {
            run(device, PCR_EXTEND, &[7], &[&pcr], uses, &extend).map(|_| ())
        };
        assert_eq!(extend_with(&mut device, &mut uses), Err(0x9A2));
        if let Use::Auth { session, .. } = &mut uses[0] {
            session.key = key;
        }
        extend_with(&mut device, &mut uses).unwrap();
        open(&mut device, FLUSH, &[], &session.handle.to_be_bytes()).unwrap();
    }
}

#[test]
fn a_bind_that_names_nothing_usable_is_refused() {
    let mut device = started();
    let parameters = start_parameters(0, &symmetric_octets(0));
    let public = {
        // A public key on its own, of some point on the curve: that of a primary.
        let (key, _) = primary(&mut device, SIGNING, &[], &[]);
        let (_, reply) = open(&mut device, READ_PUBLIC, &[key], &[]).unwrap();
        open(&mut device, FLUSH, &[], &key.to_be_bytes()).unwrap();
        let mut area = split(&reply).0.to_vec();
        // fixedTPM, fixedParent and sensitiveDataOrigin clear, as an external key has them.
        area[4..8].copy_from_slice(&0x0004_0440u32.to_be_bytes());
        [sized(&[]), sized(&area), NULL.to_be_bytes().to_vec()].concat()
    };
    let (handles, _) = open(&mut device, LOAD_EXTERNAL, &[], &public).unwrap();
    for (bind, expected) in [
        (handles[0], 0x28B),
        (0x8000_0002, 0x911),
        (0x8100_0000, 0x28B),
        (INDEX, 0x28B),
        (24, 0x284),
        (0x4000_0002, 0x284),
        (0x0200_0000, 0x284),
    ] {
        let got = open(&mut device, START, &[NULL, bind], &parameters);
        assert_eq!(got, Err(expected), "{bind:#x}");
    }
    // A tpmKey that names no object is what is answered for first.
    let got = open(&mut device, START, &[OWNER, INDEX], &parameters);
    assert_eq!(got, Err(0x184));
    // One that does, with no salt, is answered for after bind.
    let got = open(&mut device, START, &[handles[0], INDEX], &parameters);
    assert_eq!(got, Err(0x28B));
}

#[test]
fn only_aes_128_cfb_and_xor_are_taken() {
    let mut device = started();
    for (symmetric, expected) in [
        (words(&[0x0006, 256, 0x0043]), 0x4C4),
        (words(&[0x0006, 128, 0x0040]), 0x4C9),
        (words(&[0x000A, 0x0004]), 0x4C3),
        (words(&[0x0013, 128, 0x0043]), 0x4D6),
    ] {
        let parameters = start_parameters(0, &symmetric);
        let got = open(&mut device, START, &[NULL, NULL], &parameters);
        assert_eq!(got, Err(expected), "{symmetric:?}");
    }
    let parameters = start_parameters(0, &words(&[0x000A, 0x000C]));
    open(&mut device, START, &[NULL, NULL], &parameters).unwrap();
}

#[test]
fn a_guess_at_a_protected_bind_value_is_counted_wherever_it_is_used() {
    let mut device = started();
    define(&mut device, INDEX, PROTECTED_INDEX, b"right");
    define(&mut device, OTHER, PLAIN_INDEX, b"known");

    // On an entity that is not protected, whose authValue the guesser knows.
    let mut session = bound(&mut device, INDEX, b"guess", 0);
    let other = index_name(&mut device, OTHER);
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: b"known",
        value: b"known",
    }];
    let got = run(
        &mut device,
        NV_WRITE,
        &[OTHER, OTHER],
        &[&other, &other],
        &mut uses,
        &write_parameters(b"x"),
    );
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 1);

    // And on a session that only encrypts, which would otherwise be a free test of the guess.
    let mut session = bound(&mut device, INDEX, b"guess", CFB);
    let mut uses = [Use::Extra {
        session: &mut session,
        attributes: CONTINUE | ENCRYPT,
    }];
    for n in 2..=3 {
        let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[16]));
        assert_eq!(got.map(|_| ()), Err(0x98E));
        assert_eq!(counter(&mut device), n);
    }
    // In lockout the session is refused before anything tells whether the guess is right.
    let mut right = bound(&mut device, INDEX, b"right", CFB);
    for (session, entity) in [(&mut session, "guessed"), (&mut right, "right")] {
        let mut uses = [Use::Extra {
            session,
            attributes: CONTINUE | ENCRYPT,
        }];
        let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[16]));
        assert_eq!(got.map(|_| ()), Err(0x921), "{entity}");
    }
    assert_eq!(counter(&mut device), 3);
    open(&mut device, FLUSH, &[], &right.handle.to_be_bytes()).unwrap();
    // An unbound session is not under it.
    let mut session = unbound(&mut device, CFB);
    let mut uses = [Use::Extra {
        session: &mut session,
        attributes: CONTINUE | ENCRYPT,
    }];
    run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[16])).unwrap();
}

#[test]
fn a_policy_session_bound_to_a_protected_entity_is_under_its_protection() {
    let mut device = started();
    define(&mut device, INDEX, PROTECTED_INDEX, b"right");
    let mut guessed = start(&mut device, INDEX, b"guess", 0x01, CFB);
    let mut uses = [Use::Extra {
        session: &mut guessed,
        attributes: CONTINUE | ENCRYPT,
    }];
    for n in 1..=3 {
        let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[16]));
        assert_eq!(got.map(|_| ()), Err(0x98E));
        assert_eq!(counter(&mut device), n);
    }
    let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[16]));
    assert_eq!(got.map(|_| ()), Err(0x921));
}

#[test]
fn a_session_bound_to_lockout_auth_counts_against_it() {
    let mut device = started();
    change_auth(&mut device, LOCKOUT, &[], b"lockout");
    let mut session = bound(&mut device, LOCKOUT, b"guess", CFB);
    let mut uses = [Use::Extra {
        session: &mut session,
        attributes: CONTINUE | ENCRYPT,
    }];
    let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[8]));
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 0);
    // lockoutAuth is shut, also to the right password.
    let parameters = [3u32, 1000, 1000].map(u32::to_be_bytes).concat();
    let got = with_password(
        &mut device,
        DA_PARAMETERS,
        &[LOCKOUT],
        b"lockout",
        &parameters,
    );
    assert_eq!(got, Err(0x921));
    let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[8]));
    assert_eq!(got.map(|_| ()), Err(0x921));
}

#[test]
fn a_session_bound_to_an_exempt_entity_counts_as_what_it_authorizes() {
    let mut device = started();
    let (key, name) = primary(&mut device, PROTECTED, b"key", &[]);
    define(&mut device, INDEX, PLAIN_INDEX, b"index");
    change_auth(&mut device, OWNER, &[], b"owner");

    let mut session = bound(&mut device, OWNER, b"guess", 0);
    assert_eq!(owner_writes(&mut device, &mut session, &[]), Err(0x9A2));
    assert_eq!(counter(&mut device), 0);
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: b"wrong",
        value: b"wrong",
    }];
    let got = run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    );
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 1);
}

#[test]
fn a_bound_protected_key_counts_a_wrong_session_key() {
    let mut device = started();
    let (key, name) = primary(&mut device, PROTECTED, b"key", &[]);
    let mut session = bound(&mut device, key, b"kex", 0);
    // No authValue is in the HMAC key, but the session key was made of the guess.
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: &[],
        value: &[],
    }];
    let got = run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    );
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 1);
}

#[test]
fn a_session_that_only_encrypts_serves_commands_that_need_no_authorization() {
    for kind in [CFB, XOR] {
        let mut device = started();
        let (key, name) = primary(&mut device, SIGNING, &[], &[]);
        define(&mut device, INDEX, PLAIN_INDEX, &[]);
        let index = index_name(&mut device, INDEX);
        change_auth(&mut device, OWNER, &[], b"owner");
        // Bound, so that there is a secret to encrypt with.
        let mut session = bound(&mut device, OWNER, b"owner", kind);
        let mut ask = |device: &mut Device, number, handles: &[u32], names: &[&[u8]], p: &[u8]| {
            let both = [HASH, LOAD_EXTERNAL].contains(&number);
            let attributes = CONTINUE | ENCRYPT | if both { DECRYPT } else { 0 };
            let mut uses = [Use::Extra {
                session: &mut session,
                attributes,
            }];
            run(device, number, handles, names, &mut uses, p).unwrap()
        };

        for (number, handle, name) in [(READ_PUBLIC, key, &name), (NV_READ_PUBLIC, INDEX, &index)] {
            let (_, clear) = open(&mut device, number, &[handle], &[]).unwrap();
            let reply = ask(&mut device, number, &[handle], &[name], &[]);
            assert_eq!(reply.parameters, clear);
            assert_ne!(reply.received, clear);
            // Only the first parameter's data is encrypted.
            let end = 2 + split(&clear).0.len();
            assert_eq!(reply.received[..2], clear[..2]);
            assert_eq!(reply.received[end..], clear[end..]);
        }

        // Longer than one block of the KDFa, both ways.
        let data = [0xAB; 100];
        let hashed = [sized(&data), words(&[0x000B]), NULL.to_be_bytes().to_vec()].concat();
        let reply = ask(&mut device, HASH, &[], &[], &hashed);
        assert_ne!(reply.sent[2..102], data);
        assert_eq!(split(&reply.parameters).0, hash(&[&data]));
        assert_ne!(split(&reply.received).0, hash(&[&data]));

        let random = ask(&mut device, RANDOM, &[], &[], &words(&[48]));
        assert_eq!(split(&random.parameters).0.len(), 48);
        assert_ne!(random.parameters, random.received);

        let (_, public) = open(&mut device, READ_PUBLIC, &[key], &[]).unwrap();
        let mut area = split(&public).0.to_vec();
        area[4..8].copy_from_slice(&0x0004_0440u32.to_be_bytes());
        let load = [sized(&[]), sized(&area), NULL.to_be_bytes().to_vec()].concat();
        let reply = ask(&mut device, LOAD_EXTERNAL, &[], &[], &load);
        assert_eq!(reply.handles.len(), 1);
        assert_eq!(split(&reply.parameters).0.len(), 34);
        assert_ne!(reply.parameters, reply.received);

        // TPM2_StartAuthSession itself: the nonceTPM of the new session comes back encrypted.
        let start_of = start_parameters(0, &symmetric_octets(0));
        let null = NULL.to_be_bytes();
        let mut uses = [Use::Extra {
            session: &mut session,
            attributes: CONTINUE | ENCRYPT,
        }];
        let reply = run(
            &mut device,
            START,
            &[NULL, NULL],
            &[&null, &null],
            &mut uses,
            &start_of,
        )
        .unwrap();
        assert_eq!(reply.handles.len(), 1);
        assert_ne!(reply.parameters, reply.received);
    }
}

#[test]
fn a_session_that_is_not_to_continue_is_flushed_after_encrypting() {
    let mut device = started();
    let mut session = unbound(&mut device, XOR);
    let mut uses = [Use::Extra {
        session: &mut session,
        attributes: ENCRYPT,
    }];
    run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[8])).unwrap();
    let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[8]));
    assert_eq!(got.map(|_| ()), Err(0x918));
}

#[test]
fn a_new_auth_value_is_decrypted_next_to_a_password() {
    for kind in [CFB, XOR] {
        let mut device = started();
        let mut session = bound(&mut device, ENDORSEMENT, &[], kind);
        let new = b"the new owner password";
        let mut uses = [
            Use::Pw(&[]),
            Use::Extra {
                session: &mut session,
                attributes: CONTINUE | DECRYPT,
            },
        ];
        let reply = run(
            &mut device,
            CHANGE_AUTH,
            &[OWNER],
            &[&owner_name()],
            &mut uses,
            &sized(new),
        )
        .unwrap();
        assert_ne!(reply.sent, sized(new));
        change_auth(&mut device, OWNER, new, &[]);
    }
}

#[test]
fn the_first_authorization_covers_the_other_sessions_and_they_prove_their_keys() {
    let mut device = started();
    define(&mut device, INDEX, PLAIN_INDEX, &[]);
    change_auth(&mut device, OWNER, &[], b"owner");
    let name = index_name(&mut device, INDEX);
    let mut first = unbound(&mut device, 0);
    let mut extra = bound(&mut device, OWNER, b"owner", CFB);
    let write = write_parameters(b"data");
    let attempt =
        |device: &mut Device, first: &mut Session, extra: &mut Session, twist: &Twist<'_>| {
            let mut uses = [
                Use::Auth {
                    session: first,
                    attributes: CONTINUE,
                    key: b"owner",
                    value: b"owner",
                },
                Use::Extra {
                    session: extra,
                    attributes: CONTINUE | DECRYPT,
                },
            ];
            let owner = owner_name();
            let names: [&[u8]; 2] = [&owner, &name];
            twisted(
                device,
                NV_WRITE,
                &[OWNER, INDEX],
                &names,
                &mut uses,
                &write,
                twist,
            )
            .map(|_| ())
        };
    let without = Twist {
        no_extra_nonces: true,
        ..Twist::default()
    };
    assert_eq!(
        attempt(&mut device, &mut first, &mut extra, &without),
        Err(0x9A2)
    );
    // A wrong session key of the other session, and the write does not happen.
    let key = extra.key.clone();
    extra.key[0] ^= 1;
    let got = attempt(&mut device, &mut first, &mut extra, &Twist::default());
    assert_eq!(got, Err(0xAA2));
    let unwritten = with_password(
        &mut device,
        NV_READ,
        &[OWNER, INDEX],
        b"owner",
        &words(&[4, 0]),
    );
    assert_eq!(unwritten, Err(0x14A));
    // Neither refusal cost a session its nonce.
    extra.key = key;
    attempt(&mut device, &mut first, &mut extra, &Twist::default()).unwrap();
}

#[test]
fn each_authorization_decrypts_with_its_own_auth_value() {
    let mut device = started();
    let start_event = [sized(b"sequence"), words(&[0x0010])].concat();
    let (handles, _) = open(&mut device, HASH_START, &[], &start_event).unwrap();
    let sequence = handles[0];
    let mut first = unbound(&mut device, 0);
    let mut second = unbound(&mut device, CFB);
    let pcr = 0u32.to_be_bytes();
    let mut uses = [
        Use::Auth {
            session: &mut first,
            attributes: CONTINUE,
            key: &[],
            value: &[],
        },
        Use::Auth {
            session: &mut second,
            attributes: CONTINUE | DECRYPT,
            key: b"sequence",
            value: b"sequence",
        },
    ];
    let reply = run(
        &mut device,
        EVENT_COMPLETE,
        &[0, sequence],
        // A sequence has no Name.
        &[&pcr, &[]],
        &mut uses,
        &sized(b"the event"),
    )
    .unwrap();
    // The digest is that of the event in the clear.
    let digest = hash(&[b"the event"]);
    assert!(reply.parameters.windows(32).any(|w| w == digest));
}

#[test]
fn a_policy_session_encrypts_with_the_auth_value_it_does_not_ask_for() {
    let mut device = started();
    // The policy: TPM2_PolicyCommandCode(Sign).
    let policy = hash(&[
        &[0; 32],
        &POLICY_COMMAND_CODE.to_be_bytes(),
        &SIGN.to_be_bytes(),
    ]);
    let (key, name) = primary(&mut device, SIGNING & !0x40, b"key", &policy);
    let mut session = start(&mut device, NULL, &[], 0x01, CFB);
    let assert = [session.handle.to_be_bytes(), SIGN.to_be_bytes()].concat();
    open(&mut device, POLICY_COMMAND_CODE, &[], &assert).unwrap();
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE | DECRYPT,
        key: &[],
        value: b"key",
    }];
    let reply = run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    );
    // A digest decrypted with another value would be signed all the same, so the signature is what tells.
    let reply = reply.unwrap();
    assert_ne!(reply.sent, sign_parameters());

    // The same session as one that authorizes nothing: its own policy does not matter, and it restarts.
    let handle = session.handle;
    open(&mut device, POLICY_AUTH_VALUE, &[handle], &[]).unwrap();
    let mut uses = [Use::Extra {
        session: &mut session,
        attributes: CONTINUE | ENCRYPT,
    }];
    let digest = run(
        &mut device,
        POLICY_DIGEST,
        &[handle],
        &[&handle.to_be_bytes()],
        &mut uses,
        &[],
    )
    .unwrap();
    assert_eq!(
        split(&digest.parameters).0,
        hash(&[&[0; 32], &POLICY_AUTH_VALUE.to_be_bytes()])
    );
    let (_, after) = open(&mut device, POLICY_DIGEST, &[handle], &[]).unwrap();
    assert_eq!(split(&after).0, [0; 32]);
}

fn extra(session: &mut Session, attributes: u8) -> Use<'_> {
    Use::Extra {
        session,
        attributes,
    }
}

#[test]
fn the_sessions_are_checked_before_any_is_used() {
    let mut device = started();
    define(&mut device, INDEX, PLAIN_INDEX, &[]);
    let mut none = unbound(&mut device, 0);
    let mut a = unbound(&mut device, CFB);
    let mut b = unbound(&mut device, CFB);
    let random = words(&[8]);
    let ask = |device: &mut Device, uses: &mut [Use<'_>]| {
        run(device, RANDOM, &[], &[], uses, &random).map(|_| ())
    };
    // The first response parameter only, and there is no first command parameter to decrypt.
    for (attributes, expected) in [
        (CONTINUE, 0x982),
        (CONTINUE | 0x80 | ENCRYPT, 0x982),
        (CONTINUE | 0x04, 0x982),
        (CONTINUE | 0x08 | ENCRYPT, 0x9A1),
    ] {
        let got = ask(&mut device, &mut [extra(&mut a, attributes)]);
        assert_eq!(got, Err(expected), "{attributes:#x}");
    }
    let got = ask(&mut device, &mut [extra(&mut none, CONTINUE | ENCRYPT)]);
    assert_eq!(got, Err(0x996));
    let mut two = [
        extra(&mut a, CONTINUE | ENCRYPT),
        extra(&mut b, CONTINUE | ENCRYPT),
    ];
    assert_eq!(ask(&mut device, &mut two), Err(0xA82));
    let got = ask(&mut device, &mut [Use::Pw(&[])]);
    assert_eq!(got, Err(0x98B));
    let mut with_pw = [extra(&mut a, CONTINUE | ENCRYPT), Use::Pw(&[])];
    assert_eq!(ask(&mut device, &mut with_pw), Err(0xA8B));

    // Commands with nothing to encrypt take no session at all.
    for (number, parameters) in [
        (PCR_READ, 0u32.to_be_bytes().to_vec()),
        (CAPABILITY, vec![0; 12]),
        (FLUSH, a.handle.to_be_bytes().to_vec()),
    ] {
        let mut uses = [extra(&mut a, CONTINUE | ENCRYPT)];
        let got = run(&mut device, number, &[], &[], &mut uses, &parameters);
        assert_eq!(got.map(|_| ()), Err(0x145), "{number:#x}");
    }
    // NV_Write has nothing to encrypt in its answer, PCR_Extend nothing to decrypt in its command.
    let name = index_name(&mut device, INDEX);
    let mut uses = [Use::Pw(&[]), extra(&mut a, CONTINUE | ENCRYPT)];
    let got = run(
        &mut device,
        NV_WRITE,
        &[OWNER, INDEX],
        &[&owner_name(), &name],
        &mut uses,
        &write_parameters(b"x"),
    );
    assert_eq!(got.map(|_| ()), Err(0xA82));
    let extend = [1u32.to_be_bytes().to_vec(), words(&[0x000B]), vec![1; 32]].concat();
    let mut uses = [Use::Pw(&[]), extra(&mut a, CONTINUE)];
    let got = run(
        &mut device,
        PCR_EXTEND,
        &[0],
        &[&0u32.to_be_bytes()],
        &mut uses,
        &extend,
    );
    assert_eq!(got.map(|_| ()), Err(0xA82));
}

/// The response code of a command built by hand.
fn raw(device: &mut Device, number: u32, auth: &[AuthorizationCommand<'_>], p: &[u8]) -> u32 {
    let reply = device.execute(&command_octets(number, &[], auth, p));
    u32::from_be_bytes(reply[6..10].try_into().unwrap())
}

#[test]
fn a_session_area_and_a_first_parameter_have_to_hold_together() {
    let mut device = started();
    let session = unbound(&mut device, CFB);
    let block = |attributes| AuthorizationCommand {
        session_handle: session.handle,
        nonce: &[],
        attributes,
        hmac: &[],
    };
    let hashing = [
        sized(b"data"),
        words(&[0x000B]),
        NULL.to_be_bytes().to_vec(),
    ]
    .concat();
    // The same session twice, and four sessions.
    let twice = [block(CONTINUE | DECRYPT), block(CONTINUE | ENCRYPT)];
    assert_eq!(raw(&mut device, HASH, &twice, &hashing), 0xA8B);
    // tpmkit will not build four, so three passwords and one more are written out.
    let password = AuthorizationCommand {
        session_handle: PW,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    };
    let mut four = command_octets(HASH, &[], &[password; 3], &hashing);
    let fourth = four[14..23].to_vec();
    four.splice(14..14, fourth);
    four[10..14].copy_from_slice(&36u32.to_be_bytes());
    let size = u32::try_from(four.len()).unwrap();
    four[2..6].copy_from_slice(&size.to_be_bytes());
    assert_eq!(device.execute(&four)[6..10], [0, 0, 0x01, 0x44]);
    // An unbound session with nothing to authorize has an empty key, and may leave the HMAC out.
    let one = [block(CONTINUE | DECRYPT)];
    for short in [&[][..], &[0], &[0, 9, 1]] {
        assert_eq!(raw(&mut device, HASH, &one, short), 0x995, "{short:?}");
    }
    assert_eq!(raw(&mut device, HASH, &one, &hashing), 0);
}

#[test]
fn the_device_says_nothing_of_a_session_key_or_a_bound_auth_value() {
    let mut device = started();
    change_auth(&mut device, OWNER, &[], b"owner");
    let session = bound(&mut device, OWNER, b"owner", CFB);
    let said = format!("{device:?}");
    assert!(said.contains("Aes128Cfb"), "the session is in it");
    for secret in [b"owner".to_vec(), session.key] {
        assert!(!said.contains(&format!("{:?}", &secret[..4]).replace(']', "")));
    }
}

#[test]
fn a_bound_policy_session_uses_its_session_key_and_asks_for_no_more_than_its_policy() {
    let mut device = started();
    let policy = hash(&[
        &[0; 32],
        &POLICY_COMMAND_CODE.to_be_bytes(),
        &SIGN.to_be_bytes(),
    ]);
    let (key, name) = primary(&mut device, SIGNING & !0x40, b"key", &policy);
    // Bound to the very key it authorizes, which for a policy session leaves nothing out and adds nothing.
    let mut session = start(&mut device, key, b"key", 0x01, 0);
    let assert = [session.handle.to_be_bytes(), SIGN.to_be_bytes()].concat();
    open(&mut device, POLICY_COMMAND_CODE, &[], &assert).unwrap();
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: &[],
        value: &[],
    }];
    run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    )
    .unwrap();
    // Its session key is in the HMAC, so without it the authorization fails.
    open(&mut device, POLICY_COMMAND_CODE, &[], &assert).unwrap();
    session.key.clear();
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: &[],
        value: &[],
    }];
    let got = run(
        &mut device,
        SIGN,
        &[key],
        &[&name],
        &mut uses,
        &sign_parameters(),
    );
    assert_eq!(got.map(|_| ()), Err(0x9A2));
}

#[test]
fn lockout_auth_is_counted_against_itself_under_a_protected_binding() {
    let mut device = started();
    define(&mut device, INDEX, PROTECTED_INDEX, b"index");
    change_auth(&mut device, LOCKOUT, &[], b"lockout");
    let mut session = bound(&mut device, INDEX, b"index", 0);
    let lockout = LOCKOUT.to_be_bytes();
    let mut uses = [Use::Auth {
        session: &mut session,
        attributes: CONTINUE,
        key: b"wrong",
        value: b"wrong",
    }];
    let parameters = [3u32, 1000, 1000].map(u32::to_be_bytes).concat();
    let got = run(
        &mut device,
        DA_PARAMETERS,
        &[LOCKOUT],
        &[&lockout],
        &mut uses,
        &parameters,
    );
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 0);
    let got = with_password(
        &mut device,
        DA_PARAMETERS,
        &[LOCKOUT],
        b"lockout",
        &parameters,
    );
    assert_eq!(got, Err(0x921));
}

#[test]
fn a_trial_session_does_not_encrypt() {
    let mut device = started();
    let mut trial = start(&mut device, NULL, &[], 0x03, CFB);
    let mut uses = [extra(&mut trial, CONTINUE | ENCRYPT)];
    let got = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[8]));
    assert_eq!(got.map(|_| ()), Err(0x982));
}

/// The owner's authorization, its `authValue` being "owner".
fn authorizing(session: &mut Session) -> Use<'_> {
    Use::Auth {
        session,
        attributes: CONTINUE,
        key: b"owner",
        value: b"owner",
    }
}

#[test]
fn three_sessions_authorize_decrypt_and_encrypt() {
    let mut device = started();
    change_auth(&mut device, OWNER, &[], b"owner");
    let owner = owner_name();
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&SIGNING.to_be_bytes());
    template.extend(words(&[0, 0x0010, 0x0018, 0x000B, 0x0003, 0x0010, 0, 0]));
    let sensitive = [sized(b"key"), sized(&[])].concat();
    let parameters = [sized(&sensitive), sized(&template), sized(&[]), vec![0; 4]].concat();
    let mut a = unbound(&mut device, CFB);
    let mut b = unbound(&mut device, XOR);
    let mut c = unbound(&mut device, CFB);
    let check = |device: &mut Device, uses: &mut [Use<'_>]| {
        let reply = run(
            device,
            CREATE_PRIMARY,
            &[OWNER],
            &[&owner],
            uses,
            &parameters,
        )
        .unwrap();
        // outPublic is the template's head, whatever the key.
        assert_eq!(split(&reply.parameters).0[..8], template[..8]);
        open(device, FLUSH, &[], &reply.handles[0].to_be_bytes()).unwrap();
    };
    // Two more, one each way; the response of the second is encrypted with no authValue.
    let mut uses = [
        authorizing(&mut a),
        extra(&mut b, CONTINUE | DECRYPT),
        extra(&mut c, CONTINUE | ENCRYPT),
    ];
    check(&mut device, &mut uses);
    // One more that does both: its nonce is taken in once.
    let mut uses = [
        authorizing(&mut a),
        extra(&mut b, CONTINUE | DECRYPT | ENCRYPT),
    ];
    check(&mut device, &mut uses);
    // The first one decrypts, and only the other's nonce is added.
    let mut uses = [
        Use::Auth {
            session: &mut a,
            attributes: CONTINUE | DECRYPT,
            key: b"owner",
            value: b"owner",
        },
        extra(&mut c, CONTINUE | ENCRYPT),
    ];
    check(&mut device, &mut uses);
}

#[test]
fn a_bound_policy_session_that_asks_for_the_password_takes_it_with_the_session_key() {
    let mut device = started();
    let policy = hash(&[&[0; 32], &POLICY_AUTH_VALUE.to_be_bytes()]);
    let (key, name) = primary(&mut device, SIGNING & !0x40, b"key", &policy);
    let mut session = start(&mut device, key, b"key", 0x01, 0);
    let handle = session.handle;
    open(&mut device, POLICY_AUTH_VALUE, &[handle], &[]).unwrap();
    for (auth, expected) in [(&b""[..], Err(0x9A2)), (b"key", Ok(()))] {
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE,
            key: auth,
            value: auth,
        }];
        let got = run(
            &mut device,
            SIGN,
            &[key],
            &[&name],
            &mut uses,
            &sign_parameters(),
        );
        assert_eq!(got.map(|_| ()), expected);
    }
}

// Sealed data objects, `TPM2_Unseal`, `TPM2_ObjectChangeAuth`, `TPM2_StirRandom` and `TPM2_GetTestResult` with these
// sessions.

const CREATE: u32 = 0x153;
const LOAD: u32 = 0x157;
const CHANGE: u32 = 0x150;
const UNSEAL: u32 = 0x15E;
const STIR: u32 = 0x146;
const TEST_RESULT: u32 = 0x17C;

/// A sealed object that its password opens: `fixedTPM`, `fixedParent`, `userWithAuth` and `noDA`.
const SEALED: u32 = 0x0452;
const USER_WITH_AUTH: u32 = 0x0040;
const ADMIN_WITH_POLICY: u32 = 0x0080;
const DATA: &[u8] = b"the sealed data, long enough to take two blocks of a mask or of CFB";

/// A storage primary with the password "parent": its handle and Name.
fn storage(device: &mut Device) -> (u32, Vec<u8>) {
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&0x0003_0472u32.to_be_bytes());
    template.extend(words(&[
        0, 0x0006, 128, 0x0043, 0x0010, 0x0003, 0x0010, 0, 0,
    ]));
    let parameters = creation(b"parent", &[], &template);
    let mut uses = [Use::Pw(&[])];
    let reply = run(
        device,
        CREATE_PRIMARY,
        &[OWNER],
        &[],
        &mut uses,
        &parameters,
    )
    .unwrap();
    let handle = reply.handles[0];
    let (_, public) = open(device, READ_PUBLIC, &[handle], &[]).unwrap();
    (handle, split(split(&public).1).0.to_vec())
}

fn creation(auth: &[u8], data: &[u8], template: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(data)].concat();
    [sized(&sensitive), sized(template), sized(&[]), vec![0; 4]].concat()
}

fn sealed_template(attributes: u32, policy: &[u8]) -> Vec<u8> {
    let mut template = words(&[0x0008, 0x000B]);
    template.extend_from_slice(&attributes.to_be_bytes());
    template.extend(sized(policy));
    template.extend(words(&[0x0010, 0]));
    template
}

struct Object {
    handle: u32,
    name: Vec<u8>,
    public: Vec<u8>,
}

fn load(device: &mut Device, parent: u32, private: &[u8], public: &[u8]) -> Object {
    let parameters = [sized(private), sized(public)].concat();
    let mut uses = [Use::Pw(b"parent")];
    let reply = run(device, LOAD, &[parent], &[], &mut uses, &parameters).unwrap();
    Object {
        handle: reply.handles[0],
        name: split(&reply.parameters).0.to_vec(),
        public: public.to_vec(),
    }
}

/// A sealed child of `parent` that holds `DATA`.
fn sealed_object(
    device: &mut Device,
    parent: u32,
    attributes: u32,
    auth: &[u8],
    policy: &[u8],
) -> Object {
    let parameters = creation(auth, DATA, &sealed_template(attributes, policy));
    let mut uses = [Use::Pw(b"parent")];
    let reply = run(device, CREATE, &[parent], &[], &mut uses, &parameters).unwrap();
    let (private, rest) = split(&reply.parameters);
    load(device, parent, private, split(rest).0)
}

/// Loads the private area that `ObjectChangeAuth` answered with and unseals it with `auth`.
fn opens_with(device: &mut Device, parent: u32, object: &Object, private: &[u8], auth: &[u8]) {
    open(device, FLUSH, &[], &object.handle.to_be_bytes()).unwrap();
    let changed = load(device, parent, split(private).0, &object.public);
    let unsealed = with_password(device, UNSEAL, &[changed.handle], auth, &[]);
    assert_eq!(unsealed, Ok(sized(DATA)));
}

#[test]
fn object_change_auth_encrypts_both_ways_with_the_old_value() {
    for kind in [CFB, XOR] {
        let mut device = started();
        let (parent, parent_name) = storage(&mut device);
        let object = sealed_object(&mut device, parent, SEALED, b"old", &[]);
        let mut session = unbound(&mut device, kind);
        let new = sized(b"the new password");
        let handles = [object.handle, parent];
        // cpHash takes both Names, in the order of the handles.
        for names in [[&parent_name, &object.name], [&object.name, &object.name]] {
            let mut uses = [Use::Auth {
                session: &mut session,
                attributes: CONTINUE | DECRYPT | ENCRYPT,
                key: b"old",
                value: b"old",
            }];
            let names = [names[0].as_slice(), names[1]];
            let got = run(&mut device, CHANGE, &handles, &names, &mut uses, &new);
            assert_eq!(got.map(|_| ()), Err(0x9A2));
        }
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT | ENCRYPT,
            key: b"old",
            value: b"old",
        }];
        let names: [&[u8]; 2] = [&object.name, &parent_name];
        let reply = run(&mut device, CHANGE, &handles, &names, &mut uses, &new).unwrap();
        assert_ne!(reply.sent, new);
        assert_ne!(reply.received, reply.parameters);
        opens_with(
            &mut device,
            parent,
            &object,
            &reply.parameters,
            b"the new password",
        );
    }
}

#[test]
fn a_sealed_object_is_created_and_unsealed_without_its_data_in_the_clear() {
    for kind in [CFB, XOR] {
        let mut device = started();
        let (parent, parent_name) = storage(&mut device);
        let mut session = unbound(&mut device, kind);
        let template = sealed_template(SEALED, &[]);
        let parameters = creation(b"old", DATA, &template);
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT | ENCRYPT,
            key: b"parent",
            value: b"parent",
        }];
        let names: [&[u8]; 1] = [&parent_name];
        let reply = run(
            &mut device,
            CREATE,
            &[parent],
            &names,
            &mut uses,
            &parameters,
        )
        .unwrap();
        assert!(!reply.sent.windows(8).any(|w| w == &DATA[..8]));
        assert_ne!(reply.received, reply.parameters);
        let (private, rest) = split(&reply.parameters);
        let object = load(&mut device, parent, private, split(rest).0);

        let names: [&[u8]; 1] = [&object.name];
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | ENCRYPT,
            key: b"old",
            value: b"old",
        }];
        let reply = run(
            &mut device,
            UNSEAL,
            &[object.handle],
            &names,
            &mut uses,
            &[],
        )
        .unwrap();
        assert_eq!(reply.parameters, sized(DATA));
        assert_ne!(reply.received, sized(DATA));
        // Unseal has no parameter to decrypt.
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT,
            key: b"old",
            value: b"old",
        }];
        let none = sized(&[]);
        let got = run(
            &mut device,
            UNSEAL,
            &[object.handle],
            &names,
            &mut uses,
            &none,
        );
        assert_eq!(got.map(|_| ()), Err(0x982));
    }
}

#[test]
fn a_bound_session_takes_the_admin_role_where_user_with_auth_is_clear() {
    let mut device = started();
    let (parent, parent_name) = storage(&mut device);
    for (attributes, admin) in [
        (SEALED & !USER_WITH_AUTH, Ok(())),
        (SEALED | ADMIN_WITH_POLICY, Err(0x124)),
    ] {
        let object = sealed_object(&mut device, parent, attributes, b"old", &[]);
        let mut session = bound(&mut device, object.handle, b"old", CFB);
        let handles = [object.handle, parent];
        let names: [&[u8]; 2] = [&object.name, &parent_name];
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT | ENCRYPT,
            key: &[],
            value: b"old",
        }];
        let new = sized(b"new");
        let got = run(&mut device, CHANGE, &handles, &names, &mut uses, &new);
        match admin {
            Ok(()) => {
                let private = got.unwrap().parameters;
                // Being bound to it does not give the USER role back.
                let mut uses = [Use::Auth {
                    session: &mut session,
                    attributes: CONTINUE,
                    key: &[],
                    value: b"old",
                }];
                let names: [&[u8]; 1] = [&object.name];
                let got = run(
                    &mut device,
                    UNSEAL,
                    &[object.handle],
                    &names,
                    &mut uses,
                    &[],
                );
                assert_eq!(got.map(|_| ()), Err(0x99D));
                opens_password_refused(&mut device, parent, &object, &private);
            }
            Err(code) => {
                assert_eq!(got.map(|_| ()), Err(code));
                open(&mut device, FLUSH, &[], &object.handle.to_be_bytes()).unwrap();
            }
        }
        open(&mut device, FLUSH, &[], &session.handle.to_be_bytes()).unwrap();
    }
}

/// The new private area loads; `userWithAuth` is still CLEAR, and only the new value changes it again.
fn opens_password_refused(device: &mut Device, parent: u32, object: &Object, private: &[u8]) {
    open(device, FLUSH, &[], &object.handle.to_be_bytes()).unwrap();
    let changed = load(device, parent, split(private).0, &object.public);
    let handles = [changed.handle, parent];
    let again = |device: &mut Device, auth: &[u8]| {
        with_password(device, CHANGE, &handles, auth, &sized(b"x")).map(|_| ())
    };
    assert_eq!(again(device, b"old"), Err(0x9A2));
    assert_eq!(again(device, b"new"), Ok(()));
    open(device, FLUSH, &[], &changed.handle.to_be_bytes()).unwrap();
}

#[test]
fn a_policy_session_unseals_and_changes_auth_with_encryption() {
    let mut device = started();
    let (parent, parent_name) = storage(&mut device);
    for command in [UNSEAL, CHANGE] {
        let policy = hash(&[
            &[0; 32],
            &POLICY_COMMAND_CODE.to_be_bytes(),
            &command.to_be_bytes(),
        ]);
        // Neither the password of the USER role nor that of the ADMIN role.
        let attributes = (SEALED & !USER_WITH_AUTH) | ADMIN_WITH_POLICY;
        let object = sealed_object(&mut device, parent, attributes, b"old", &policy);
        let mut session = start(&mut device, NULL, &[], 0x01, CFB);
        let assert = [session.handle.to_be_bytes(), command.to_be_bytes()].concat();
        open(&mut device, POLICY_COMMAND_CODE, &[], &assert).unwrap();
        // It does not ask for the authValue, but encrypts with it.
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: ENCRYPT | if command == CHANGE { DECRYPT } else { 0 },
            key: &[],
            value: b"old",
        }];
        if command == UNSEAL {
            let names: [&[u8]; 1] = [&object.name];
            let reply = run(
                &mut device,
                UNSEAL,
                &[object.handle],
                &names,
                &mut uses,
                &[],
            );
            let reply = reply.unwrap();
            assert_eq!(reply.parameters, sized(DATA));
            assert_ne!(reply.received, sized(DATA));
            open(&mut device, FLUSH, &[], &object.handle.to_be_bytes()).unwrap();
        } else {
            let handles = [object.handle, parent];
            let names: [&[u8]; 2] = [&object.name, &parent_name];
            let new = sized(b"new");
            let reply = run(&mut device, CHANGE, &handles, &names, &mut uses, &new).unwrap();
            // adminWithPolicy leaves no password that would show the new value; that the area loads is what is seen.
            open(&mut device, FLUSH, &[], &object.handle.to_be_bytes()).unwrap();
            let changed = load(
                &mut device,
                parent,
                split(&reply.parameters).0,
                &object.public,
            );
            open(&mut device, FLUSH, &[], &changed.handle.to_be_bytes()).unwrap();
        }
    }
}

#[test]
fn only_a_wrong_auth_value_is_counted_for_a_protected_object() {
    let mut device = started();
    let (parent, parent_name) = storage(&mut device);
    // No noDA, and userWithAuth CLEAR.
    let object = sealed_object(&mut device, parent, 0x0012, b"old", &[]);
    let handles = [object.handle, parent];
    let names: [&[u8]; 2] = [&object.name, &parent_name];
    let new = sized(b"new");
    let mut session = unbound(&mut device, CFB);
    // The USER role is refused whatever is known, which is not a guess.
    let refused = with_password(&mut device, UNSEAL, &[object.handle], b"bad", &[]);
    assert_eq!(refused, Err(0x99D));
    assert_eq!(counter(&mut device), 0);
    for (auth, expected, failed) in [(&b"bad"[..], Err(0x98E), 1), (b"old", Ok(()), 1)] {
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT,
            key: auth,
            value: auth,
        }];
        let got = run(&mut device, CHANGE, &handles, &names, &mut uses, &new);
        assert_eq!(got.map(|_| ()), expected);
        assert_eq!(counter(&mut device), failed);
    }
    // A bound session with the wrong value has the wrong key, on either use of it.
    let mut wrong = bound(&mut device, object.handle, b"bad", CFB);
    let mut uses = [extra(&mut wrong, CONTINUE | DECRYPT)];
    let got = run(&mut device, STIR, &[], &[], &mut uses, &sized(b"entropy"));
    assert_eq!(got.map(|_| ()), Err(0x98E));
    assert_eq!(counter(&mut device), 2);
}

#[test]
fn stir_random_is_decrypted_and_the_test_result_encrypted() {
    for kind in [CFB, XOR] {
        let mut device = started();
        change_auth(&mut device, OWNER, &[], b"owner");
        let mut session = bound(&mut device, OWNER, b"owner", kind);
        let data = sized(&[0x11; 128]);
        let mut uses = [extra(&mut session, CONTINUE | DECRYPT)];
        let reply = run(&mut device, STIR, &[], &[], &mut uses, &data).unwrap();
        assert_ne!(reply.sent, data);
        // The length is that of the data, which is all that is not encrypted.
        let mut uses = [extra(&mut session, CONTINUE | DECRYPT)];
        let long = sized(&[0x11; 129]);
        let got = run(&mut device, STIR, &[], &[], &mut uses, &long);
        assert_eq!(got.map(|_| ()), Err(0x1D5));
        // outData is empty, so there is nothing to hide and testResult stays readable.
        let mut uses = [extra(&mut session, CONTINUE | ENCRYPT)];
        let reply = run(&mut device, TEST_RESULT, &[], &[], &mut uses, &[]).unwrap();
        assert_eq!(reply.parameters, [0, 0, 0, 0, 0x01, 0x53]);
        assert_eq!(reply.received, reply.parameters);
        for (command, attributes) in [(STIR, ENCRYPT), (TEST_RESULT, DECRYPT)] {
            let mut uses = [extra(&mut session, CONTINUE | attributes)];
            let got = run(&mut device, command, &[], &[], &mut uses, &data);
            assert_eq!(got.map(|_| ()), Err(0x982));
        }
    }
}

#[test]
fn every_truncation_and_octet_change_of_an_encrypted_change_of_auth_is_answered() {
    let mut device = started();
    let (parent, _) = storage(&mut device);
    let object = sealed_object(&mut device, parent, SEALED, b"old", &[]);
    let session = unbound(&mut device, XOR);
    // An unbound session has an empty key, so it needs no HMAC next to the password.
    let auth = [
        AuthorizationCommand {
            session_handle: PW,
            nonce: &[],
            attributes: 0,
            hmac: b"old",
        },
        AuthorizationCommand {
            session_handle: session.handle,
            nonce: &[],
            attributes: CONTINUE | DECRYPT | ENCRYPT,
            hmac: &[],
        },
    ];
    let good = command_octets(CHANGE, &[object.handle, parent], &auth, &sized(b"new"));
    for n in 0..good.len() {
        let mut cut = good[..n].to_vec();
        assert!(device.execute(&cut).len() >= 10);
        if n >= 6 {
            cut[2..6].copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
            let reply = device.execute(&cut);
            assert_ne!(reply[6..10], [0; 4], "{n}");
        }
    }
    for n in 0..good.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut changed = good.clone();
            changed[n] ^= flip;
            assert!(device.execute(&changed).len() >= 10);
        }
    }
    // The object is still there. A change may have ended the session, so another stands in.
    open(&mut device, FLUSH, &[], &session.handle.to_be_bytes()).ok();
    let again = unbound(&mut device, XOR);
    assert_eq!(again.handle, session.handle);
    let reply = device.execute(&good);
    assert_eq!(reply[6..10], [0; 4]);
}

// `TPM2_ECDH_ZGen` and `ECDH_KeyGen` with these sessions: `ring` is the other party.

/// `ZGen` takes its point encrypted and gives the shared one encrypted; `KeyGen` gives `zPoint` encrypted and the
/// ephemeral public point in the clear.
#[test]
fn a_shared_secret_crosses_only_encrypted() {
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
    use ring::rand::SystemRandom;

    for kind in [CFB, XOR] {
        let mut device = started();
        let mut template = words(&[0x0023, 0x000B]);
        template.extend_from_slice(&0x0002_0472_u32.to_be_bytes());
        template.extend(words(&[0, 0x0010, 0x0019, 0x000B, 0x0003, 0x0010, 0, 0]));
        let parameters = creation(b"pin", &[], &template);
        let mut uses = [Use::Pw(&[])];
        let made = run(
            &mut device,
            CREATE_PRIMARY,
            &[OWNER],
            &[],
            &mut uses,
            &parameters,
        )
        .unwrap();
        let handle = made.handles[0];
        let (_, public) = open(&mut device, READ_PUBLIC, &[handle], &[]).unwrap();
        let name = split(split(&public).1).0.to_vec();
        let area = split(&public).0;
        let tail = &area[area.len() - 68..];
        let ours = [&[4][..], &tail[2..34], &tail[36..]].concat();

        let rng = SystemRandom::new();
        let private = EphemeralPrivateKey::generate(&ECDH_P256, &rng).unwrap();
        let theirs = private.compute_public_key().unwrap().as_ref().to_vec();
        let point = sized(&[sized(&theirs[1..33]), sized(&theirs[33..])].concat());
        let mut session = unbound(&mut device, kind);
        let mut uses = [Use::Auth {
            session: &mut session,
            attributes: CONTINUE | DECRYPT | ENCRYPT,
            key: b"pin",
            value: b"pin",
        }];
        let names: [&[u8]; 1] = [&name];
        let reply = run(&mut device, 0x154, &[handle], &names, &mut uses, &point).unwrap();
        assert!(!reply.sent.windows(32).any(|w| w == &theirs[1..33]));
        assert_ne!(reply.received, reply.parameters);
        let peer = UnparsedPublicKey::new(&ECDH_P256, ours);
        let secret = agree_ephemeral(private, &peer, <[u8]>::to_vec).unwrap();
        assert_eq!(split(split(&reply.parameters).0).0, secret);
        assert!(!reply.received.windows(32).any(|w| w == secret));

        let mut session = unbound(&mut device, kind);
        let mut uses = [extra(&mut session, CONTINUE | ENCRYPT)];
        let reply = run(&mut device, 0x163, &[handle], &names, &mut uses, &[]).unwrap();
        let (z, made) = split(&reply.parameters);
        assert_ne!(split(&reply.received).0, z);
        assert_eq!(split(&reply.received).1, made);
        // What is in the clear is a point, and the one that was encrypted is what the key makes of it.
        let mut uses = [Use::Pw(b"pin")];
        let again = run(&mut device, 0x154, &[handle], &names, &mut uses, made).unwrap();
        assert_eq!(split(&again.parameters).0, z);
        // `KeyGen` has no first parameter to decrypt.
        let mut session = unbound(&mut device, kind);
        let mut uses = [extra(&mut session, CONTINUE | DECRYPT)];
        let got = run(
            &mut device,
            0x163,
            &[handle],
            &names,
            &mut uses,
            &sized(&[]),
        );
        assert_eq!(got.map(|_| ()), Err(0x982));
    }
}

// Salted sessions (Part 1 19.6, C.6 and 11.4.10.3). The caller's side is made here: ECDH by `ring`, `KDFe` over `sha2`
// and `KDFa` over `ring`'s HMAC, each from the formula in Part 1, and nothing of the derivation from the device.

/// `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA` and `decrypt`.
const AGREEMENT: u32 = 0x0002_0472;

/// `KDFe` for 256 bits (Part 1 11.4.10.3, equations (9) and (11)).
fn salt_kdfe(z: &[u8], party_u: &[u8], party_v: &[u8]) -> Vec<u8> {
    hash(&[&[0, 0, 0, 1], z, b"SECRET\0", party_u, party_v])
}

/// `sessionKey` (Part 1 19.6, equation (18)): `KDFa` of `authValue || salt`, one block.
fn session_key(auth: &[u8], salt: &[u8], nonce_tpm: &[u8], nonce_caller: &[u8]) -> Vec<u8> {
    let bits = 256u32.to_be_bytes();
    mac(
        &[auth, salt].concat(),
        &[&[0, 0, 0, 1], b"ATH\0", nonce_tpm, nonce_caller, &bits],
    )
}

/// The salt and the `encryptedSalt` for the key whose `TPMT_PUBLIC` this is.
fn salt_for(public: &[u8]) -> (Vec<u8>, Vec<u8>) {
    salt_with(public, None).unwrap()
}

/// The same, if the coordinate of the ephemeral point that `short` names, `x` (0) or `y` (1), begins with a zero
/// octet, which is then left out; otherwise nothing.
fn salt_with(public: &[u8], short: Option<usize>) -> Option<(Vec<u8>, Vec<u8>)> {
    use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
    use ring::rand::SystemRandom;

    let tail = &public[public.len() - 68..];
    let (x, y) = (&tail[2..34], &tail[36..]);
    let private = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).unwrap();
    let ours = private.compute_public_key().unwrap().as_ref().to_vec();
    let theirs = UnparsedPublicKey::new(&ECDH_P256, [&[4][..], x, y].concat());
    let z = agree_ephemeral(private, &theirs, <[u8]>::to_vec).unwrap();
    let mut sent = [&ours[1..33], &ours[33..]];
    if let Some(n) = short {
        sent[n] = sent[n].strip_prefix(&[0])?;
    }
    let encrypted = [sized(sent[0]), sized(sent[1])].concat();
    Some((salt_kdfe(&z, sent[0], x), encrypted))
}

fn salted_parameters(encrypted: &[u8], session_type: u8, kind: u8) -> Vec<u8> {
    [
        sized(&[0x5A; 16]),
        sized(encrypted),
        vec![session_type],
        symmetric_octets(kind),
        words(&[0x000B]),
    ]
    .concat()
}

/// A loaded or persistent key that a salt can be sent to: its handle and `TPMT_PUBLIC`.
struct SaltKey {
    handle: u32,
    public: Vec<u8>,
}

fn salt_key(device: &mut Device, handle: u32) -> SaltKey {
    let (_, reply) = open(device, READ_PUBLIC, &[handle], &[]).unwrap();
    SaltKey {
        handle,
        public: split(&reply).0.to_vec(),
    }
}

fn agreement_template(scheme: &[u16]) -> Vec<u8> {
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&AGREEMENT.to_be_bytes());
    template.extend(words(&[0, 0x0010]));
    template.extend(words(scheme));
    template.extend(words(&[0x0003, 0x0010, 0, 0]));
    template
}

/// A primary key-agreement key, with the scheme ECDH or none.
fn agreement_key(device: &mut Device, scheme: &[u16]) -> SaltKey {
    let parameters = creation(&[], &[], &agreement_template(scheme));
    let mut uses = [Use::Pw(&[])];
    let reply = run(
        device,
        CREATE_PRIMARY,
        &[OWNER],
        &[],
        &mut uses,
        &parameters,
    )
    .unwrap();
    salt_key(device, reply.handles[0])
}

fn storage_key(device: &mut Device) -> SaltKey {
    let (handle, _) = storage(device);
    salt_key(device, handle)
}

/// Starts a salted session, bound if `bind` names an entity, whose `authValue` is then `auth`.
fn salted(
    device: &mut Device,
    key: &SaltKey,
    bind: u32,
    auth: &[u8],
    session_type: u8,
    kind: u8,
) -> Session {
    let (salt, encrypted) = salt_for(&key.public);
    let parameters = salted_parameters(&encrypted, session_type, kind);
    let (handles, reply) = open(device, START, &[key.handle, bind], &parameters).unwrap();
    let nonce_tpm = split(&reply).0.to_vec();
    let key = session_key(auth, &salt, &nonce_tpm, &[0x5A; 16]);
    Session {
        handle: handles[0],
        nonce_tpm,
        nonce_caller: vec![0x5A; 16],
        key,
        kind,
        count: 0,
    }
}

fn contains(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|w| w == part)
}

/// Creates a primary signing key with `new` as its password through `session`, which authorizes the owner (who has
/// `owner` as its `authValue`, in the HMAC key unless the session is bound to it), and signs with the key.
fn creates_with_a_secret(
    device: &mut Device,
    session: &mut Session,
    owner_key: &[u8],
    owner: &[u8],
) {
    let new = b"a new password that must not travel"[..32].to_vec();
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&SIGNING.to_be_bytes());
    template.extend(words(&[0, 0x0010, 0x0018, 0x000B, 0x0003, 0x0010, 0, 0]));
    let parameters = creation(&new, &[], &template);
    let mut uses = [Use::Auth {
        session,
        attributes: CONTINUE | DECRYPT | ENCRYPT,
        key: owner_key,
        value: owner,
    }];
    let name = owner_name();
    let names: [&[u8]; 1] = [&name];
    let reply = run(
        device,
        CREATE_PRIMARY,
        &[OWNER],
        &names,
        &mut uses,
        &parameters,
    )
    .unwrap();
    assert!(!contains(&reply.sent, &new[..8]));
    assert_ne!(reply.received, reply.parameters);
    let made = reply.handles[0];
    let got = with_password(device, SIGN, &[made], &new, &sign_parameters());
    assert!(got.is_ok(), "{got:?}");
    open(device, FLUSH, &[], &made.to_be_bytes()).unwrap();
}

#[test]
fn a_salted_session_sends_a_new_keys_auth_value_secretly() {
    for kind in [CFB, XOR] {
        for which in 0..3 {
            let mut device = started();
            let key = match which {
                0 => storage_key(&mut device),
                1 => agreement_key(&mut device, &[0x0010]),
                _ => agreement_key(&mut device, &[0x0019, 0x000B]),
            };
            // Neither a binding nor the owner's authValue: the salt is all there is to the key.
            let mut session = salted(&mut device, &key, NULL, &[], 0x00, kind);
            creates_with_a_secret(&mut device, &mut session, &[], &[]);
            // And again, on the nonces that the first use left.
            creates_with_a_secret(&mut device, &mut session, &[], &[]);
        }
    }
}

#[test]
fn a_salted_and_bound_session_takes_both_into_its_key() {
    for kind in [CFB, XOR] {
        let mut device = started();
        change_auth(&mut device, OWNER, &[], b"owner-password");
        let template = agreement_template(&[0x0010]);
        let parameters = creation(&[], &[], &template);
        let mut uses = [Use::Pw(b"owner-password")];
        let reply = run(
            &mut device,
            CREATE_PRIMARY,
            &[OWNER],
            &[],
            &mut uses,
            &parameters,
        )
        .unwrap();
        let key = salt_key(&mut device, reply.handles[0]);
        // Bound to the entity it authorizes: the authValue is left out of the HMAC key.
        let auth = b"owner-password";
        let mut session = salted(&mut device, &key, OWNER, auth, 0x00, kind);
        creates_with_a_secret(&mut device, &mut session, &[], auth);
        // Salted and not bound: it is in.
        let mut session = salted(&mut device, &key, NULL, &[], 0x00, kind);
        creates_with_a_secret(&mut device, &mut session, auth, auth);
        // Bound to another entity, whose authValue is empty: in, too.
        let mut session = salted(&mut device, &key, 0, &[], 0x00, kind);
        creates_with_a_secret(&mut device, &mut session, auth, auth);
    }
}

/// The digest of a policy of one assertion, its command code and what it names.
fn one_assertion(assertion: &[u8]) -> Vec<u8> {
    hash(&[&[0; 32], assertion])
}

#[test]
fn a_salted_policy_session_uses_its_session_key() {
    let unseal_only = [POLICY_COMMAND_CODE.to_be_bytes(), UNSEAL.to_be_bytes()].concat();
    let with_value = POLICY_AUTH_VALUE.to_be_bytes().to_vec();
    for kind in [CFB, XOR] {
        for (assertion, asks) in [(&unseal_only, false), (&with_value, true)] {
            for bound in [false, true] {
                let mut device = started();
                let (parent, _) = storage(&mut device);
                let policy = one_assertion(assertion);
                let object = sealed_object(&mut device, parent, SEALED, b"pin", &policy);
                let key = salt_key(&mut device, parent);
                let (bind, auth): (u32, &[u8]) = if bound {
                    (object.handle, b"pin")
                } else {
                    (NULL, &[])
                };
                let mut session = salted(&mut device, &key, bind, auth, 0x01, kind);
                let code = if asks {
                    POLICY_AUTH_VALUE
                } else {
                    POLICY_COMMAND_CODE
                };
                open(&mut device, code, &[session.handle], &assertion[4..]).unwrap();
                // A policy session is never bound, so the authValue is in the HMAC key whenever it is asked for.
                let in_key: &[u8] = if asks { b"pin" } else { &[] };
                let mut uses = [Use::Auth {
                    session: &mut session,
                    attributes: CONTINUE | ENCRYPT,
                    key: in_key,
                    value: b"pin",
                }];
                let names: [&[u8]; 1] = [&object.name];
                let handles = [object.handle];
                let reply = run(&mut device, UNSEAL, &handles, &names, &mut uses, &[]).unwrap();
                assert_eq!(reply.parameters, sized(DATA));
                assert!(!contains(&reply.received, &DATA[..8]));
            }
        }
    }
}

#[test]
fn a_session_that_only_encrypts_is_salted_with_a_loaded_or_persistent_key() {
    let mut device = started();
    let (parent, _) = storage(&mut device);
    // A storage key that is a child, whose private key comes out of its private area.
    let mut template = words(&[0x0023, 0x000B]);
    template.extend_from_slice(&0x0003_0472_u32.to_be_bytes());
    template.extend(words(&[
        0, 0x0006, 128, 0x0043, 0x0010, 0x0003, 0x0010, 0, 0,
    ]));
    let agreement = agreement_template(&[0x0010]);
    let mut children = Vec::new();
    for template in [template, agreement] {
        let parameters = creation(&[], &[], &template);
        let mut uses = [Use::Pw(b"parent")];
        let made = run(&mut device, CREATE, &[parent], &[], &mut uses, &parameters).unwrap();
        let (private, rest) = split(&made.parameters);
        let child = load(&mut device, parent, private, split(rest).0);
        children.push(child.handle);
    }
    let persistent = 0x8100_0001_u32;
    with_password(
        &mut device,
        EVICT,
        &[OWNER, parent],
        &[],
        &persistent.to_be_bytes(),
    )
    .unwrap();
    for handle in [children[0], children[1], persistent] {
        let key = salt_key(&mut device, handle);
        let mut session = salted(&mut device, &key, NULL, &[], 0x00, CFB);
        let mut uses = [extra(&mut session, CONTINUE | ENCRYPT)];
        let reply = run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[32])).unwrap();
        assert_ne!(reply.received, reply.parameters, "{handle:#x}");
        // The response HMAC has been checked; and the device's octets are under the key made here.
        open(&mut device, FLUSH, &[], &session.handle.to_be_bytes()).unwrap();
    }
}

#[test]
fn a_salt_that_is_not_the_one_sent_fails_the_first_authorization() {
    let mut device = started();
    let key = agreement_key(&mut device, &[0x0010]);
    define(&mut device, INDEX, PROTECTED_INDEX, b"right");
    let exempt = primary(&mut device, SIGNING, b"pin", &[]);
    let index = index_name(&mut device, INDEX);
    let cases: [(u32, &[u8], &[u8], u32); 2] = [
        (exempt.0, &exempt.1, b"pin", 0x9A2),
        (INDEX, &index, b"right", 0x98E),
    ];
    for (entity, name, auth, expected) in cases {
        let (handles, number, parameters) = if entity == INDEX {
            ([INDEX, INDEX].to_vec(), NV_WRITE, write_parameters(b"data"))
        } else {
            ([entity].to_vec(), SIGN, sign_parameters())
        };
        let names = vec![name; handles.len()];
        // The wrong salt, and no salt at all: the HMAC may not then be left out either.
        for (wrong, key_of_authorization) in [(vec![1; 32], auth), (Vec::new(), &[][..])] {
            let mut session = salted(&mut device, &key, NULL, &[], 0x00, CFB);
            session.key = wrong;
            let mut uses = [Use::Auth {
                session: &mut session,
                attributes: CONTINUE,
                key: key_of_authorization,
                value: auth,
            }];
            let got = run(
                &mut device,
                number,
                &handles,
                &names,
                &mut uses,
                &parameters,
            );
            assert_eq!(got.map(|_| ()), Err(expected));
            open(&mut device, FLUSH, &[], &session.handle.to_be_bytes()).unwrap();
        }
    }
    assert_eq!(counter(&mut device), 2);
}

#[test]
fn a_salt_or_salt_key_that_will_not_do_is_refused() {
    let mut device = started();
    let key = agreement_key(&mut device, &[0x0010]);
    let (_, good) = salt_for(&key.public);
    let x = split(&good).0.to_vec();
    let y = split(split(&good).1).0.to_vec();
    let mut off = y.clone();
    off[31] ^= 1;
    let point = |x: &[u8], y: &[u8]| [sized(x), sized(y)].concat();
    let values = [
        Vec::new(),
        point(&x, &off),
        // Not below the field prime.
        point(&[0xFF; 32], &y),
        // Not a point: too long a coordinate, one coordinate, an octet short.
        point(&[&[0][..], &x].concat(), &y[1..]),
        sized(&x),
        good[..good.len() - 1].to_vec(),
    ];
    for encrypted in values {
        let parameters = salted_parameters(&encrypted, 0, 0);
        let got = open(&mut device, START, &[key.handle, NULL], &parameters);
        assert_eq!(got, Err(0x2C4), "{encrypted:?}");
    }
    let parameters = salted_parameters(&[1; 69], 0, 0);
    let got = open(&mut device, START, &[key.handle, NULL], &parameters);
    assert_eq!(got, Err(0x2D5));
    // A salt with no key to take it.
    let parameters = salted_parameters(&good, 0, 0);
    let got = open(&mut device, START, &[NULL, NULL], &parameters);
    assert_eq!(got, Err(0x2C4));

    // A signing key has no decrypt attribute.
    let (signing, _) = primary(&mut device, SIGNING, &[], &[]);
    let signing = salt_key(&mut device, signing);
    let (_, encrypted) = salt_for(&signing.public);
    let parameters = salted_parameters(&encrypted, 0, 0);
    let got = open(&mut device, START, &[signing.handle, NULL], &parameters);
    assert_eq!(got, Err(0x182));
    // An empty salt is said before that, and a short nonce before either.
    let empty = salted_parameters(&[], 0, 0);
    let got = open(&mut device, START, &[signing.handle, NULL], &empty);
    assert_eq!(got, Err(0x2C4));
    let short = [sized(&[0; 15]), empty[18..].to_vec()].concat();
    let got = open(&mut device, START, &[signing.handle, NULL], &short);
    assert_eq!(got, Err(0x1D5));

    // Its public part, loaded on its own.
    let mut area = signing.public.clone();
    area[4..8].copy_from_slice(&0x0004_0440u32.to_be_bytes());
    open(&mut device, FLUSH, &[], &signing.handle.to_be_bytes()).unwrap();
    let load = [sized(&[]), sized(&area), NULL.to_be_bytes().to_vec()].concat();
    let public_only = open(&mut device, LOAD_EXTERNAL, &[], &load).unwrap().0[0];
    let got = open(&mut device, START, &[public_only, NULL], &parameters);
    assert_eq!(got, Err(0x18B));

    // Not an asymmetric key: a hash sequence, and below a sealed object.
    let sequence = words(&[0, 0x000B]);
    let sequence = open(&mut device, HASH_START, &[], &sequence).unwrap().0[0];
    let got = open(&mut device, START, &[sequence, NULL], &parameters);
    assert_eq!(got, Err(0x19C));
    // And that is said before an empty salt is.
    let got = open(&mut device, START, &[sequence, NULL], &empty);
    assert_eq!(got, Err(0x19C));
    open(&mut device, FLUSH, &[], &sequence.to_be_bytes()).unwrap();

    // A handle that names no object is answered for before bind and the parameters.
    for (handle, expected) in [
        (OWNER, 0x184),
        (INDEX, 0x184),
        (0x8000_0002, 0x910),
        (0x8100_0000, 0x18B),
    ] {
        for bind in [NULL, 0x8100_0000] {
            let got = open(&mut device, START, &[handle, bind], &empty);
            assert_eq!(got, Err(expected), "{handle:#x}");
        }
    }
    // With a salt key that will do, bind is looked at.
    let got = open(&mut device, START, &[key.handle, 0x8100_0000], &parameters);
    assert_eq!(got, Err(0x28B));

    // None of that took a session slot.
    for _ in 0..3 {
        salted(&mut device, &key, NULL, &[], 0x00, CFB);
    }
}

#[test]
fn a_sealed_object_is_no_salt_key_and_every_cut_or_changed_start_is_answered() {
    let mut device = started();
    let (parent, _) = storage(&mut device);
    let sealed = sealed_object(&mut device, parent, SEALED, b"old", &[]);
    let key = salt_key(&mut device, parent);
    let (_, encrypted) = salt_for(&key.public);
    let parameters = salted_parameters(&encrypted, 0, 0);
    let got = open(&mut device, START, &[sealed.handle, NULL], &parameters);
    assert_eq!(got, Err(0x19C));
    let empty = salted_parameters(&[], 0, 0);
    let got = open(&mut device, START, &[sealed.handle, NULL], &empty);
    assert_eq!(got, Err(0x19C));

    let good = command_octets(START, &[parent, NULL], &[], &parameters);
    for n in 6..good.len() {
        let mut cut = good[..n].to_vec();
        cut[2..6].copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
        assert_ne!(device.execute(&cut)[6..10], [0; 4], "{n}");
    }
    for n in 0..good.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut changed = good.clone();
            changed[n] ^= flip;
            let reply = device.execute(&changed);
            assert!(reply.len() >= 10);
            // A session that did start is flushed, so that the slots are not what answers.
            if reply.len() > 14 && reply[6..10] == [0; 4] {
                let session: [u8; 4] = reply[10..14].try_into().unwrap();
                open(&mut device, FLUSH, &[], &session).ok();
            }
        }
    }
}

/// One ephemeral point in 256 has an `x`, and one in 256 a `y`, that begins with a zero octet, which may then be left
/// out. `KDFe` takes `x` as it was sent, and an octet after the point is refused also where the whole is no longer
/// than a point can be.
#[test]
fn a_coordinate_may_leave_out_its_leading_zero() {
    let mut device = started();
    let key = agreement_key(&mut device, &[0x0010]);
    for which in [0, 1] {
        // Ten thousand points without such a coordinate do not happen.
        let (salt, encrypted) = (0..10_000)
            .find_map(|_| salt_with(&key.public, Some(which)))
            .unwrap();
        assert_eq!(encrypted.len(), 67);
        let over = [encrypted.clone(), vec![0]].concat();
        let parameters = salted_parameters(&over, 0, 0);
        let got = open(&mut device, START, &[key.handle, NULL], &parameters);
        assert_eq!(got, Err(0x2C4));
        let parameters = salted_parameters(&encrypted, 0, CFB);
        let (handles, reply) = open(&mut device, START, &[key.handle, NULL], &parameters).unwrap();
        let nonce_tpm = split(&reply).0.to_vec();
        let mut session = Session {
            handle: handles[0],
            key: session_key(&[], &salt, &nonce_tpm, &[0x5A; 16]),
            nonce_tpm,
            nonce_caller: vec![0x5A; 16],
            kind: CFB,
            count: 0,
        };
        let mut uses = [extra(&mut session, CONTINUE | ENCRYPT)];
        run(&mut device, RANDOM, &[], &[], &mut uses, &words(&[32])).unwrap();
    }
}
