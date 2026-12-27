//! `TPM2_ECDH_ZGen` and `TPM2_ECDH_KeyGen`, with `tpmkit` framing the commands and `ring` computing the shared secret.
//!
//! `ring` is another implementation of ECDH than the one in the device; it gives the x coordinate only, so the whole point
//! is compared with the published one of RFC 5903 inside the crate. Templates are laid out here from Part 2 and response
//! codes are written out from Part 2 Table 16. Nothing is a result about any other TPM.

use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::rand::SystemRandom;
use sha2::{Digest, Sha256};
use tpmkit::constants::{CommandCode, PermanentHandle, SessionType, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;

const ZGEN: u32 = 0x154;
const KEYGEN: u32 = 0x163;

/// `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA` and `decrypt`.
const AGREEMENT: u32 = 0x0002_0472;
const PROTECTED: u32 = 0x0002_0072;
/// The same with `userWithAuth` CLEAR.
const BY_POLICY: u32 = 0x0002_0432;
const STORAGE: u32 = 0x0003_0472;
const SIGNING: u32 = 0x0004_0472;

/// Scheme and its hash, as words of a `TPMT_PUBLIC`.
const ECDH: &[u16] = &[0x0019, 0x000B];
const NONE: &[u16] = &[0x0010];

fn sized(contents: &[u8]) -> Vec<u8> {
    let length = u16::try_from(contents.len()).unwrap().to_be_bytes();
    [&length[..], contents].concat()
}

fn words(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn take_sized(r: &mut Reader<'_>) -> Vec<u8> {
    let n = usize::from(r.u16().unwrap());
    r.bytes(n).unwrap().to_vec()
}

/// An ECC P-256 template: the symmetric algorithm, the scheme and an empty point.
fn template(attributes: u32, policy: &[u8], symmetric: &[u16], scheme: &[u16]) -> Vec<u8> {
    [
        words(&[0x0023, 0x000B]),
        attributes.to_be_bytes().to_vec(),
        sized(policy),
        words(symmetric),
        words(scheme),
        words(&[0x0003, 0x0010]),
        sized(&[]),
        sized(&[]),
    ]
    .concat()
}

fn agreement(attributes: u32, scheme: &[u16]) -> Vec<u8> {
    template(attributes, &[], NONE, scheme)
}

fn creation(auth: &[u8], public: &[u8]) -> Vec<u8> {
    let sensitive = [sized(auth), sized(&[])].concat();
    [sized(&sensitive), sized(public), sized(&[]), vec![0; 4]].concat()
}

struct Reply {
    handles: Vec<u32>,
    parameters: Vec<u8>,
}

/// One command, with no session or with this one.
fn exchange(
    device: &mut Device,
    code: u32,
    handles: &[u32],
    session: Option<(u32, &[u8])>,
    parameters: &[u8],
) -> Result<Reply, u32> {
    let limits = FramingLimits::unbounded();
    let auth: Vec<AuthorizationCommand<'_>> = session
        .iter()
        .map(|&(session_handle, hmac)| AuthorizationCommand {
            session_handle,
            nonce: &[],
            attributes: u8::from(session_handle != PermanentHandle::RS_PW.0),
            hmac,
        })
        .collect();
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = [0; 1024];
    let code = CommandCode(code);
    let n = build_command(&mut command, tag, code, handles, &auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let returns = usize::from([0x131, 0x157, 0x167, 0x176].contains(&code.0));
    match parse_response(&reply, returns, &limits).unwrap() {
        Response::Success(s) => Ok(Reply {
            handles: s.handles.iter().collect(),
            parameters: s.parameters.to_vec(),
        }),
        Response::Error(e) => Err(e.code.0),
    }
}

fn with_password(
    device: &mut Device,
    code: u32,
    handles: &[u32],
    password: &[u8],
    parameters: &[u8],
) -> Result<Reply, u32> {
    let session = (PermanentHandle::RS_PW.0, password);
    exchange(device, code, handles, Some(session), parameters)
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, 0x144, &[], None, &clear).unwrap();
    device
}

struct Key {
    handle: u32,
    public: Vec<u8>,
}

impl Key {
    /// `x` and `y`, the two sized buffers that end a `TPMT_PUBLIC`, as an uncompressed point.
    fn point(&self) -> Vec<u8> {
        let tail = &self.public[self.public.len() - 68..];
        [&[4][..], &tail[2..34], &tail[36..]].concat()
    }
}

fn primary(device: &mut Device, public: &[u8], auth: &[u8]) -> Result<Key, u32> {
    let reply = with_password(device, 0x131, &[OWNER], &[], &creation(auth, public))?;
    Ok(Key {
        handle: reply.handles[0],
        public: take_sized(&mut Reader::new(&reply.parameters)),
    })
}

/// A child of `parent`, created and loaded, and its private area.
fn child(device: &mut Device, parent: u32, public: &[u8], auth: &[u8]) -> (Key, Vec<u8>) {
    let made = with_password(device, 0x153, &[parent], &[], &creation(auth, public)).unwrap();
    let mut r = Reader::new(&made.parameters);
    let private = take_sized(&mut r);
    let public = take_sized(&mut r);
    let parameters = [sized(&private), sized(&public)].concat();
    let handle = with_password(device, 0x157, &[parent], &[], &parameters)
        .unwrap()
        .handles[0];
    (Key { handle, public }, private)
}

/// A `TPM2B_ECC_POINT`.
fn ecc_point(x: &[u8], y: &[u8]) -> Vec<u8> {
    sized(&[sized(x), sized(y)].concat())
}

/// The two coordinates of the next `TPM2B_ECC_POINT`, each of 32 octets.
fn read_point(r: &mut Reader<'_>) -> (Vec<u8>, Vec<u8>) {
    let area = take_sized(r);
    let mut r = Reader::new(&area);
    let point = (take_sized(&mut r), take_sized(&mut r));
    r.finish().unwrap();
    assert_eq!((point.0.len(), point.1.len()), (32, 32));
    point
}

/// A key pair of `ring`'s: the private half and the uncompressed public point.
fn pair() -> (EphemeralPrivateKey, Vec<u8>) {
    let private = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).unwrap();
    let public = private.compute_public_key().unwrap().as_ref().to_vec();
    (private, public)
}

/// The x coordinate of the shared point as `ring` computes it.
fn shared(private: EphemeralPrivateKey, point: Vec<u8>) -> Vec<u8> {
    let peer = UnparsedPublicKey::new(&ECDH_P256, point);
    agree_ephemeral(private, &peer, <[u8]>::to_vec).unwrap()
}

fn z_gen(
    device: &mut Device,
    handle: u32,
    password: &[u8],
    point: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), u32> {
    let reply = with_password(device, ZGEN, &[handle], password, point)?;
    let mut r = Reader::new(&reply.parameters);
    let out = read_point(&mut r);
    r.finish().unwrap();
    Ok(out)
}

/// A point of another party's, with what that party needs to compute the secret with `key`.
fn peer() -> (EphemeralPrivateKey, Vec<u8>) {
    let (private, public) = pair();
    (private, ecc_point(&public[1..33], &public[33..]))
}

/// `ZGen` of the key gives the secret that `ring` computes from the other half.
fn agrees(device: &mut Device, key: &Key, password: &[u8]) {
    let (private, point) = peer();
    let (x, _) = z_gen(device, key.handle, password, &point).unwrap();
    assert_eq!(x, shared(private, key.point()));
}

#[test]
fn primary_child_and_persistent_keys_agree_with_an_independent_library() {
    let mut device = started();
    let top = primary(&mut device, &agreement(AGREEMENT, ECDH), &[]).unwrap();
    agrees(&mut device, &top, &[]);
    // With no scheme in the key.
    let unnamed = primary(&mut device, &agreement(AGREEMENT, NONE), b"pin").unwrap();
    assert_ne!(top.point(), unnamed.point());
    agrees(&mut device, &unnamed, b"pin");
    let flush = unnamed.handle.to_be_bytes();
    exchange(&mut device, 0x165, &[], None, &flush).unwrap();

    let storage = template(STORAGE, &[], &[0x0006, 128, 0x0043], NONE);
    let parent = primary(&mut device, &storage, &[]).unwrap();
    exchange(&mut device, 0x165, &[], None, &top.handle.to_be_bytes()).unwrap();
    let (key, private) = child(
        &mut device,
        parent.handle,
        &agreement(AGREEMENT, ECDH),
        b"pin",
    );
    agrees(&mut device, &key, b"pin");
    assert!(!private.windows(3).any(|w| w == b"pin"));

    let read = exchange(&mut device, 0x173, &[key.handle], None, &[]).unwrap();
    assert_eq!(take_sized(&mut Reader::new(&read.parameters)), key.public);

    let persistent: u32 = 0x8100_0001;
    let handles = [OWNER, key.handle];
    with_password(&mut device, 0x120, &handles, &[], &persistent.to_be_bytes()).unwrap();
    let kept = Key {
        handle: persistent,
        public: key.public,
    };
    exchange(&mut device, 0x165, &[], None, &key.handle.to_be_bytes()).unwrap();
    agrees(&mut device, &kept, b"pin");
    // A power cycle leaves the persistent key.
    device.tpm_init();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, 0x144, &[], None, &clear).unwrap();
    agrees(&mut device, &kept, b"pin");
}

#[test]
fn key_gen_gives_a_point_and_the_secret_an_independent_library_computes_from_it() {
    let mut device = started();
    let (private, public) = pair();
    // A public key on its own, of the other party, as LoadExternal takes it: a signing key.
    let mut area = template(0x0004_0040, &[], NONE, NONE);
    area.truncate(area.len() - 4);
    area.extend([sized(&public[1..33]), sized(&public[33..])].concat());
    let load = [sized(&[]), sized(&area), OWNER.to_be_bytes().to_vec()].concat();
    let handle = exchange(&mut device, 0x167, &[], None, &load)
        .unwrap()
        .handles[0];

    let reply = exchange(&mut device, KEYGEN, &[handle], None, &[]).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let z = read_point(&mut r);
    let made = read_point(&mut r);
    r.finish().unwrap();
    assert_eq!(z.0, shared(private, [&[4][..], &made.0, &made.1].concat()));
    // Another call, another ephemeral key.
    let again = exchange(&mut device, KEYGEN, &[handle], None, &[]).unwrap();
    assert_ne!(again.parameters, reply.parameters);
}

/// What `KeyGen` computes from a key's public point, `ZGen` computes from the ephemeral one: both coordinates.
#[test]
fn z_gen_recovers_what_key_gen_made() {
    let mut device = started();
    let key = primary(&mut device, &agreement(AGREEMENT, ECDH), &[]).unwrap();
    let reply = exchange(&mut device, KEYGEN, &[key.handle], None, &[]).unwrap();
    let mut r = Reader::new(&reply.parameters);
    let z = read_point(&mut r);
    let made = read_point(&mut r);
    let out = z_gen(&mut device, key.handle, &[], &ecc_point(&made.0, &made.1));
    assert_eq!(out, Ok(z));
}

#[test]
fn key_gen_takes_any_ecc_key_and_nothing_else() {
    let mut device = started();
    let storage = template(STORAGE, &[], &[0x0006, 128, 0x0043], NONE);
    let signing = template(SIGNING, &[], NONE, &[0x0018, 0x000B]);
    for public in [storage, signing] {
        let key = primary(&mut device, &public, b"not asked for").unwrap();
        assert!(exchange(&mut device, KEYGEN, &[key.handle], None, &[]).is_ok());
    }
    // An HMAC key.
    let hmac = [
        words(&[0x0008, 0x000B]),
        SIGNING.to_be_bytes().to_vec(),
        words(&[0, 0x0005, 0x000B, 0]),
    ]
    .concat();
    let key = primary(&mut device, &hmac, &[]).unwrap();
    let refused = exchange(&mut device, KEYGEN, &[key.handle], None, &[]);
    assert_eq!(refused.err(), Some(0x19C));
    let cases: [(u32, &[u8], u32); 4] = [
        (0x8000_0002, &[0], 0x095),
        (0x8100_0009, &[], 0x18B),
        (OWNER, &[], 0x184),
        (0x8000_0007, &[], 0x910),
    ];
    for (handle, parameters, code) in cases {
        let refused = exchange(&mut device, KEYGEN, &[handle], None, parameters);
        assert_eq!(refused.err(), Some(code), "{handle:#x}");
    }
    // A session that neither encrypts nor audits has no place.
    let refused = with_password(&mut device, KEYGEN, &[key.handle], &[], &[]);
    assert_eq!(refused.err(), Some(0x98B));
}

#[test]
fn only_an_unrestricted_decryption_key_does_z_gen() {
    let mut device = started();
    let (_, point) = peer();
    let storage = template(STORAGE, &[], &[0x0006, 128, 0x0043], NONE);
    let signing = template(SIGNING, &[], NONE, &[0x0018, 0x000B]);
    for public in [storage, signing] {
        let key = primary(&mut device, &public, &[]).unwrap();
        let refused = z_gen(&mut device, key.handle, &[], &point);
        assert_eq!(refused, Err(0x182));
        exchange(&mut device, 0x165, &[], None, &key.handle.to_be_bytes()).unwrap();
    }
    // Not an ECC key.
    let hmac = [
        words(&[0x0008, 0x000B]),
        SIGNING.to_be_bytes().to_vec(),
        words(&[0, 0x0005, 0x000B, 0]),
    ]
    .concat();
    let key = primary(&mut device, &hmac, &[]).unwrap();
    assert_eq!(z_gen(&mut device, key.handle, &[], &point), Err(0x19C));
    // A public key on its own has no private part and no authorization.
    let (_, public) = pair();
    let mut area = template(0x0004_0040, &[], NONE, NONE);
    area.truncate(area.len() - 4);
    area.extend([sized(&public[1..33]), sized(&public[33..])].concat());
    let load = [sized(&[]), sized(&area), OWNER.to_be_bytes().to_vec()].concat();
    let handle = exchange(&mut device, 0x167, &[], None, &load)
        .unwrap()
        .handles[0];
    assert_eq!(z_gen(&mut device, handle, &[], &point), Err(0x12F));
    // And a key-agreement key neither signs nor verifies.
    let key = primary(&mut device, &agreement(AGREEMENT, ECDH), &[]).unwrap();
    let digest = [
        sized(&[5; 32]),
        words(&[0x0010, 0x8024]),
        NULL.to_be_bytes().to_vec(),
        sized(&[]),
    ]
    .concat();
    let signed = with_password(&mut device, 0x15D, &[key.handle], &[], &digest);
    assert_eq!(signed.err(), Some(0x19C));
    let signature = [
        sized(&[5; 32]),
        words(&[0x0018, 0x000B]),
        sized(&[1]),
        sized(&[1]),
    ]
    .concat();
    let verified = exchange(&mut device, 0x177, &[key.handle], None, &signature);
    assert_eq!(verified.err(), Some(0x182));

    assert_eq!(z_gen(&mut device, 0x8000_0007, &[], &point), Err(0x910));
    let bare = exchange(&mut device, ZGEN, &[key.handle], None, &point);
    assert_eq!(bare.err(), Some(0x125));
}

#[test]
fn a_point_that_is_not_on_the_curve_is_refused() {
    let mut device = started();
    let key = primary(&mut device, &agreement(AGREEMENT, ECDH), &[]).unwrap();
    let (_, public) = pair();
    let (x, y) = (&public[1..33], &public[33..]);
    // The prime of the field, FIPS 186 and SEC 2: 2^256 - 2^224 + 2^192 + 2^96 - 1.
    let mut prime = [0; 32];
    prime[..4].fill(0xFF);
    prime[7] = 1;
    prime[20..].fill(0xFF);
    let mut off = y.to_vec();
    off[31] ^= 1;
    let cases: [(&[u8], &[u8]); 8] = [
        (x, &off),
        (y, x),
        (&[0; 32], &[0; 32]),
        (&[], &[]),
        (x, &[]),
        (&[1], &[1]),
        (&prime, y),
        (&[0xFF; 32], &[0xFF; 32]),
    ];
    for (x, y) in cases {
        let refused = z_gen(&mut device, key.handle, &[], &ecc_point(x, y));
        assert_eq!(refused, Err(0x1E7), "{x:x?} {y:x?}");
    }
    // Every single bit of a good point.
    let good = ecc_point(x, y);
    assert!(z_gen(&mut device, key.handle, &[], &good).is_ok());
    for bit in (4 * 8..36 * 8).chain(38 * 8..70 * 8) {
        let mut point = good.clone();
        point[bit / 8] ^= 1 << (bit % 8);
        let refused = z_gen(&mut device, key.handle, &[], &point);
        assert_eq!(refused, Err(0x1E7), "bit {bit}");
    }
}

#[test]
fn a_malformed_point_is_answered_by_what_is_wrong() {
    let mut device = started();
    let key = primary(&mut device, &agreement(AGREEMENT, ECDH), &[]).unwrap();
    let (_, good) = peer();
    let (size, insufficient) = (0x1D5, 0x1DA);
    for length in 0..good.len() {
        let refused = z_gen(&mut device, key.handle, &[], &good[..length]);
        assert_eq!(refused, Err(insufficient), "{length}");
    }
    let longer = [&good[..], &[0]].concat();
    assert_eq!(z_gen(&mut device, key.handle, &[], &longer), Err(0x095));
    let inner = &good[2..];
    let cases = [
        // The size says less, or more, than the two coordinates take.
        sized(&inner[..inner.len() - 1]),
        sized(&[inner, &[0]].concat()),
        sized(&[]),
        // A coordinate of 33 octets, of which the first is zero.
        ecc_point(&[&[0], &inner[2..34]].concat(), &inner[36..]),
        ecc_point(&inner[2..34], &[&[0], &inner[36..]].concat()),
    ];
    for point in cases {
        let refused = z_gen(&mut device, key.handle, &[], &point);
        assert_eq!(refused, Err(size), "{point:x?}");
    }
}

#[test]
fn templates_of_another_shape_are_refused() {
    let mut device = started();
    let aes: &[u16] = &[0x0006, 128, 0x0043];
    let cases = [
        // ECDSA on a decryption key, ECDH on a signing key, ECMQV.
        (agreement(AGREEMENT, &[0x0018, 0x000B]), 0x2D2),
        (template(SIGNING, &[], NONE, ECDH), 0x2D2),
        (agreement(AGREEMENT, &[0x001D, 0x000B]), 0x2D2),
        (agreement(AGREEMENT, &[0x0019, 0x000C]), 0x2C3),
        (template(AGREEMENT, &[], aes, ECDH), 0x2D6),
        // A parent names no scheme.
        (template(STORAGE, &[], aes, ECDH), 0x2D2),
        // Signing and decrypting, restricted without being a parent's shape, and no `userWithAuth` or policy bit of
        // another kind.
        (agreement(AGREEMENT | 0x0004_0000, NONE), 0x2C2),
        (agreement(AGREEMENT & !0x20, NONE), 0x2C2),
        (agreement(AGREEMENT | 0x80, NONE), 0x2C2),
        (template(AGREEMENT, &[1; 20], NONE, ECDH), 0x2D5),
    ];
    for (public, code) in cases {
        let refused = primary(&mut device, &public, &[]).map(|k| k.handle);
        assert_eq!(refused, Err(code), "{public:x?}");
    }
}

#[test]
fn a_wrong_password_is_refused_and_counts_for_a_key_without_no_da() {
    let mut device = started();
    let (_, point) = peer();
    let exempt = primary(&mut device, &agreement(AGREEMENT, ECDH), b"pin").unwrap();
    let counted = primary(&mut device, &agreement(PROTECTED, ECDH), b"pin").unwrap();
    let failed = |device: &mut Device| {
        // TPM_CAP_TPM_PROPERTIES, TPM_PT_LOCKOUT_COUNTER, one property.
        let ask = [0, 0, 0, 6, 0, 0, 2, 0x0E, 0, 0, 0, 1];
        let reply = exchange(device, 0x17A, &[], None, &ask).unwrap();
        u32::from_be_bytes(reply.parameters[13..17].try_into().unwrap())
    };
    let refused = z_gen(&mut device, exempt.handle, b"nip", &point);
    assert_eq!(refused, Err(0x9A2));
    assert_eq!(failed(&mut device), 0);
    let refused = z_gen(&mut device, counted.handle, b"nip", &point);
    assert_eq!(refused, Err(0x98E));
    assert_eq!(failed(&mut device), 1);
    // Three tries are the most; then even the right one is locked out.
    for _ in 0..2 {
        let _ = z_gen(&mut device, counted.handle, b"nip", &point);
    }
    let locked = z_gen(&mut device, counted.handle, b"pin", &point);
    assert_eq!(locked, Err(0x921));
    agrees(&mut device, &exempt, b"pin");
}

#[test]
fn a_policy_authorizes_z_gen() {
    let mut device = started();
    let (private, point) = peer();
    // PolicyCommandCode(ECDH_ZGen) from an empty policy digest.
    let policy =
        Sha256::digest([&[0; 32][..], &0x16C_u32.to_be_bytes(), &ZGEN.to_be_bytes()].concat());
    let public = template(BY_POLICY, &policy, NONE, ECDH);
    let key = primary(&mut device, &public, b"pin").unwrap();
    let refused = z_gen(&mut device, key.handle, b"pin", &point);
    assert_eq!(refused, Err(0x99D));
    let mut start = sized(&[7; 32]);
    start.extend([0, 0, SessionType::POLICY.0, 0, 0x10, 0, 0x0B]);
    let session = exchange(&mut device, 0x176, &[NULL, NULL], None, &start)
        .unwrap()
        .handles[0];
    // Before the assertion the session's digest is not the key's policy.
    let refused = exchange(
        &mut device,
        ZGEN,
        &[key.handle],
        Some((session, &[])),
        &point,
    );
    assert_eq!(refused.err(), Some(0x99D));
    exchange(&mut device, 0x16C, &[session], None, &ZGEN.to_be_bytes()).unwrap();
    let reply = exchange(
        &mut device,
        ZGEN,
        &[key.handle],
        Some((session, &[])),
        &point,
    )
    .unwrap();
    let (x, _) = read_point(&mut Reader::new(&reply.parameters));
    assert_eq!(x, shared(private, key.point()));
}

/// A key-agreement child takes a new `authValue` in a new private area, which loads and agrees.
#[test]
fn a_childs_auth_value_is_changed() {
    let mut device = started();
    let storage = template(STORAGE, &[], &[0x0006, 128, 0x0043], NONE);
    let parent = primary(&mut device, &storage, &[]).unwrap();
    let (key, _) = child(
        &mut device,
        parent.handle,
        &agreement(AGREEMENT, ECDH),
        b"old",
    );
    let handles = [key.handle, parent.handle];
    let reply = with_password(&mut device, 0x150, &handles, b"old", &sized(b"new")).unwrap();
    let private = take_sized(&mut Reader::new(&reply.parameters));
    exchange(&mut device, 0x165, &[], None, &key.handle.to_be_bytes()).unwrap();
    let parameters = [sized(&private), sized(&key.public)].concat();
    let loaded = with_password(&mut device, 0x157, &[parent.handle], &[], &parameters).unwrap();
    let key = Key {
        handle: loaded.handles[0],
        public: key.public,
    };
    agrees(&mut device, &key, b"new");
    let (_, point) = peer();
    assert_eq!(z_gen(&mut device, key.handle, b"old", &point), Err(0x9A2));
}
