//! `TPM2_Hash` and the hash-check ticket, with `tpmkit` building the commands.
//!
//! The digests are compared with `ring`'s. Nothing is a result about any other TPM.

use ring::digest::{SHA256, SHA384, digest};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use tpmkit::constants::{CommandCode, PermanentHandle, ResponseCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;

const SHA256_ID: u16 = 0x000B;
const SHA384_ID: u16 = 0x000C;

/// `TPM_RC_TICKET` about parameter 3.
const BAD_TICKET: u32 = 0x3E0;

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

/// A command with no handle and no session, or with one handle and its empty password.
fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    parameters: &[u8],
    response_handles: usize,
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
    let limits = FramingLimits::unbounded();
    let password = [AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }];
    let (tag, auth) = if handles.is_empty() {
        (SessionsTag::NoSessions, &password[..0])
    } else {
        (SessionsTag::Sessions, &password[..])
    };
    let mut command = [0; 2048];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok((s.handles.iter().collect(), s.parameters.to_vec())),
        Response::Error(e) => Err(e.code),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    exchange(&mut device, CommandCode::STARTUP, &[], &clear, 0).unwrap();
    device
}

fn hash_parameters(data: &[u8], alg: u16, hierarchy: u32) -> Vec<u8> {
    let mut p = sized(data);
    p.extend(words(&[alg]));
    p.extend_from_slice(&hierarchy.to_be_bytes());
    p
}

/// What `TPM2_Hash` returned.
#[derive(Debug, Clone)]
struct Hashed {
    digest: Vec<u8>,
    hierarchy: u32,
    proof: Vec<u8>,
}

fn hashed(device: &mut Device, data: &[u8], alg: u16, hierarchy: u32) -> Hashed {
    let parameters = hash_parameters(data, alg, hierarchy);
    let (_, reply) = exchange(device, CommandCode::HASH, &[], &parameters, 0).unwrap();
    let mut r = Reader::new(&reply);
    let digest = take_sized(&mut r);
    assert_eq!(r.u16().unwrap(), 0x8024, "TPM_ST_HASHCHECK");
    let hierarchy = r.u32().unwrap();
    let proof = take_sized(&mut r);
    r.finish().unwrap();
    Hashed {
        digest,
        hierarchy,
        proof,
    }
}

/// A signing primary with ECDSA and SHA-256 as its scheme, and its point.
fn signing_key(device: &mut Device) -> (u32, Vec<u8>) {
    let mut public = words(&[0x0023, SHA256_ID]);
    public.extend_from_slice(&0x0004_0472u32.to_be_bytes());
    public.extend(words(&[0, 0x0010, 0x0018, SHA256_ID, 0x0003, 0x0010, 0, 0]));
    let sensitive = [sized(&[]), sized(&[])].concat();
    let parameters = [sized(&sensitive), sized(&public), sized(&[]), vec![0; 4]].concat();
    let code = CommandCode::CREATE_PRIMARY;
    let (handles, reply) = exchange(device, code, &[OWNER], &parameters, 1).unwrap();
    let public = take_sized(&mut Reader::new(&reply));
    let at = public.len() - 68;
    let point = [&[4][..], &public[at + 2..at + 34], &public[at + 36..]].concat();
    (handles[0], point)
}

/// `TPM2_Sign` of the digest with its ticket, under the key's own scheme.
fn sign(device: &mut Device, key: u32, of: &Hashed) -> Result<Vec<u8>, ResponseCode> {
    let mut p = sized(&of.digest);
    p.extend(words(&[0x0010, 0x8024]));
    p.extend_from_slice(&of.hierarchy.to_be_bytes());
    p.extend(sized(&of.proof));
    exchange(device, CommandCode::SIGN, &[key], &p, 0).map(|(_, reply)| reply)
}

fn refused(device: &mut Device, key: u32, of: &Hashed) -> u32 {
    sign(device, key, of).unwrap_err().0
}

#[test]
fn the_digest_is_that_of_the_data() {
    let mut device = started();
    let full = [0x5A; 1024];
    for data in [&b""[..], b"abc", &full] {
        for (alg, theirs) in [(SHA256_ID, &SHA256), (SHA384_ID, &SHA384)] {
            let ours = hashed(&mut device, data, alg, OWNER);
            assert_eq!(ours.digest, digest(theirs, data).as_ref());
            assert_eq!((ours.hierarchy, ours.proof.len()), (OWNER, 32));
        }
    }
}

#[test]
fn a_ticket_lets_the_key_sign_that_digest() {
    let mut device = started();
    // Asked for before any key: the owner's proof is the same one afterwards.
    let early = hashed(&mut device, b"message", SHA256_ID, OWNER);
    let (key, point) = signing_key(&mut device);
    for hierarchy in [OWNER, PLATFORM, ENDORSEMENT] {
        let of = hashed(&mut device, b"message", SHA256_ID, hierarchy);
        assert_eq!(of.hierarchy, hierarchy);
        let reply = sign(&mut device, key, &of).unwrap();
        let mut r = Reader::new(&reply);
        assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x0018, SHA256_ID));
        let signature = [take_sized(&mut r), take_sized(&mut r)].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(b"message", &signature)
            .unwrap();
    }
    assert!(sign(&mut device, key, &early).is_ok());
}

#[test]
fn a_ticket_that_was_not_made_for_this_is_refused() {
    let mut device = started();
    let (key, _) = signing_key(&mut device);
    let good = hashed(&mut device, b"message", SHA256_ID, OWNER);
    let as_from = |hierarchy| Hashed {
        hierarchy,
        ..good.clone()
    };
    // Before the platform has a proof at all, and after.
    assert_eq!(refused(&mut device, key, &as_from(PLATFORM)), BAD_TICKET);
    hashed(&mut device, b"message", SHA256_ID, PLATFORM);
    hashed(&mut device, b"message", SHA256_ID, ENDORSEMENT);
    for hierarchy in [PLATFORM, ENDORSEMENT, NULL] {
        let code = refused(&mut device, key, &as_from(hierarchy));
        assert_eq!(code, BAD_TICKET, "{hierarchy:#x}");
    }
    // Not a hierarchy at all.
    assert_eq!(refused(&mut device, key, &as_from(0x4000_0009)), 0x3C4);

    // Another digest.
    let mut moved = hashed(&mut device, b"another", SHA256_ID, OWNER);
    moved.proof.clone_from(&good.proof);
    assert_eq!(refused(&mut device, key, &moved), BAD_TICKET);
    // An altered or cut proof.
    for at in [0, 31] {
        let mut altered = good.clone();
        altered.proof[at] ^= 1;
        assert_eq!(refused(&mut device, key, &altered), BAD_TICKET, "{at}");
    }
    let mut cut = good.clone();
    cut.proof.truncate(31);
    assert_eq!(refused(&mut device, key, &cut), BAD_TICKET);
    // A SHA-384 ticket, with as much of its digest as a SHA-256 key takes.
    let mut wider = hashed(&mut device, b"message", SHA384_ID, OWNER);
    wider.digest.truncate(32);
    assert_eq!(refused(&mut device, key, &wider), BAD_TICKET);

    // Another device has other proofs, even with the same data.
    let mut elsewhere = started();
    let (there, _) = signing_key(&mut elsewhere);
    hashed(&mut elsewhere, b"message", SHA256_ID, OWNER);
    assert_eq!(refused(&mut elsewhere, there, &good), BAD_TICKET);
    assert!(sign(&mut device, key, &good).is_ok());
    for hierarchy in [PLATFORM, ENDORSEMENT] {
        let ours = hashed(&mut device, b"message", SHA256_ID, hierarchy);
        hashed(&mut elsewhere, b"message", SHA256_ID, hierarchy);
        assert_eq!(refused(&mut elsewhere, there, &ours), BAD_TICKET);
    }
}

#[test]
fn no_ticket_for_the_null_hierarchy_or_for_what_the_tpm_might_have_made() {
    let mut device = started();
    let generated = b"\xFFTCG";
    for (data, hierarchy) in [
        (&b"message"[..], NULL),
        (generated, OWNER),
        (b"\xFFTCG and more", PLATFORM),
        (b"\xFFTCG and more", ENDORSEMENT),
    ] {
        let of = hashed(&mut device, data, SHA256_ID, hierarchy);
        assert_eq!(of.digest, digest(&SHA256, data).as_ref());
        assert_eq!((of.hierarchy, of.proof.len()), (NULL, 0), "{data:?}");
    }
    // Only the whole value at the start counts.
    for data in [&generated[..3], b" \xFFTCG", b"\xFFTCH"] {
        let of = hashed(&mut device, data, SHA256_ID, OWNER);
        assert_eq!((of.hierarchy, of.proof.len()), (OWNER, 32), "{data:?}");
    }
}

#[test]
fn hash_refuses_what_it_cannot_take() {
    let mut device = started();
    let good = hash_parameters(b"abc", SHA256_ID, OWNER);
    for (parameters, expected) in [
        (hash_parameters(&[0; 1025], SHA256_ID, OWNER), 0x1D5),
        // SHA-1 and TPM_ALG_NULL.
        (hash_parameters(b"abc", 0x0004, OWNER), 0x2C3),
        (hash_parameters(b"abc", 0x0010, OWNER), 0x2C3),
        (hash_parameters(b"abc", SHA256_ID, 0x4000_0009), 0x3C4),
        (good[..1].to_vec(), 0x1DA),
        (good[..4].to_vec(), 0x1DA),
        (good[..6].to_vec(), 0x2DA),
        (good[..10].to_vec(), 0x3DA),
        ([good.clone(), vec![0]].concat(), 0x095),
    ] {
        let code = exchange(&mut device, CommandCode::HASH, &[], &parameters, 0).unwrap_err();
        assert_eq!(code.0, expected, "{parameters:?}");
    }
    let code = exchange(&mut Device::new(), CommandCode::HASH, &[], &good, 0).unwrap_err();
    assert_eq!(code.0, 0x100);
}

#[test]
fn a_ticket_under_another_tag_is_refused_and_an_empty_one_is_not_looked_at() {
    let mut device = started();
    let (key, _) = signing_key(&mut device);
    let good = hashed(&mut device, b"message", SHA256_ID, OWNER);
    let mut p = sized(&good.digest);
    // TPM_ST_CREATION in place of TPM_ST_HASHCHECK.
    p.extend(words(&[0x0010, 0x8021]));
    p.extend_from_slice(&good.hierarchy.to_be_bytes());
    p.extend(sized(&good.proof));
    let code = exchange(&mut device, CommandCode::SIGN, &[key], &p, 0).unwrap_err();
    assert_eq!(code.0, BAD_TICKET);
    let empty = Hashed {
        proof: Vec::new(),
        ..good.clone()
    };
    // An unrestricted key checks a ticket only if there is one, so an empty one may name any hierarchy.
    for hierarchy in [OWNER, PLATFORM, ENDORSEMENT, NULL] {
        let of = Hashed {
            hierarchy,
            ..empty.clone()
        };
        assert!(sign(&mut device, key, &of).is_ok(), "{hierarchy:#x}");
    }
    // It still has to be a hierarchy: TPM_RC_VALUE about parameter 3.
    let nowhere = Hashed {
        hierarchy: 0x4000_0009,
        ..empty.clone()
    };
    assert_eq!(refused(&mut device, key, &nowhere), 0x3C4);
    assert!(sign(&mut device, key, &good).is_ok());
}
