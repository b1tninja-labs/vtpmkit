//! Hash and event sequences, with `tpmkit` building the commands and splitting the responses.
//!
//! The digests are compared with `ring`'s and the session HMACs with `ring`'s HMAC. Nothing is a result about any other
//! TPM.

use ring::digest::{SHA256, SHA384, digest};
use ring::hmac;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use tpmkit::constants::{CommandCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const PW: u32 = 0x4000_0009;
const ENDORSEMENT: u32 = 0x4000_000B;
const PLATFORM: u32 = 0x4000_000C;
const SHA256_ID: u16 = 0x000B;
const SHA384_ID: u16 = 0x000C;
/// `TPM_ALG_NULL`, which starts an event sequence.
const EVENT: u16 = 0x0010;
const FIRST: u32 = 0x8000_0000;

/// The updates, the completion's buffer and whether a ticket is made.
type Case = (&'static [&'static [u8]], &'static [u8], bool);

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

/// Response handles and parameters, or the response code.
fn run(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
    response_handles: usize,
) -> Result<(Vec<u32>, Vec<u8>), u32> {
    let reply = device.execute(&command(code, handles, auth, parameters));
    match parse_response(&reply, response_handles, &FramingLimits::unbounded()).unwrap() {
        Response::Success(s) => {
            assert_eq!(s.authorizations.len(), auth.len());
            Ok((s.handles.iter().collect(), s.parameters.to_vec()))
        }
        Response::Error(e) => Err(e.code.0),
    }
}

fn startup(device: &mut Device, kind: StartupType) {
    let p = kind.0.to_be_bytes();
    run(device, CommandCode::STARTUP, &[], &[], &p, 0).unwrap();
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR);
    device
}

fn start_with(device: &mut Device, auth: &[u8], alg: u16) -> Result<u32, u32> {
    let p = [sized(auth), words(&[alg])].concat();
    let code = CommandCode::HASH_SEQUENCE_START;
    run(device, code, &[], &[], &p, 1).map(|(handles, reply)| {
        assert_eq!(reply, []);
        handles[0]
    })
}

fn start(device: &mut Device, alg: u16) -> u32 {
    start_with(device, &[], alg).unwrap()
}

fn update(device: &mut Device, handle: u32, data: &[u8]) -> Result<(), u32> {
    let code = CommandCode::SEQUENCE_UPDATE;
    let auth = [password(&[])];
    run(device, code, &[handle], &auth, &sized(data), 0).map(|(_, reply)| assert_eq!(reply, []))
}

#[derive(Debug, Clone, PartialEq)]
struct Hashed {
    digest: Vec<u8>,
    hierarchy: u32,
    proof: Vec<u8>,
}

/// What `TPM2_SequenceComplete` and `TPM2_Hash` return.
fn hashed(reply: &[u8]) -> Hashed {
    let mut r = Reader::new(reply);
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

fn complete_parameters(data: &[u8], hierarchy: u32) -> Vec<u8> {
    [sized(data), hierarchy.to_be_bytes().to_vec()].concat()
}

fn complete(device: &mut Device, handle: u32, data: &[u8], hierarchy: u32) -> Result<Hashed, u32> {
    let code = CommandCode::SEQUENCE_COMPLETE;
    let p = complete_parameters(data, hierarchy);
    run(device, code, &[handle], &[password(&[])], &p, 0).map(|(_, reply)| hashed(&reply))
}

/// The SHA-256 and SHA-384 digests of a `TPML_DIGEST_VALUES`.
fn digest_values(reply: &[u8]) -> [Vec<u8>; 2] {
    let mut r = Reader::new(reply);
    assert_eq!(r.u32().unwrap(), 2);
    let digests = [(SHA256_ID, 32), (SHA384_ID, 48)].map(|(alg, size)| {
        assert_eq!(r.u16().unwrap(), alg);
        r.bytes(size).unwrap().to_vec()
    });
    r.finish().unwrap();
    digests
}

fn event_complete(
    device: &mut Device,
    pcr: u32,
    handle: u32,
    data: &[u8],
) -> Result<[Vec<u8>; 2], u32> {
    let code = CommandCode::EVENT_SEQUENCE_COMPLETE;
    let auth = [password(&[]), password(&[])];
    run(device, code, &[pcr, handle], &auth, &sized(data), 0).map(|(_, r)| digest_values(&r))
}

fn flush(device: &mut Device, handle: u32) -> Result<(), u32> {
    let p = handle.to_be_bytes();
    run(device, CommandCode::FLUSH_CONTEXT, &[], &[], &p, 0).map(|_| ())
}

fn loaded(device: &mut Device) -> Vec<u32> {
    let p = [1u32, FIRST, 16].map(u32::to_be_bytes).concat();
    let (_, reply) = run(device, CommandCode::GET_CAPABILITY, &[], &[], &p, 0).unwrap();
    let mut r = Reader::new(&reply);
    r.bytes(5).unwrap();
    let count = r.u32().unwrap();
    (0..count).map(|_| r.u32().unwrap()).collect()
}

/// The update counter and one PCR in both banks.
fn pcr(device: &mut Device, index: u32) -> (u32, [Vec<u8>; 2]) {
    let mut bits = [0; 3];
    bits[index as usize / 8] = 1 << (index % 8);
    let mut p = 2u32.to_be_bytes().to_vec();
    for alg in [0x0B, 0x0C] {
        p.extend_from_slice(&[0, alg, 3]);
        p.extend_from_slice(&bits);
    }
    let (_, reply) = run(device, CommandCode::PCR_READ, &[], &[], &p, 0).unwrap();
    let mut r = Reader::new(&reply);
    let counter = r.u32().unwrap();
    r.bytes(16).unwrap();
    assert_eq!(r.u32().unwrap(), 2);
    (counter, [take_sized(&mut r), take_sized(&mut r)])
}

fn primary(device: &mut Device, attributes: u32, rest: &[u16]) -> (u32, Vec<u8>) {
    let mut public = words(&[0x0023, SHA256_ID]);
    public.extend_from_slice(&attributes.to_be_bytes());
    public.extend(words(rest));
    let sensitive = [sized(&[]), sized(&[])].concat();
    let p = [sized(&sensitive), sized(&public), sized(&[]), vec![0; 4]].concat();
    let code = CommandCode::CREATE_PRIMARY;
    let (handles, reply) = run(device, code, &[OWNER], &[password(&[])], &p, 1).unwrap();
    (handles[0], take_sized(&mut Reader::new(&reply)))
}

/// A signing primary with ECDSA and SHA-256 as its scheme, and its point.
fn signing_key(device: &mut Device) -> (u32, Vec<u8>) {
    let rest = [0, 0x0010, 0x0018, SHA256_ID, 0x0003, 0x0010, 0, 0];
    let (handle, public) = primary(device, 0x0004_0472, &rest);
    let at = public.len() - 68;
    let point = [&[4][..], &public[at + 2..at + 34], &public[at + 36..]].concat();
    (handle, point)
}

/// `TPM2_Sign` of the digest with its ticket.
fn sign(device: &mut Device, key: u32, of: &Hashed) -> Result<Vec<u8>, u32> {
    let mut p = sized(&of.digest);
    p.extend(words(&[0x0010, 0x8024]));
    p.extend_from_slice(&of.hierarchy.to_be_bytes());
    p.extend(sized(&of.proof));
    let code = CommandCode::SIGN;
    run(device, code, &[key], &[password(&[])], &p, 0).map(|(_, reply)| reply)
}

/// A hash sequence over `updates`, then `last` with the completion.
fn sequence(device: &mut Device, alg: u16, updates: &[&[u8]], last: &[u8], of: u32) -> Hashed {
    let handle = start(device, alg);
    for data in updates {
        update(device, handle, data).unwrap();
    }
    complete(device, handle, last, of).unwrap()
}

#[test]
fn a_hash_sequence_digests_all_its_data_in_order() {
    let mut device = started();
    let long = [0x5A; 1024];
    for (alg, theirs) in [(SHA256_ID, &SHA256), (SHA384_ID, &SHA384)] {
        for (updates, last) in [
            (&[][..], &b""[..]),
            (&[], b"abc"),
            (&[&b"ab"[..], b"", b"cde"], b""),
            (&[&long[..], &long, b"x"], &long),
        ] {
            let ours = sequence(&mut device, alg, updates, last, NULL);
            let all = [updates.concat(), last.to_vec()].concat();
            assert_eq!(ours.digest, digest(theirs, &all).as_ref());
        }
    }
}

#[test]
fn two_sequences_do_not_share_their_data() {
    let mut device = started();
    let one = start(&mut device, SHA256_ID);
    let two = start(&mut device, SHA256_ID);
    update(&mut device, one, b"one ").unwrap();
    update(&mut device, two, b"two ").unwrap();
    let second = complete(&mut device, two, b"end", NULL).unwrap();
    let first = complete(&mut device, one, b"end", NULL).unwrap();
    assert_eq!(first.digest, digest(&SHA256, b"one end").as_ref());
    assert_eq!(second.digest, digest(&SHA256, b"two end").as_ref());
}

#[test]
fn the_ticket_is_the_one_tpm2_hash_makes_and_sign_takes_it() {
    let mut device = started();
    let (key, point) = signing_key(&mut device);
    for hierarchy in [OWNER, PLATFORM, ENDORSEMENT] {
        let ours = sequence(&mut device, SHA256_ID, &[b"mess"], b"age", hierarchy);
        assert_eq!((ours.hierarchy, ours.proof.len()), (hierarchy, 32));
        let p = [
            sized(b"message"),
            words(&[SHA256_ID]),
            hierarchy.to_be_bytes().to_vec(),
        ]
        .concat();
        let (_, reply) = run(&mut device, CommandCode::HASH, &[], &[], &p, 0).unwrap();
        assert_eq!(ours, hashed(&reply));
        let reply = sign(&mut device, key, &ours).unwrap();
        let mut r = Reader::new(&reply);
        r.bytes(4).unwrap();
        let signature = [take_sized(&mut r), take_sized(&mut r)].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(b"message", &signature)
            .unwrap();
    }
    // A SHA-384 sequence's ticket names its own algorithm, as TPM2_Hash's does.
    let ours = sequence(&mut device, SHA384_ID, &[], b"message", OWNER);
    let p = [
        sized(b"message"),
        words(&[SHA384_ID]),
        OWNER.to_be_bytes().to_vec(),
    ]
    .concat();
    let (_, reply) = run(&mut device, CommandCode::HASH, &[], &[], &p, 0).unwrap();
    assert_eq!(ours, hashed(&reply));
    // The null hierarchy asks for no ticket.
    let none = sequence(&mut device, SHA256_ID, &[], b"message", NULL);
    assert_eq!((none.hierarchy, none.proof.len()), (NULL, 0));
}

#[test]
fn the_first_buffer_alone_decides_whether_there_is_a_ticket() {
    let mut device = started();
    let cases: [Case; 13] = [
        (&[], b"\xFFTCG", false),
        (&[], b"\xFFTCG and more", false),
        (&[], b"abc", false),
        (&[], b"", false),
        (&[], b"abcd", true),
        (&[], b"\xFFTCH", true),
        (&[b"\xFFTCG"], b"", false),
        // The value split over buffers: the first is too short to tell.
        (&[b"\xFF", b"TCG"], b"", false),
        (&[b"\xFFTC"], b"G and more", false),
        // A short or empty first buffer is not safe, whatever follows.
        (&[b"abc", b"defgh"], b"", false),
        (&[b""], b"abcdefgh", false),
        // A safe first buffer stays safe, whatever follows.
        (&[b"abcd", b"\xFFTCG"], b"", true),
        (&[b"abcd"], b"\xFFTCG", true),
    ];
    for (updates, last, safe) in cases {
        let ours = sequence(&mut device, SHA256_ID, updates, last, OWNER);
        let all = [updates.concat(), last.to_vec()].concat();
        assert_eq!(ours.digest, digest(&SHA256, &all).as_ref());
        let expected = if safe { (OWNER, 32) } else { (NULL, 0) };
        assert_eq!(
            (ours.hierarchy, ours.proof.len()),
            expected,
            "{updates:?} {last:?}"
        );
    }
}

#[test]
fn an_event_sequence_extends_what_pcr_event_would() {
    let mut device = started();
    let mut other = started();
    let long = [0x33; 1024];
    let all = [&long[..], b"an ", b"event"].concat();
    let handle = start(&mut device, EVENT);
    update(&mut device, handle, &long).unwrap();
    update(&mut device, handle, b"an ").unwrap();
    let digests = event_complete(&mut device, 10, handle, b"event").unwrap();
    assert_eq!(digests[0], digest(&SHA256, &all).as_ref());
    assert_eq!(digests[1], digest(&SHA384, &all).as_ref());
    assert_eq!(loaded(&mut device), []);

    // PCR_Event takes at most 1024 octets, so the other device extends with the digests.
    let mut p = 2u32.to_be_bytes().to_vec();
    for (alg, d) in [SHA256_ID, SHA384_ID].into_iter().zip(&digests) {
        p.extend(words(&[alg]));
        p.extend_from_slice(d);
    }
    let code = CommandCode::PCR_EXTEND;
    run(&mut other, code, &[10], &[password(&[])], &p, 0).unwrap();
    assert_eq!(pcr(&mut device, 10), pcr(&mut other, 10));
    assert_eq!(pcr(&mut device, 10).0, 2);
}

#[test]
fn an_event_sequence_with_the_null_handle_extends_nothing() {
    let mut device = started();
    let before = pcr(&mut device, 0);
    let handle = start(&mut device, EVENT);
    let digests = event_complete(&mut device, NULL, handle, b"an event").unwrap();
    assert_eq!(digests[0], digest(&SHA256, b"an event").as_ref());
    assert_eq!(pcr(&mut device, 0), before);
    assert_eq!(loaded(&mut device), []);
}

#[test]
fn an_event_cannot_reach_a_pcr_that_locality_zero_cannot_extend() {
    let mut device = started();
    let handle = start(&mut device, EVENT);
    update(&mut device, handle, b"kept").unwrap();
    for index in [17, 22] {
        let before = pcr(&mut device, index);
        let code = event_complete(&mut device, index, handle, b" lost");
        assert_eq!(code, Err(0x907));
        assert_eq!(pcr(&mut device, index), before);
    }
    let digests = event_complete(&mut device, 23, handle, b"!").unwrap();
    assert_eq!(digests[0], digest(&SHA256, b"kept!").as_ref());
    assert_ne!(pcr(&mut device, 23).1[0], [0; 32]);
}

#[test]
fn a_sequence_takes_an_object_slot() {
    let mut device = started();
    let (key, _) = signing_key(&mut device);
    let one = start(&mut device, SHA256_ID);
    let two = start(&mut device, EVENT);
    assert_eq!([key, one, two], [FIRST, FIRST + 1, FIRST + 2]);
    assert_eq!(loaded(&mut device), [FIRST, FIRST + 1, FIRST + 2]);
    assert_eq!(start_with(&mut device, &[], SHA256_ID), Err(0x902));
    flush(&mut device, one).unwrap();
    assert_eq!(loaded(&mut device), [FIRST, FIRST + 2]);
    assert_eq!(update(&mut device, one, b"x"), Err(0x910));
    assert_eq!(flush(&mut device, one), Err(0x1CB));
    // The slot is free for a key, and a key's slot for a sequence.
    flush(&mut device, key).unwrap();
    assert_eq!(start(&mut device, SHA384_ID), FIRST);
    assert_eq!(signing_key(&mut device).0, FIRST + 1);
    assert_eq!(start_with(&mut device, &[], EVENT), Err(0x902));
}

#[test]
fn a_completed_sequence_is_gone_and_a_refused_completion_keeps_it() {
    let mut device = started();
    let handle = start(&mut device, SHA256_ID);
    update(&mut device, handle, b"abcd").unwrap();
    // Not a hierarchy, too much data, octets left over.
    assert_eq!(complete(&mut device, handle, b"x", PW), Err(0x2C4));
    assert_eq!(complete(&mut device, handle, &[0; 1025], NULL), Err(0x1D5));
    assert_eq!(update(&mut device, handle, &[0; 1025]), Err(0x1D5));
    let code = CommandCode::SEQUENCE_COMPLETE;
    let p = [complete_parameters(b"x", NULL), vec![0]].concat();
    let refused = run(&mut device, code, &[handle], &[password(&[])], &p, 0);
    assert_eq!(refused, Err(0x095));
    let code = CommandCode::SEQUENCE_UPDATE;
    let p = [sized(b"x"), vec![0]].concat();
    let refused = run(&mut device, code, &[handle], &[password(&[])], &p, 0);
    assert_eq!(refused, Err(0x095));
    let ours = complete(&mut device, handle, b"ef", NULL).unwrap();
    assert_eq!(ours.digest, digest(&SHA256, b"abcdef").as_ref());
    assert_eq!(loaded(&mut device), []);
    assert_eq!(complete(&mut device, handle, b"", NULL), Err(0x910));
}

#[test]
fn each_command_takes_only_its_own_kind_of_object() {
    let mut device = started();
    let (key, _) = signing_key(&mut device);
    let hash = start(&mut device, SHA256_ID);
    let event = start(&mut device, EVENT);
    // TPM_RC_MODE about handle 1, or handle 2 for the event's completion.
    assert_eq!(update(&mut device, key, b"x"), Err(0x189));
    assert_eq!(complete(&mut device, key, b"x", NULL), Err(0x189));
    assert_eq!(complete(&mut device, event, b"x", NULL), Err(0x189));
    assert_eq!(event_complete(&mut device, NULL, hash, b"x"), Err(0x289));
    assert_eq!(event_complete(&mut device, 0, key, b"x"), Err(0x289));
    // A sequence has no public area, signs nothing and is no parent.
    for handle in [hash, event] {
        let code = CommandCode::READ_PUBLIC;
        let read = run(&mut device, code, &[handle], &[], &[], 0);
        assert_eq!(read, Err(0x103));
        let of = Hashed {
            digest: vec![0; 32],
            hierarchy: NULL,
            proof: Vec::new(),
        };
        assert_eq!(sign(&mut device, handle, &of), Err(0x19C));
        let code = CommandCode::LOAD;
        let load = run(&mut device, code, &[handle], &[password(&[])], &[], 1);
        assert_eq!(load, Err(0x18A));
    }
    assert_eq!(loaded(&mut device), [key, hash, event]);
}

#[test]
fn handles_that_name_nothing_are_refused() {
    let mut device = started();
    let handle = start(&mut device, EVENT);
    for (pcr_handle, sequence_handle, expected) in [
        (24, handle, 0x184),
        (OWNER, handle, 0x184),
        (NULL, FIRST + 1, 0x911),
        (NULL, 0x8100_0000, 0x28B),
        (NULL, 0, 0x284),
    ] {
        let code = event_complete(&mut device, pcr_handle, sequence_handle, b"");
        assert_eq!(code, Err(expected), "{pcr_handle:#x} {sequence_handle:#x}");
    }
    assert_eq!(update(&mut device, FIRST + 1, b""), Err(0x910));
    assert_eq!(update(&mut device, 0x8100_0000, b""), Err(0x18B));
}

#[test]
fn a_reset_or_a_power_cycle_ends_every_sequence() {
    let mut device = started();
    start(&mut device, SHA256_ID);
    start(&mut device, EVENT);
    let state = StartupType::STATE.0.to_be_bytes();
    run(&mut device, CommandCode::SHUTDOWN, &[], &[], &state, 0).unwrap();
    device.tpm_init();
    assert_eq!(update(&mut device, FIRST, b""), Err(0x100));
    startup(&mut device, StartupType::STATE);
    assert_eq!(loaded(&mut device), []);
    assert_eq!(update(&mut device, FIRST, b""), Err(0x910));
}

#[test]
fn an_extend_by_a_sequence_voids_saved_state() {
    let mut device = started();
    let handle = start(&mut device, EVENT);
    let state = StartupType::STATE.0.to_be_bytes();
    run(&mut device, CommandCode::SHUTDOWN, &[], &[], &state, 0).unwrap();
    event_complete(&mut device, 0, handle, b"x").unwrap();
    device.tpm_init();
    let refused = run(&mut device, CommandCode::STARTUP, &[], &[], &state, 0);
    assert_eq!(refused, Err(0x1C4));
}

#[test]
fn a_sequence_with_a_password_needs_it() {
    let mut device = started();
    let handle = start_with(&mut device, b"secret\0\0", SHA256_ID).unwrap();
    let code = CommandCode::SEQUENCE_UPDATE;
    for wrong in [&b""[..], b"Secret"] {
        let auth = [password(wrong)];
        let refused = run(&mut device, code, &[handle], &auth, &sized(b"x"), 0);
        assert_eq!(refused, Err(0x9A2));
    }
    for right in [&b"secret"[..], b"secret\0"] {
        let auth = [password(right)];
        run(&mut device, code, &[handle], &auth, &sized(b"x"), 0).unwrap();
    }
    assert_eq!(event_complete(&mut device, NULL, handle, b""), Err(0xAA2));
    let auth = [password(b"secret")];
    let code = CommandCode::SEQUENCE_COMPLETE;
    let p = complete_parameters(b"", NULL);
    let (_, reply) = run(&mut device, code, &[handle], &auth, &p, 0).unwrap();
    assert_eq!(hashed(&reply).digest, digest(&SHA256, b"xx").as_ref());
}

#[test]
fn the_event_completion_needs_both_authorizations() {
    let mut device = started();
    let handle = start_with(&mut device, b"secret", EVENT).unwrap();
    let code = CommandCode::EVENT_SEQUENCE_COMPLETE;
    let before = pcr(&mut device, 0);
    let mut with = |auth: &[AuthorizationCommand<'_>]| {
        let handles = [0, handle];
        run(&mut device, code, &handles, auth, &sized(b""), 0).map(|_| ())
    };
    // TPM_RC_AUTH_MISSING, whether or not the one session would do.
    assert_eq!(with(&[password(&[])]), Err(0x125));
    assert_eq!(with(&[password(b"secret")]), Err(0x125));
    assert_eq!(with(&[]), Err(0x125));
    // In the wrong order, or a third.
    assert_eq!(with(&[password(b"secret"), password(&[])]), Err(0x9A2));
    let three = [password(&[]), password(b"secret"), password(&[])];
    // The third is for no handle, and a password is for nothing else.
    assert_eq!(with(&three), Err(0xB8B));
    assert_eq!(pcr(&mut device, 0), before);
    let auth = [password(&[]), password(b"secret")];
    run(&mut device, code, &[0, handle], &auth, &sized(b""), 0).unwrap();
}

struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
}

fn session(device: &mut Device, kind: u8) -> Session {
    let p = [sized(&[7; 32]), words(&[0]), vec![kind]].concat();
    let p = [p, words(&[0x0010, SHA256_ID])].concat();
    let code = CommandCode::START_AUTH_SESSION;
    let (handles, reply) = run(device, code, &[NULL, NULL], &[], &p, 1).unwrap();
    Session {
        handle: handles[0],
        nonce_tpm: take_sized(&mut Reader::new(&reply)),
    }
}

/// The HMAC of a command or response: `pHash`, the newer and older nonces and the attributes, under `key`.
fn mac(key: &[u8], p_hash: &[u8], newer: &[u8], older: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let data = [p_hash, newer, older, &[1]].concat();
    hmac::sign(&key, &data).as_ref().to_vec()
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    digest(&SHA256, &parts.concat()).as_ref().to_vec()
}

/// The Name of a sequence is empty, so `cpHash` has the PCR's handle alone, and both sessions answer.
#[test]
fn two_hmac_sessions_authorize_an_event_completion() {
    let mut device = started();
    let handle = start_with(&mut device, b"secret", EVENT).unwrap();
    let mut first = session(&mut device, 0);
    let mut second = session(&mut device, 0);
    let code = CommandCode::SEQUENCE_UPDATE;
    let parameters = sized(b"data");
    let nonce = [9; 16];
    let cp = sha256(&[&code.0.to_be_bytes(), &parameters]);
    let tag = mac(b"secret", &cp, &nonce, &second.nonce_tpm);
    let auth = [AuthorizationCommand {
        session_handle: second.handle,
        nonce: &nonce,
        attributes: 1,
        hmac: &tag,
    }];
    let reply = device.execute(&command(code, &[handle], &auth, &parameters));
    let limits = FramingLimits::unbounded();
    let Response::Success(s) = parse_response(&reply, 0, &limits).unwrap() else {
        panic!("{reply:?}")
    };
    second.nonce_tpm = s.authorizations.first().unwrap().nonce.to_vec();

    let code = CommandCode::EVENT_SEQUENCE_COMPLETE;
    let cp = sha256(&[&code.0.to_be_bytes(), &5u32.to_be_bytes(), &parameters]);
    let keys: [&[u8]; 2] = [b"", b"secret"];
    let tags = [
        mac(keys[0], &cp, &nonce, &first.nonce_tpm),
        mac(keys[1], &cp, &nonce, &second.nonce_tpm),
    ];
    let block = |session: &Session, tag| AuthorizationCommand {
        session_handle: session.handle,
        nonce: &nonce,
        attributes: 1,
        hmac: tag,
    };
    // One session cannot stand for both handles: TPM_RC_HANDLE about session 2.
    let twice = [block(&first, &tags[0]), block(&first, &tags[0])];
    let refused = run(&mut device, code, &[5, handle], &twice, &parameters, 0);
    assert_eq!(refused, Err(0xA8B));
    // A wrong HMAC in the second: TPM_RC_BAD_AUTH about session 2, and the first is not used up.
    let wrong = [block(&first, &tags[0]), block(&second, &tags[0])];
    let refused = run(&mut device, code, &[5, handle], &wrong, &parameters, 0);
    assert_eq!(refused, Err(0xAA2));
    let auth = [block(&first, &tags[0]), block(&second, &tags[1])];
    let reply = device.execute(&command(code, &[5, handle], &auth, &parameters));
    let Response::Success(s) = parse_response(&reply, 0, &limits).unwrap() else {
        panic!("{reply:?}")
    };
    let rp = sha256(&[&[0; 4], &code.0.to_be_bytes(), s.parameters]);
    let acks: Vec<_> = s.authorizations.iter().collect();
    assert_eq!(acks.len(), 2);
    for ((ack, key), session) in acks.iter().zip(keys).zip([&mut first, &mut second]) {
        assert_eq!(ack.hmac, mac(key, &rp, ack.nonce, &nonce));
        assert_ne!(ack.nonce, session.nonce_tpm);
    }
    assert_eq!(digest_values(s.parameters)[0], sha256(&[b"data", b"data"]));
}

#[test]
fn a_policy_session_authorizes_no_sequence() {
    let mut device = started();
    let handle = start(&mut device, SHA256_ID);
    let policy = session(&mut device, 1);
    let auth = [AuthorizationCommand {
        session_handle: policy.handle,
        nonce: &[9; 16],
        attributes: 1,
        hmac: &[],
    }];
    let code = CommandCode::SEQUENCE_UPDATE;
    let refused = run(&mut device, code, &[handle], &auth, &sized(b"x"), 0);
    assert_eq!(refused, Err(0x12F));
}

#[test]
fn a_start_refuses_what_it_cannot_take() {
    let mut device = started();
    assert_eq!(start_with(&mut device, &[1; 49], SHA256_ID), Err(0x1D5));
    // SHA-1.
    assert_eq!(start_with(&mut device, &[], 0x0004), Err(0x2C3));
    let code = CommandCode::HASH_SEQUENCE_START;
    let good = [sized(b"pw"), words(&[SHA256_ID])].concat();
    for (p, expected) in [
        (good[..1].to_vec(), 0x1DA),
        (good[..3].to_vec(), 0x1DA),
        (good[..5].to_vec(), 0x2DA),
        ([good.clone(), vec![0]].concat(), 0x095),
    ] {
        let refused = run(&mut device, code, &[], &[], &p, 1);
        assert_eq!(refused, Err(expected), "{p:?}");
    }
    // It takes a session that decrypts, which a password is not.
    let refused = run(&mut device, code, &[], &[password(&[])], &good, 1);
    assert_eq!(refused, Err(0x98B));
    assert_eq!(loaded(&mut device), []);
    assert!(start_with(&mut device, &[1; 48], SHA256_ID).is_ok());
}

#[test]
fn every_truncation_and_single_octet_change_of_a_sequence_command_is_answered() {
    let auth = [password(&[]), password(&[])];
    let one = &auth[..1];
    let commands = [
        command(
            CommandCode::HASH_SEQUENCE_START,
            &[],
            &[],
            &[sized(b"pw"), words(&[SHA256_ID])].concat(),
        ),
        command(CommandCode::SEQUENCE_UPDATE, &[FIRST], one, &sized(b"abc")),
        command(
            CommandCode::SEQUENCE_COMPLETE,
            &[FIRST],
            one,
            &complete_parameters(b"abc", OWNER),
        ),
        command(
            CommandCode::EVENT_SEQUENCE_COMPLETE,
            &[0, FIRST + 1],
            &auth,
            &sized(b"abc"),
        ),
    ];
    let fresh = || {
        let mut device = started();
        start(&mut device, SHA256_ID);
        start(&mut device, EVENT);
        device
    };
    for whole in &commands {
        for n in 0..whole.len() {
            let mut cut = whole[..n].to_vec();
            if n >= 6 {
                cut[2..6].copy_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
            }
            assert!(fresh().execute(&cut).len() >= 10);
        }
        for at in 0..whole.len() {
            for bit in [0x01, 0x80] {
                let mut altered = whole.clone();
                altered[at] ^= bit;
                assert!(fresh().execute(&altered).len() >= 10);
            }
        }
        assert_eq!(fresh().execute(whole)[6..10], [0; 4]);
    }
}

#[test]
fn an_event_completion_says_which_of_its_parts_is_wrong() {
    let mut device = started();
    let handle = start(&mut device, EVENT);
    let code = CommandCode::EVENT_SEQUENCE_COMPLETE;
    let auth = [password(&[]), password(&[])];
    let p = [sized(b"x"), vec![0]].concat();
    let refused = run(&mut device, code, &[NULL, handle], &auth, &p, 0);
    assert_eq!(refused, Err(0x095));

    // TPM_RC_REFERENCE_S0 + 1: the second session is not loaded.
    let absent = AuthorizationCommand {
        session_handle: 0x0200_0001,
        nonce: &[9; 16],
        attributes: 1,
        hmac: &[],
    };
    let auth = [password(&[]), absent];
    let refused = run(&mut device, code, &[NULL, handle], &auth, &sized(b""), 0);
    assert_eq!(refused, Err(0x919));

    // A command that ends after the first handle.
    let mut short = vec![0x80, 0x02, 0, 0, 0, 14, 0, 0, 0x01, 0x85];
    short.extend_from_slice(&NULL.to_be_bytes());
    assert_eq!(device.execute(&short)[6..10], 0x29Au32.to_be_bytes());
    assert_eq!(loaded(&mut device), [handle]);
}

/// Only an object that is no sequence has a Name to put after the PCR's, and `cpHash` takes it before the mode is
/// looked at.
#[test]
fn cp_hash_takes_the_name_of_each_handle() {
    let mut device = started();
    let (key, _) = signing_key(&mut device);
    let code = CommandCode::READ_PUBLIC;
    let (_, reply) = run(&mut device, code, &[key], &[], &[], 0).unwrap();
    let mut r = Reader::new(&reply);
    take_sized(&mut r);
    let name = take_sized(&mut r);

    let code = CommandCode::EVENT_SEQUENCE_COMPLETE;
    let parameters = sized(b"");
    let pcr = 5u32.to_be_bytes();
    // TPM_RC_BAD_AUTH about session 2 without the Name, TPM_RC_MODE about handle 2 with it.
    for (names, expected) in [(vec![&pcr[..]], 0xAA2), (vec![&pcr[..], &name[..]], 0x289)] {
        let session = session(&mut device, 0);
        let cp = [&code.0.to_be_bytes()[..], &names.concat(), &parameters].concat();
        let tag = mac(b"", &sha256(&[&cp]), &[9; 16], &session.nonce_tpm);
        let auth = [
            password(&[]),
            AuthorizationCommand {
                session_handle: session.handle,
                nonce: &[9; 16],
                attributes: 1,
                hmac: &tag,
            },
        ];
        let refused = run(&mut device, code, &[5, key], &auth, &parameters, 0);
        assert_eq!(refused, Err(expected));
    }
}

#[test]
fn clear_leaves_a_sequence_and_takes_the_owners_objects() {
    let mut device = started();
    let sequence = start(&mut device, SHA256_ID);
    update(&mut device, sequence, b"before").unwrap();
    let (key, _) = signing_key(&mut device);
    assert_eq!(loaded(&mut device), [sequence, key]);

    let auth = [password(&[])];
    run(&mut device, CommandCode::CLEAR, &[PLATFORM], &auth, &[], 0).unwrap();
    assert_eq!(loaded(&mut device), [sequence]);
    assert!(complete(&mut device, sequence, b" after", NULL).is_ok());
}
