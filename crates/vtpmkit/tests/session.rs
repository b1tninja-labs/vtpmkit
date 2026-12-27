//! ROADMAP rung 4: HMAC sessions, with `tpmkit` building the commands and splitting the responses.
//!
//! The HMAC is computed here from FIPS 198-1's definition over `sha2`, not with the crate the device uses, and the inputs
//! are laid out from Part 1 18.7, 18.8 and 19.6. Nothing is a result about any other TPM.

use sha2::{Digest, Sha256};
use tpmkit::constants::{
    Alg, CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType,
};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, SuccessResponse, build_command,
    parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const EXTEND: CommandCode = CommandCode::PCR_EXTEND;
const FIRST: u32 = 0x0200_0000;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// HMAC-SHA256 with a zero-length key: both pads are the block of zeros, combined with 0x36 and 0x5C.
fn hmac_empty_key(parts: &[&[u8]]) -> [u8; 32] {
    let inner = hash(&[&[&[0x36; 64][..]], parts].concat());
    hash(&[&[0x5C; 64], &inner])
}

fn exchange(
    device: &mut Device,
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Vec<u8> {
    let mut command = [0; 256];
    let limits = FramingLimits::unbounded();
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    device.execute(&command[..n])
}

fn success(reply: &[u8], handles: usize) -> Result<SuccessResponse<'_>, ResponseCode> {
    match parse_response(reply, handles, &FramingLimits::unbounded()).unwrap() {
        Response::Success(s) => Ok(s),
        Response::Error(e) => Err(e.code),
    }
}

/// A command with no sessions: the response parameters after `handles` response handles.
fn plain(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    parameters: &[u8],
    response_handles: usize,
) -> Result<(Vec<u32>, Vec<u8>), ResponseCode> {
    let reply = exchange(
        device,
        SessionsTag::NoSessions,
        code,
        handles,
        &[],
        parameters,
    );
    success(&reply, response_handles).map(|s| (s.handles.iter().collect(), s.parameters.to_vec()))
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    plain(&mut device, CommandCode::STARTUP, &[], &clear, 0).unwrap();
    device
}

/// The parameters of `TPM2_StartAuthSession`.
fn start_parameters(nonce: &[u8], kind: u8, symmetric: Alg, hash: Alg) -> Vec<u8> {
    let mut p = u16::try_from(nonce.len()).unwrap().to_be_bytes().to_vec();
    p.extend_from_slice(nonce);
    p.extend_from_slice(&[0, 0, kind]);
    p.extend_from_slice(&symmetric.0.to_be_bytes());
    p.extend_from_slice(&hash.0.to_be_bytes());
    p
}

fn hmac_parameters(nonce: &[u8]) -> Vec<u8> {
    start_parameters(nonce, SessionType::HMAC.0, Alg::NULL, Alg::SHA256)
}

struct Session {
    handle: u32,
    nonce_tpm: Vec<u8>,
}

fn start(device: &mut Device) -> Result<Session, ResponseCode> {
    let null = PermanentHandle::NULL.0;
    let parameters = hmac_parameters(&[7; 32]);
    let (handles, reply) = plain(
        device,
        CommandCode::START_AUTH_SESSION,
        &[null, null],
        &parameters,
        1,
    )?;
    let mut r = Reader::new(&reply);
    let n = usize::from(r.u16().unwrap());
    let nonce_tpm = r.bytes(n).unwrap().to_vec();
    r.finish().unwrap();
    Ok(Session {
        handle: handles[0],
        nonce_tpm,
    })
}

/// SHA-256 digests list with one entry of `octet`.
fn digests(octet: u8) -> Vec<u8> {
    let mut p = 1u32.to_be_bytes().to_vec();
    p.extend_from_slice(&Alg::SHA256.0.to_be_bytes());
    p.extend_from_slice(&[octet; 32]);
    p
}

/// The command HMAC of an extend of `pcr`.
fn command_hmac(
    session: &Session,
    pcr: u32,
    nonce: &[u8],
    attributes: u8,
    parameters: &[u8],
) -> [u8; 32] {
    let cp = hash(&[&EXTEND.0.to_be_bytes(), &pcr.to_be_bytes(), parameters]);
    hmac_empty_key(&[&cp, nonce, &session.nonce_tpm, &[attributes]])
}

/// Sends an extend of PCR 0 with this block; on success checks the response HMAC and takes the new nonce.
fn extend(
    device: &mut Device,
    session: &mut Session,
    nonce: &[u8],
    attributes: u8,
    hmac: &[u8],
    parameters: &[u8],
) -> Result<(), ResponseCode> {
    let auth = AuthorizationCommand {
        session_handle: session.handle,
        nonce,
        attributes,
        hmac,
    };
    let reply = exchange(
        device,
        SessionsTag::Sessions,
        EXTEND,
        &[0],
        &[auth],
        parameters,
    );
    let s = success(&reply, 0)?;
    let ack = s.authorizations.first().unwrap();
    assert_eq!(ack.attributes, attributes);
    assert_eq!(ack.nonce.len(), session.nonce_tpm.len());
    assert_ne!(ack.nonce, session.nonce_tpm, "a new nonceTPM each time");
    if hmac.is_empty() {
        assert_eq!(ack.hmac, []);
    } else {
        let rp = hash(&[&0u32.to_be_bytes(), &EXTEND.0.to_be_bytes(), s.parameters]);
        assert_eq!(
            ack.hmac,
            hmac_empty_key(&[&rp, ack.nonce, nonce, &[attributes]])
        );
    }
    session.nonce_tpm = ack.nonce.to_vec();
    Ok(())
}

/// A correct extend of PCR 0.
fn good(device: &mut Device, session: &mut Session, attributes: u8) -> Result<(), ResponseCode> {
    let parameters = digests(0x11);
    let hmac = command_hmac(session, 0, &[9; 16], attributes, &parameters);
    extend(device, session, &[9; 16], attributes, &hmac, &parameters)
}

fn update_counter(device: &mut Device) -> u32 {
    let (_, reply) = plain(device, CommandCode::PCR_READ, &[], &0u32.to_be_bytes(), 0).unwrap();
    Reader::new(&reply).u32().unwrap()
}

fn name(code: Result<(), ResponseCode>) -> String {
    code.unwrap_err().base_name().unwrap().to_owned()
}

fn flush(device: &mut Device, handle: u32) -> Result<(), ResponseCode> {
    let parameters = handle.to_be_bytes();
    plain(device, CommandCode::FLUSH_CONTEXT, &[], &parameters, 0).map(|_| ())
}

#[test]
fn an_hmac_session_authorizes_extends_and_rolls_its_nonce() {
    let mut device = started();
    let mut session = start(&mut device).unwrap();
    assert_eq!(session.handle, FIRST);
    assert_eq!(session.nonce_tpm.len(), 32);
    for n in 1..=3 {
        good(&mut device, &mut session, 1).unwrap();
        assert_eq!(update_counter(&mut device), n);
    }
    // With an empty key the HMAC may be left out, and then none comes back.
    extend(&mut device, &mut session, &[], 1, &[], &digests(0x11)).unwrap();
    assert_eq!(update_counter(&mut device), 4);
}

#[test]
fn a_replayed_or_altered_command_is_refused_and_changes_nothing() {
    let mut device = started();
    let mut session = start(&mut device).unwrap();
    let parameters = digests(0x11);
    let hmac = command_hmac(&session, 0, &[9; 16], 1, &parameters);
    let before = session.nonce_tpm.clone();
    extend(&mut device, &mut session, &[9; 16], 1, &hmac, &parameters).unwrap();

    // The same octets again: the nonce has moved on.
    let replay = extend(&mut device, &mut session, &[9; 16], 1, &hmac, &parameters);
    assert_eq!(name(replay), "TPM_RC_BAD_AUTH");
    assert_ne!(before, session.nonce_tpm);

    let fresh = command_hmac(&session, 0, &[9; 16], 1, &parameters);
    for (nonce, attributes, mac, sent) in [
        (&[8; 16], 1, fresh, parameters.clone()),
        (&[9; 16], 0, fresh, parameters.clone()),
        (&[9; 16], 1, fresh, digests(0x12)),
        (
            &[9; 16],
            1,
            command_hmac(&session, 1, &[9; 16], 1, &parameters),
            parameters.clone(),
        ),
    ] {
        let refused = extend(&mut device, &mut session, nonce, attributes, &mac, &sent);
        assert_eq!(name(refused), "TPM_RC_BAD_AUTH");
    }
    assert_eq!(update_counter(&mut device), 1);
    // A refusal leaves the session as it was.
    extend(&mut device, &mut session, &[9; 16], 1, &fresh, &parameters).unwrap();
}

#[test]
fn a_session_ends_when_asked_to_and_not_after_a_failure() {
    let mut device = started();
    let mut session = start(&mut device).unwrap();
    // continueSession clear, on a command that fails: the session stays.
    let short = &digests(0x11)[..5];
    let hmac = command_hmac(&session, 0, &[9; 16], 0, short);
    let failed = extend(&mut device, &mut session, &[9; 16], 0, &hmac, short);
    assert_eq!(name(failed), "TPM_RC_INSUFFICIENT");
    good(&mut device, &mut session, 0).unwrap();
    assert_eq!(
        good(&mut device, &mut session, 1),
        Err(ResponseCode::REFERENCE_S0)
    );
    assert_eq!(name(flush(&mut device, FIRST)), "TPM_RC_HANDLE");
}

#[test]
fn three_sessions_load_and_flush_frees_one() {
    let mut device = started();
    let handles: Vec<_> = (0..3).map(|_| start(&mut device).unwrap().handle).collect();
    assert_eq!(handles, [FIRST, FIRST + 1, FIRST + 2]);
    assert_eq!(
        start(&mut device).err(),
        Some(ResponseCode::SESSION_HANDLES)
    );
    // The upper octet of a session handle is ignored.
    flush(&mut device, 0x0300_0001).unwrap();
    assert_eq!(start(&mut device).unwrap().handle, FIRST + 1);
    assert_eq!(name(flush(&mut device, FIRST + 3)), "TPM_RC_HANDLE");
    assert_eq!(name(flush(&mut device, 0x8000_0000)), "TPM_RC_HANDLE");
    // Neither a session nor an object.
    for other in [0x4000_0001, 0x0100_0000, 0x8100_0000] {
        assert_eq!(flush(&mut device, other).unwrap_err().0, 0x1C4, "{other:x}");
    }
}

#[test]
fn a_reserved_attribute_bit_is_refused_as_such() {
    let mut device = started();
    let mut session = start(&mut device).unwrap();
    for attributes in [0x08, 0x10, 0x09] {
        let refused = good(&mut device, &mut session, attributes).unwrap_err();
        assert_eq!(refused.0, 0x9A1, "{attributes:#x}");
    }
}

#[test]
fn only_unsalted_sha256_sessions_start() {
    let mut device = started();
    let null = PermanentHandle::NULL.0;
    let owner = PermanentHandle::OWNER.0;
    let hmac = SessionType::HMAC.0;
    let cases = [
        ([owner, null], hmac_parameters(&[7; 32]), "TPM_RC_VALUE"),
        // Not an entity.
        (
            [null, 0x4000_0002],
            hmac_parameters(&[7; 32]),
            "TPM_RC_VALUE",
        ),
        ([null, null], hmac_parameters(&[7; 15]), "TPM_RC_SIZE"),
        ([null, null], hmac_parameters(&[7; 33]), "TPM_RC_SIZE"),
        (
            [null, null],
            // No TPM_SE has this value.
            start_parameters(&[7; 16], 0x02, Alg::NULL, Alg::SHA256),
            "TPM_RC_VALUE",
        ),
        (
            [null, null],
            start_parameters(&[7; 16], hmac, Alg::AES, Alg::SHA256),
            // The authHash is read as the key size.
            "TPM_RC_VALUE",
        ),
        (
            [null, null],
            start_parameters(&[7; 16], hmac, Alg::NULL, Alg::SHA384),
            "TPM_RC_HASH",
        ),
    ];
    for (handles, parameters, expected) in cases {
        let code = CommandCode::START_AUTH_SESSION;
        let refused = plain(&mut device, code, &handles, &parameters, 1).map(|_| ());
        assert_eq!(name(refused), expected);
    }
    // None of those took a slot.
    assert_eq!(start(&mut device).unwrap().handle, FIRST);
}

#[test]
fn a_nonce_caller_may_not_be_longer_than_nonce_tpm() {
    let mut device = started();
    let null = PermanentHandle::NULL.0;
    let code = CommandCode::START_AUTH_SESSION;
    let parameters = hmac_parameters(&[7; 16]);
    let (handles, reply) = plain(&mut device, code, &[null, null], &parameters, 1).unwrap();
    let mut session = Session {
        handle: handles[0],
        nonce_tpm: reply[2..].to_vec(),
    };
    assert_eq!(session.nonce_tpm.len(), 16);
    let parameters = digests(0x11);
    let hmac = command_hmac(&session, 0, &[9; 17], 1, &parameters);
    let refused = extend(&mut device, &mut session, &[9; 17], 1, &hmac, &parameters);
    assert_eq!(name(refused), "TPM_RC_NONCE");
    good(&mut device, &mut session, 1).unwrap();
}
