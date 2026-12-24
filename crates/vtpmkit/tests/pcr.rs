//! ROADMAP rung 3: PCR read and extend, with `tpmkit` building the commands and splitting the responses.
//!
//! The extended values were computed outside the device (Python `hashlib`: SHA-256 of the old value and the digest) and
//! are written here as constants. Nothing is a result about any other TPM.

use std::fmt::Write as _;

use tpmkit::constants::{Alg, CommandCode, PermanentHandle, ResponseCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

/// A PCR of zeros extended once with 32 octets of 0x11.
const ONCE: &str = "8878b15a7d6a3a4f464e8f9f42591dbc0cf4bedea0ec309003d2b2ee53655ef8";
/// Extended twice with the same digest.
const TWICE: &str = "dfb05b0f8ef7f253a3e2da3d8b2d14ffd928bba31f912ce36d3a929dc8b86d14";

fn hex(octets: &[u8]) -> String {
    let mut text = String::new();
    for b in octets {
        write!(text, "{b:02x}").unwrap();
    }
    text
}

fn run(
    device: &mut Device,
    tag: SessionsTag,
    code: CommandCode,
    handles: &[u32],
    auth: &[AuthorizationCommand<'_>],
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 256];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 0, &limits).unwrap() {
        Response::Success(s) => {
            assert_eq!(s.tag, tag, "a success answers with the command's tag");
            assert_eq!(s.authorizations.len(), auth.len());
            for a in &s.authorizations {
                assert_eq!((a.nonce.len(), a.attributes, a.hmac.len()), (0, 1, 0));
            }
            Ok(s.parameters.to_vec())
        }
        Response::Error(e) => Err(e.code),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    let code = CommandCode::STARTUP;
    run(&mut device, SessionsTag::NoSessions, code, &[], &[], &clear).unwrap();
    device
}

fn password(value: &[u8]) -> AuthorizationCommand<'_> {
    AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: value,
    }
}

fn digests(alg: Alg) -> Vec<u8> {
    let mut p = 1u32.to_be_bytes().to_vec();
    p.extend_from_slice(&alg.0.to_be_bytes());
    p.extend_from_slice(&[0x11; 32]);
    p
}

fn extend_with(
    device: &mut Device,
    pcr: u32,
    auth: AuthorizationCommand<'_>,
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let code = CommandCode::PCR_EXTEND;
    run(
        device,
        SessionsTag::Sessions,
        code,
        &[pcr],
        &[auth],
        parameters,
    )
}

fn extend(device: &mut Device, pcr: u32) -> Result<Vec<u8>, ResponseCode> {
    extend_with(device, pcr, password(&[]), &digests(Alg::SHA256))
}

fn selection(bits: [u8; 3]) -> Vec<u8> {
    let mut p = 1u32.to_be_bytes().to_vec();
    p.extend_from_slice(&Alg::SHA256.0.to_be_bytes());
    p.push(3);
    p.extend_from_slice(&bits);
    p
}

/// The update counter, the returned selection and the values.
fn read(device: &mut Device, bits: [u8; 3]) -> (u32, [u8; 3], Vec<String>) {
    let code = CommandCode::PCR_READ;
    let reply = run(
        device,
        SessionsTag::NoSessions,
        code,
        &[],
        &[],
        &selection(bits),
    )
    .unwrap();
    let mut r = Reader::new(&reply);
    let counter = r.u32().unwrap();
    assert_eq!(r.u32().unwrap(), 1);
    assert_eq!(r.u16().unwrap(), Alg::SHA256.0);
    assert_eq!(r.u8().unwrap(), 3);
    let given = r.bytes(3).unwrap().try_into().unwrap();
    let n = r.u32().unwrap();
    let values = (0..n)
        .map(|_| {
            assert_eq!(r.u16().unwrap(), 32);
            hex(r.bytes(32).unwrap())
        })
        .collect();
    r.finish().unwrap();
    (counter, given, values)
}

fn value(device: &mut Device, pcr: u32) -> String {
    let mut bits = [0; 3];
    bits[pcr as usize / 8] = 1 << (pcr % 8);
    read(device, bits).2.remove(0)
}

#[test]
fn an_extend_hashes_the_old_value_with_the_digest_and_counts() {
    let mut device = started();
    assert_eq!(value(&mut device, 0), "00".repeat(32));
    assert_eq!(extend(&mut device, 0), Ok(Vec::new()));
    assert_eq!(value(&mut device, 0), ONCE);
    assert_eq!(extend(&mut device, 0), Ok(Vec::new()));
    assert_eq!(value(&mut device, 0), TWICE);
    assert_eq!(value(&mut device, 1), "00".repeat(32));
    assert_eq!(read(&mut device, [0; 3]).0, 2);
}

#[test]
fn startup_values_follow_the_profile() {
    let mut device = started();
    for pcr in 0..24 {
        let octet = if (17..=22).contains(&pcr) { "ff" } else { "00" };
        assert_eq!(value(&mut device, pcr), octet.repeat(32), "PCR {pcr}");
    }
}

#[test]
fn some_pcrs_are_uncounted_and_some_cannot_be_extended() {
    let mut device = started();
    for pcr in [16, 23] {
        assert_eq!(extend(&mut device, pcr), Ok(Vec::new()));
        assert_eq!(value(&mut device, pcr), ONCE);
    }
    for pcr in 17..=22 {
        assert_eq!(
            extend(&mut device, pcr),
            Err(ResponseCode::LOCALITY),
            "PCR {pcr}"
        );
        assert_eq!(value(&mut device, pcr), "ff".repeat(32));
    }
    assert_eq!(read(&mut device, [0; 3]).0, 0);
    // The null handle is accepted and changes nothing.
    assert_eq!(extend(&mut device, PermanentHandle::NULL.0), Ok(Vec::new()));
    assert_eq!(read(&mut device, [0; 3]).0, 0);
}

#[test]
fn a_read_returns_at_most_eight_and_says_which() {
    let mut device = started();
    let (_, given, values) = read(&mut device, [0xF0, 0xFF, 0x01]);
    assert_eq!(given, [0xF0, 0x0F, 0x00]);
    assert_eq!(values.len(), 8);
}

#[test]
fn a_refused_extend_changes_nothing() {
    let mut device = started();
    let good = digests(Alg::SHA256);
    let session = |code: ResponseCode| code.base_name().unwrap().to_owned();

    let wrong = extend_with(&mut device, 0, password(b"x"), &good).unwrap_err();
    assert_eq!(session(wrong), "TPM_RC_BAD_AUTH");
    let mut hmac = password(&[]);
    hmac.session_handle = 0x0200_0000;
    assert_eq!(
        extend_with(&mut device, 0, hmac, &good),
        Err(ResponseCode::REFERENCE_S0)
    );
    let mut nonce = password(&[]);
    nonce.nonce = &[1];
    let code = extend_with(&mut device, 0, nonce, &good).unwrap_err();
    assert_eq!(session(code), "TPM_RC_NONCE");
    let mut decrypt = password(&[]);
    decrypt.attributes = 0x20;
    let code = extend_with(&mut device, 0, decrypt, &good).unwrap_err();
    assert_eq!(session(code), "TPM_RC_ATTRIBUTES");

    for (parameters, name) in [
        (digests(Alg::SHA1), "TPM_RC_HASH"),
        (good[..good.len() - 1].to_vec(), "TPM_RC_INSUFFICIENT"),
        ([&good[..], &[0]].concat(), "TPM_RC_SIZE"),
        (2u32.to_be_bytes().to_vec(), "TPM_RC_SIZE"),
    ] {
        let code = extend_with(&mut device, 0, password(&[]), &parameters).unwrap_err();
        assert_eq!(session(code), name);
    }
    let code = extend(&mut device, 24).unwrap_err();
    assert_eq!(session(code), "TPM_RC_VALUE");
    assert_eq!(
        run(
            &mut device,
            SessionsTag::NoSessions,
            CommandCode::PCR_EXTEND,
            &[0],
            &[],
            &good
        ),
        Err(ResponseCode::AUTH_MISSING)
    );
    assert_eq!(value(&mut device, 0), "00".repeat(32));
    assert_eq!(read(&mut device, [0; 3]).0, 0);
    // A password of zeros is the empty one.
    assert!(extend_with(&mut device, 0, password(&[0, 0]), &good).is_ok());
}

#[test]
fn every_truncation_and_single_octet_change_of_an_extend_is_answered() {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 128];
    let n = build_command(
        &mut command,
        SessionsTag::Sessions,
        CommandCode::PCR_EXTEND,
        &[0],
        &[password(&[])],
        &digests(Alg::SHA256),
        &limits,
    )
    .unwrap();
    let mut device = started();
    // Cut anywhere, with a size that says so, so that the cut reaches the later checks.
    for len in 10..n {
        let mut cut = command[..len].to_vec();
        cut[2..6].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
        let reply = device.execute(&cut);
        assert_eq!(reply.len(), 10, "length {len}");
        assert_ne!(reply[6..], [0, 0, 0, 0], "length {len}");
    }
    assert_eq!(value(&mut device, 0), "00".repeat(32));
    for at in 0..n {
        for octet in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
            let mut changed = command[..n].to_vec();
            changed[at] = octet;
            assert!(device.execute(&changed).len() >= 10, "octet {at}");
        }
    }
}
