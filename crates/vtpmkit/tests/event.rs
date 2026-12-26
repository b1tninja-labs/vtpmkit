//! `TPM2_PCR_Event`, with `tpmkit` building the commands and splitting the responses.
//!
//! The digests and PCR values were computed outside the device (Python `hashlib`) and are written here as constants.
//! Nothing is a result about any other TPM.

use std::fmt::Write as _;

use tpmkit::constants::{CommandCode, PermanentHandle, ResponseClass, ResponseCode, StartupType};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const NULL: u32 = 0x4000_0007;

/// The digests of the octets `an event`.
const DIGEST_256: &str = "f2ee906a036a2b3a0eef109b1b20454c579536358ef3a1e4202f6eaecaefc5b4";
const DIGEST_384: &str = "53430bf8755fb7bea457565ba7d5204f72c067b1076e6ffb28f60e3880190a9f26d740c52c401cff42bd302e43848307";
/// A PCR of zeros extended with those.
const PCR_256: &str = "1a404345d5c60970a44c1ce0a1755f6e9e77542dc54d12f2e1ae99330bf38d3e";
const PCR_384: &str = "c332aa37a33927ef71a819259a713b81e8883d326ecae72e1dc3cfd653e6bf1d02d9c38fd9682baf35ad2f3e161c1a4a";
/// The digests of no octets, and of 1024 octets of 0x5A.
const EMPTY_256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const EMPTY_384: &str = "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b";
const LONGEST_256: &str = "e8fb68ce4d4d002dba40c0a459d96807c96ded1c2fdefae3f56f8a0c06a4fecf";
const LONGEST_384: &str = "7b4bc64879c12eb8f63520cca6c065ba559e6958f592453d734317ccc67d50cf3f6b709a730c2244f8101448adf83ad4";

fn hex(octets: &[u8]) -> String {
    octets.iter().fold(String::new(), |mut text, b| {
        write!(text, "{b:02x}").unwrap();
        text
    })
}

fn exchange(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    password: Option<&[u8]>,
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let auth: Vec<_> = password
        .map(|hmac| AuthorizationCommand {
            session_handle: PermanentHandle::RS_PW.0,
            nonce: &[],
            attributes: 0,
            hmac,
        })
        .into_iter()
        .collect();
    let tag = if auth.is_empty() {
        SessionsTag::NoSessions
    } else {
        SessionsTag::Sessions
    };
    let mut command = [0; 2048];
    let n = build_command(&mut command, tag, code, handles, &auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 0, &limits).unwrap() {
        Response::Success(s) => {
            assert_eq!(s.tag, tag);
            assert_eq!(s.authorizations.len(), auth.len());
            Ok(s.parameters.to_vec())
        }
        Response::Error(e) => Err(e.code),
    }
}

fn startup(device: &mut Device, kind: StartupType) -> Result<Vec<u8>, ResponseCode> {
    let p = kind.0.to_be_bytes();
    exchange(device, CommandCode::STARTUP, &[], None, &p)
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR).unwrap();
    device
}

fn sized(data: &[u8]) -> Vec<u8> {
    let mut p = u16::try_from(data.len()).unwrap().to_be_bytes().to_vec();
    p.extend_from_slice(data);
    p
}

/// The returned digests, SHA-256 then SHA-384.
fn event(device: &mut Device, pcr: u32, data: &[u8]) -> Result<[String; 2], ResponseCode> {
    let code = CommandCode::PCR_EVENT;
    let reply = exchange(device, code, &[pcr], Some(&[]), &sized(data))?;
    let mut r = Reader::new(&reply);
    assert_eq!(r.u32().unwrap(), 2);
    let digests = [(0x000B, 32), (0x000C, 48)].map(|(alg, size)| {
        assert_eq!(r.u16().unwrap(), alg);
        hex(r.bytes(size).unwrap())
    });
    r.finish().unwrap();
    Ok(digests)
}

/// The update counter and one PCR in both banks.
fn read(device: &mut Device, pcr: u32) -> (u32, [String; 2]) {
    let mut bits = [0; 3];
    bits[pcr as usize / 8] = 1 << (pcr % 8);
    let mut p = 2u32.to_be_bytes().to_vec();
    for alg in [0x0B, 0x0C] {
        p.extend_from_slice(&[0, alg, 3]);
        p.extend_from_slice(&bits);
    }
    let code = CommandCode::PCR_READ;
    let reply = exchange(device, code, &[], None, &p).unwrap();
    let mut r = Reader::new(&reply);
    let counter = r.u32().unwrap();
    assert_eq!(r.u32().unwrap(), 2);
    r.bytes(12).unwrap();
    assert_eq!(r.u32().unwrap(), 2);
    let values = [32, 48].map(|size| {
        assert_eq!(r.u16().unwrap(), size);
        hex(r.bytes(usize::from(size)).unwrap())
    });
    (counter, values)
}

fn zeros() -> [String; 2] {
    ["00".repeat(32), "00".repeat(48)]
}

#[test]
fn an_event_is_hashed_for_each_bank_and_extended() {
    let mut device = started();
    assert_eq!(
        event(&mut device, 0, b"an event"),
        Ok([DIGEST_256.into(), DIGEST_384.into()])
    );
    // Once for each bank that changed.
    assert_eq!(read(&mut device, 0), (2, [PCR_256.into(), PCR_384.into()]));
    assert_eq!(read(&mut device, 1), (2, zeros()));
    // PCR 16 does not count.
    event(&mut device, 16, b"an event").unwrap();
    assert_eq!(read(&mut device, 16), (2, [PCR_256.into(), PCR_384.into()]));
}

#[test]
fn an_event_on_the_null_handle_only_answers_the_digests() {
    let mut device = started();
    assert_eq!(
        event(&mut device, NULL, b"an event"),
        Ok([DIGEST_256.into(), DIGEST_384.into()])
    );
    for pcr in [0, 7, 23] {
        assert_eq!(read(&mut device, pcr), (0, zeros()));
    }
}

#[test]
fn the_event_data_may_be_empty_or_1024_octets() {
    let mut device = started();
    assert_eq!(
        event(&mut device, NULL, &[]),
        Ok([EMPTY_256.into(), EMPTY_384.into()])
    );
    assert_eq!(
        event(&mut device, NULL, &[0x5A; 1024]),
        Ok([LONGEST_256.into(), LONGEST_384.into()])
    );
    let refused = event(&mut device, 0, &[0x5A; 1025]).unwrap_err();
    assert_eq!(refused.base_name(), Some("TPM_RC_SIZE"));
    assert_eq!(
        refused.decode(),
        ResponseClass::Parameter {
            code: 0x15,
            number: 1
        }
    );
    assert_eq!(read(&mut device, 0), (0, zeros()));
}

#[test]
fn a_refused_event_changes_nothing() {
    let mut device = started();
    let code = CommandCode::PCR_EVENT;
    let send = |device: &mut Device, pcr, password: Option<&[u8]>, p: &[u8]| {
        exchange(device, code, &[pcr], password, p)
            .unwrap_err()
            .base_name()
    };
    let p = sized(b"an event");
    // The size cut off, and data shorter than the size says.
    for short in [&p[..1], &p[..5]] {
        let got = send(&mut device, 0, Some(&[]), short);
        assert_eq!(got, Some("TPM_RC_INSUFFICIENT"));
    }
    let long = [p.clone(), vec![0]].concat();
    assert_eq!(send(&mut device, 0, Some(&[]), &long), Some("TPM_RC_SIZE"));
    // Past the last PCR, and an object's handle.
    for pcr in [24, 0x8000_0000] {
        let got = send(&mut device, pcr, Some(&[]), &p);
        assert_eq!(got, Some("TPM_RC_VALUE"), "{pcr:#x}");
    }
    assert_eq!(
        send(&mut device, 0, Some(b"no"), &p),
        Some("TPM_RC_BAD_AUTH")
    );
    assert_eq!(send(&mut device, 0, None, &p), Some("TPM_RC_AUTH_MISSING"));
    for pcr in 17..=22 {
        let got = send(&mut device, pcr, Some(&[]), &p);
        assert_eq!(got, Some("TPM_RC_LOCALITY"), "PCR {pcr}");
    }
    assert_eq!(read(&mut device, 0), (0, zeros()));
    assert_eq!(read(&mut device, 17).0, 0);
}

#[test]
fn an_event_voids_the_saved_state() {
    let mut device = started();
    let save = StartupType::STATE.0.to_be_bytes();
    exchange(&mut device, CommandCode::SHUTDOWN, &[], None, &save).unwrap();
    event(&mut device, 0, b"an event").unwrap();
    device.tpm_init();
    let refused = startup(&mut device, StartupType::STATE).unwrap_err();
    assert_eq!(refused.base_name(), Some("TPM_RC_VALUE"));
}
