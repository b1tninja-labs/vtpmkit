//! `TPM2_GetRandom`, with `tpmkit` building the command and splitting the response.
//!
//! What is checked is the shape of the answer and that two answers differ; nothing here measures randomness.

use tpmkit::constants::{CommandCode, ResponseCode, StartupType};
use tpmkit::framing::{FramingLimits, Response, SessionsTag, build_command, parse_response};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

fn send(
    device: &mut Device,
    code: CommandCode,
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let mut command = [0; 64];
    let tag = SessionsTag::NoSessions;
    let n = build_command(&mut command, tag, code, &[], &[], parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    match parse_response(&reply, 0, &limits).unwrap() {
        Response::Success(s) => Ok(s.parameters.to_vec()),
        Response::Error(e) => Err(e.code),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    let clear = StartupType::CLEAR.0.to_be_bytes();
    send(&mut device, CommandCode::STARTUP, &clear).unwrap();
    device
}

/// The octets of the `TPM2B_DIGEST` answered to a request for `wanted`.
fn random(device: &mut Device, wanted: u16) -> Vec<u8> {
    let reply = send(device, CommandCode::GET_RANDOM, &wanted.to_be_bytes()).unwrap();
    let mut r = Reader::new(&reply);
    let n = usize::from(r.u16().unwrap());
    let octets = r.bytes(n).unwrap().to_vec();
    r.finish().unwrap();
    octets
}

#[test]
fn as_many_octets_as_asked_up_to_a_sha_384_digest() {
    let mut device = started();
    for (wanted, given) in [(0, 0), (1, 1), (16, 16), (48, 48), (49, 48), (u16::MAX, 48)] {
        assert_eq!(random(&mut device, wanted).len(), given, "{wanted}");
    }
    let (first, second) = (random(&mut device, 48), random(&mut device, 48));
    assert_ne!(first, second);
    // All of the answer is drawn, the end of it too.
    assert_ne!(first[32..], [0; 16]);
}

#[test]
fn a_malformed_or_early_request_is_refused() {
    let code = send(&mut Device::new(), CommandCode::GET_RANDOM, &[0, 1]);
    assert_eq!(code, Err(ResponseCode::INITIALIZE));
    let mut device = started();
    let code = send(&mut device, CommandCode::GET_RANDOM, &[0]);
    assert_eq!(code, Err(ResponseCode(0x1DA)));
    let code = send(&mut device, CommandCode::GET_RANDOM, &[0, 1, 0]);
    assert_eq!(code, Err(ResponseCode::SIZE));
}
