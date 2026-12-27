//! ROADMAP rung 2: `tpmkit`, the client, drives the device: startup and one capability query.
//!
//! `tpmkit` builds every command and splits every response; the device shares no code with it. Both were written from
//! the same reading of TCG TPM 2.0 Library Rev 01.59, so agreement here is not a statement about any other TPM.

use tpmkit::constants::{
    Capability, CommandCode, Property, ResponseClass, ResponseCode, StartupType,
};
use tpmkit::framing::{FramingLimits, Response, SessionsTag, build_command, parse_response};
use tpmkit::marshal::Reader;
use tpmkit::transport::{Transport, TransportError};
use vtpmkit::Device;

/// The device behind `tpmkit`'s transport trait.
struct Wire(Device);

impl Transport for Wire {
    type Error = TransportError;

    fn exchange(&mut self, command: &[u8], response: &mut [u8]) -> Result<usize, Self::Error> {
        let reply = self.0.execute(command);
        let capacity = response.len();
        response
            .get_mut(..reply.len())
            .ok_or(TransportError::ResponseTooLong {
                needed: reply.len(),
                capacity,
            })?
            .copy_from_slice(&reply);
        Ok(reply.len())
    }
}

/// Sends one command and returns the parameters of the reply, or its response code.
fn send(wire: &mut Wire, code: CommandCode, parameters: &[u8]) -> Result<Vec<u8>, ResponseCode> {
    let limits = FramingLimits::unbounded();
    let (mut command, mut reply) = ([0; 64], [0; 256]);
    let n = build_command(
        &mut command,
        SessionsTag::NoSessions,
        code,
        &[],
        &[],
        parameters,
        &limits,
    )
    .unwrap();
    let n = wire.exchange(&command[..n], &mut reply).unwrap();
    match parse_response(&reply[..n], 0, &limits).unwrap() {
        Response::Success(s) => Ok(s.parameters.to_vec()),
        Response::Error(e) => Err(e.code),
    }
}

fn startup(wire: &mut Wire, kind: StartupType) -> Result<Vec<u8>, ResponseCode> {
    send(wire, CommandCode::STARTUP, &kind.0.to_be_bytes())
}

fn query(capability: u32, first: u32, count: u32) -> Vec<u8> {
    [capability, first, count]
        .iter()
        .flat_map(|w| w.to_be_bytes())
        .collect()
}

/// `moreData` and the tagged properties of a reply.
fn properties(wire: &mut Wire, first: u32, count: u32) -> (bool, Vec<(u32, u32)>) {
    let capability = Capability::TPM_PROPERTIES.0;
    let reply = send(
        wire,
        CommandCode::GET_CAPABILITY,
        &query(capability, first, count),
    )
    .unwrap();
    let mut r = Reader::new(&reply);
    let more = r.u8().unwrap();
    assert!(more < 2, "moreData is YES or NO");
    assert_eq!(r.u32().unwrap(), capability);
    let n = r.u32().unwrap();
    let list = (0..n)
        .map(|_| (r.u32().unwrap(), r.u32().unwrap()))
        .collect();
    r.finish().unwrap();
    (more == 1, list)
}

fn started() -> Wire {
    let mut wire = Wire(Device::new());
    assert_eq!(startup(&mut wire, StartupType::CLEAR), Ok(Vec::new()));
    wire
}

#[test]
fn nothing_but_startup_is_taken_before_startup() {
    let mut wire = Wire(Device::new());
    let ask = query(Capability::TPM_PROPERTIES.0, Property::MANUFACTURER.0, 1);
    assert_eq!(
        send(&mut wire, CommandCode::GET_CAPABILITY, &ask),
        Err(ResponseCode::INITIALIZE)
    );
    assert_eq!(startup(&mut wire, StartupType::CLEAR), Ok(Vec::new()));
    assert!(send(&mut wire, CommandCode::GET_CAPABILITY, &ask).is_ok());
    assert_eq!(
        startup(&mut wire, StartupType::CLEAR),
        Err(ResponseCode::INITIALIZE)
    );
}

#[test]
fn a_refused_startup_leaves_the_device_unstarted() {
    let mut wire = Wire(Device::new());
    // STATE with nothing saved, and a type that does not exist.
    for kind in [StartupType::STATE, StartupType(7)] {
        let code = startup(&mut wire, kind).unwrap_err();
        assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
        assert_eq!(
            code.decode(),
            ResponseClass::Parameter { code: 4, number: 1 }
        );
    }
    let short = send(&mut wire, CommandCode::STARTUP, &[0]).unwrap_err();
    assert_eq!(short.base_name(), Some("TPM_RC_INSUFFICIENT"));
    assert_eq!(
        send(&mut wire, CommandCode::STARTUP, &[0, 0, 0]),
        Err(ResponseCode::SIZE)
    );
    assert_eq!(startup(&mut wire, StartupType::CLEAR), Ok(Vec::new()));
}

#[test]
fn the_revision_is_read_from_the_properties() {
    let mut wire = started();
    let (more, list) = properties(&mut wire, Property::FAMILY_INDICATOR.0, 5);
    assert!(more);
    assert_eq!(
        list,
        [
            (Property::FAMILY_INDICATOR.0, u32::from_be_bytes(*b"2.0\0")),
            (Property::LEVEL.0, 0),
            (Property::REVISION.0, 159),
            (Property::DAY_OF_YEAR.0, 32),
            (Property::YEAR.0, 2026),
        ]
    );
}

#[test]
fn the_identity_says_virtual_and_names_no_vendor() {
    let mut wire = started();
    let (more, list) = properties(&mut wire, Property::MANUFACTURER.0, 100);
    assert!(!more);
    // A simulator's value in the TCG registry (1.08, Table 3), so nobody's product.
    let simulator = u32::from_be_bytes(*b"SIM0");
    assert_eq!(list[0], (Property::MANUFACTURER.0, simulator));
    let text: Vec<u8> = list[1..]
        .iter()
        .flat_map(|(_, v)| v.to_be_bytes())
        .collect();
    assert_eq!(text, b"vtpmkit virtual\0");
}

#[test]
fn a_query_returns_one_group_and_says_when_there_is_more() {
    let mut wire = started();
    // Below the fixed group: from its start.
    assert_eq!(properties(&mut wire, 0, 1).1[0].0, 0x100);
    // Below the first property of its group: the next higher one.
    assert_eq!(properties(&mut wire, 0x100, 1).1[0].0, 0x100);
    // Exactly the rest, one fewer, and none asked for.
    assert_eq!(
        properties(&mut wire, 0x108, 2),
        (
            false,
            vec![
                (0x108, u32::from_be_bytes(*b"virt")),
                (0x109, u32::from_be_bytes(*b"ual\0")),
            ]
        )
    );
    assert!(properties(&mut wire, 0x108, 1).0);
    assert_eq!(properties(&mut wire, 0x108, 0), (true, Vec::new()));
    // Past the last, and in groups that hold nothing: no run into another group.
    for first in [0x10A, 0x212, 0x300] {
        assert_eq!(
            properties(&mut wire, first, 100),
            (false, Vec::new()),
            "{first:#x}"
        );
    }
}

#[test]
fn what_is_not_implemented_is_refused() {
    let mut wire = started();
    let ask = query(Capability::ECC_CURVES.0, 0, 1);
    let code = send(&mut wire, CommandCode::GET_CAPABILITY, &ask).unwrap_err();
    assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
    let short = send(&mut wire, CommandCode::GET_CAPABILITY, &ask[..6]).unwrap_err();
    assert_eq!(
        short.decode(),
        ResponseClass::Parameter {
            code: 0x1A,
            number: 2
        }
    );
    assert_eq!(
        send(&mut wire, CommandCode::CHANGE_EPS, &[]),
        Err(ResponseCode::COMMAND_CODE)
    );
    // A sessions tag, by hand: the device has no sessions yet.
    let command = [0x80, 0x02, 0, 0, 0, 12, 0, 0, 0x01, 0x44, 0, 0];
    let reply = Device::new().execute(&command);
    assert_eq!(reply, [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x45]);
}
