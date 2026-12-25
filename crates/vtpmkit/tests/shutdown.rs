//! `TPM2_Shutdown`, `_TPM_Init` and the three ways of starting again (Library Rev 01.59 Part 3 9.3 and 9.4), with
//! `tpmkit` building the commands and splitting the responses.
//!
//! Which PCRs survive is PC Client PTP 1.05 Table 6. The counter values after a Restart and a Resume are this device's
//! choice, recorded in `docs/sources.md`. Nothing is a result about any other TPM.

use tpmkit::constants::{
    Alg, CommandCode, PermanentHandle, ResponseCode, SessionType, StartupType,
};
use tpmkit::framing::{
    AuthorizationCommand, FramingLimits, Response, SessionsTag, build_command, parse_response,
};
use tpmkit::marshal::Reader;
use vtpmkit::Device;

const OWNER: u32 = 0x4000_0001;
const INDEX: u32 = 0x0100_0001;
const PRIMARY: u32 = 0x8000_0000;
const SESSION: u32 = 0x0200_0000;

/// Sends one command, with an empty password for its first handle if `authorized`.
fn run(
    device: &mut Device,
    code: CommandCode,
    handles: &[u32],
    authorized: bool,
    parameters: &[u8],
) -> Result<Vec<u8>, ResponseCode> {
    let password = [AuthorizationCommand {
        session_handle: PermanentHandle::RS_PW.0,
        nonce: &[],
        attributes: 0,
        hmac: &[],
    }];
    let (tag, auth): (_, &[_]) = if authorized {
        (SessionsTag::Sessions, &password)
    } else {
        (SessionsTag::NoSessions, &[])
    };
    let limits = FramingLimits::unbounded();
    let mut command = [0; 1024];
    let n = build_command(&mut command, tag, code, handles, auth, parameters, &limits).unwrap();
    let reply = device.execute(&command[..n]);
    let response_handles =
        usize::from(code == CommandCode::CREATE_PRIMARY || code == CommandCode::START_AUTH_SESSION);
    match parse_response(&reply, response_handles, &limits).unwrap() {
        Response::Success(s) => Ok(s.parameters.to_vec()),
        Response::Error(e) => Err(e.code),
    }
}

fn startup(device: &mut Device, kind: StartupType) -> Result<(), ResponseCode> {
    let kind = kind.0.to_be_bytes();
    run(device, CommandCode::STARTUP, &[], false, &kind).map(|_| ())
}

fn shutdown(device: &mut Device, kind: StartupType) -> Result<(), ResponseCode> {
    let kind = kind.0.to_be_bytes();
    run(device, CommandCode::SHUTDOWN, &[], false, &kind).map(|_| ())
}

fn power_cycle(device: &mut Device, kind: StartupType) -> Result<(), ResponseCode> {
    device.tpm_init();
    startup(device, kind)
}

fn started() -> Device {
    let mut device = Device::new();
    startup(&mut device, StartupType::CLEAR).unwrap();
    device
}

fn extend_parameters() -> Vec<u8> {
    let mut p = 2u32.to_be_bytes().to_vec();
    p.extend_from_slice(&Alg::SHA256.0.to_be_bytes());
    p.extend_from_slice(&[0x11; 32]);
    p.extend_from_slice(&Alg::SHA384.0.to_be_bytes());
    p.extend_from_slice(&[0x22; 48]);
    p
}

fn extend(device: &mut Device, pcr: u32) {
    let p = extend_parameters();
    run(device, CommandCode::PCR_EXTEND, &[pcr], true, &p).unwrap();
}

/// The update counter, and one PCR in the SHA-256 and SHA-384 banks.
fn read(device: &mut Device, pcr: u32) -> (u32, Vec<u8>, Vec<u8>) {
    let mut bits = [0; 3];
    bits[pcr as usize / 8] = 1 << (pcr % 8);
    let mut p = 2u32.to_be_bytes().to_vec();
    for alg in [Alg::SHA256, Alg::SHA384] {
        p.extend_from_slice(&alg.0.to_be_bytes());
        p.push(3);
        p.extend_from_slice(&bits);
    }
    let reply = run(device, CommandCode::PCR_READ, &[], false, &p).unwrap();
    let mut r = Reader::new(&reply);
    let counter = r.u32().unwrap();
    // The two selections come back before the values.
    r.bytes(4 + 2 * 6).unwrap();
    assert_eq!(r.u32().unwrap(), 2);
    let mut value = || {
        let n = usize::from(r.u16().unwrap());
        r.bytes(n).unwrap().to_vec()
    };
    let (first, second) = (value(), value());
    (counter, first, second)
}

#[test]
fn a_resume_restores_pcr_0_to_15_and_the_counter() {
    let mut device = started();
    for pcr in [0, 15, 16, 23] {
        extend(&mut device, pcr);
    }
    let (counter, zero, zero_384) = read(&mut device, 0);
    let fifteen = read(&mut device, 15);
    shutdown(&mut device, StartupType::STATE).unwrap();
    power_cycle(&mut device, StartupType::STATE).unwrap();
    // PCR 17 to 20 are counted and set to their initial values: one each.
    assert_eq!(read(&mut device, 0), (counter + 4, zero, zero_384));
    assert_eq!(read(&mut device, 15).1, fifteen.1);
    for pcr in [16, 23] {
        let (_, value, value_384) = read(&mut device, pcr);
        assert_eq!((value, value_384), (vec![0; 32], vec![0; 48]), "PCR {pcr}");
    }
    assert_eq!(read(&mut device, 17).1, vec![0xFF; 32]);
}

#[test]
fn a_restart_keeps_the_counter_and_no_pcr() {
    let mut device = started();
    extend(&mut device, 0);
    let counter = read(&mut device, 0).0;
    shutdown(&mut device, StartupType::STATE).unwrap();
    power_cycle(&mut device, StartupType::CLEAR).unwrap();
    // PCR 0 to 15 and 17 to 20: one each.
    assert_eq!(
        read(&mut device, 0),
        (counter + 20, vec![0; 32], vec![0; 48])
    );
}

#[test]
fn without_a_state_shutdown_only_a_reset_is_possible() {
    let refused = |device: &mut Device| {
        let code = power_cycle(device, StartupType::STATE).unwrap_err();
        assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
        // The refusal leaves the device waiting for another Startup.
        startup(device, StartupType::CLEAR).unwrap();
        assert_eq!(read(device, 0), (0, vec![0; 32], vec![0; 48]));
    };
    let mut device = started();
    extend(&mut device, 0);
    refused(&mut device);

    extend(&mut device, 0);
    shutdown(&mut device, StartupType::CLEAR).unwrap();
    refused(&mut device);

    shutdown(&mut device, StartupType::STATE).unwrap();
    shutdown(&mut device, StartupType::CLEAR).unwrap();
    refused(&mut device);

    // A saved state is used once.
    shutdown(&mut device, StartupType::STATE).unwrap();
    power_cycle(&mut device, StartupType::STATE).unwrap();
    let code = power_cycle(&mut device, StartupType::STATE).unwrap_err();
    assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
}

#[test]
fn a_saved_state_outlasts_power_cycles_with_no_startup() {
    let mut device = started();
    extend(&mut device, 0);
    let before = read(&mut device, 0).1;
    shutdown(&mut device, StartupType::STATE).unwrap();
    device.tpm_init();
    power_cycle(&mut device, StartupType::STATE).unwrap();
    assert_eq!(read(&mut device, 0).1, before);
}

#[test]
fn only_a_change_to_saved_state_voids_a_shutdown() {
    let mut device = started();
    shutdown(&mut device, StartupType::STATE).unwrap();
    extend(&mut device, 0);
    let code = power_cycle(&mut device, StartupType::STATE).unwrap_err();
    assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
    startup(&mut device, StartupType::CLEAR).unwrap();

    shutdown(&mut device, StartupType::STATE).unwrap();
    // PCR 16 is not saved, a read changes nothing, and neither does a refused command or an extend with no digest.
    extend(&mut device, 16);
    run(&mut device, CommandCode::PCR_RESET, &[16], true, &[]).unwrap();
    read(&mut device, 0);
    let p = extend_parameters();
    run(&mut device, CommandCode::PCR_EXTEND, &[17], true, &p).unwrap_err();
    let none = 0u32.to_be_bytes();
    run(&mut device, CommandCode::PCR_EXTEND, &[0], true, &none).unwrap();
    power_cycle(&mut device, StartupType::STATE).unwrap();
}

#[test]
fn a_startup_flushes_objects_and_sessions_and_keeps_the_seed_and_nv() {
    let mut device = started();
    // A storage primary, as tests/keys.rs lays it out.
    let public = [
        &[0, 0x23, 0, 0x0B, 0, 3, 4, 0x72, 0, 0][..],
        &[0, 6, 0, 128, 0, 0x43, 0, 0x10, 0, 3, 0, 0x10, 0, 0, 0, 0],
    ]
    .concat();
    let size = u16::try_from(public.len()).unwrap().to_be_bytes();
    let creation = [&[0, 4, 0, 0, 0, 0][..], &size, &public, &[0; 6]].concat();
    // The `outPublic` that leads the response.
    let primary = |device: &mut Device| {
        let code = CommandCode::CREATE_PRIMARY;
        let reply = run(device, code, &[OWNER], true, &creation).unwrap();
        let mut r = Reader::new(&reply);
        let n = usize::from(r.u16().unwrap());
        r.bytes(n).unwrap().to_vec()
    };
    let first = primary(&mut device);

    // An unbound, unsalted HMAC session with SHA-256.
    let mut start = vec![0, 16];
    start.extend_from_slice(&[7; 16]);
    start.extend_from_slice(&[0, 0, SessionType::HMAC.0, 0, 0x10, 0, 0x0B]);
    let null = [PermanentHandle::NULL.0; 2];
    run(
        &mut device,
        CommandCode::START_AUTH_SESSION,
        &null,
        false,
        &start,
    )
    .unwrap();

    // An index of 4 octets that the owner writes and reads.
    let mut define = vec![0, 0, 0, 14];
    define.extend_from_slice(&INDEX.to_be_bytes());
    define.extend_from_slice(&[0, 0x0B, 0, 2, 0, 2, 0, 0, 0, 4]);
    run(
        &mut device,
        CommandCode::NV_DEFINE_SPACE,
        &[OWNER],
        true,
        &define,
    )
    .unwrap();
    let write = [0, 4, 1, 2, 3, 4, 0, 0];
    let handles = [OWNER, INDEX];
    run(&mut device, CommandCode::NV_WRITE, &handles, true, &write).unwrap();

    shutdown(&mut device, StartupType::STATE).unwrap();
    power_cycle(&mut device, StartupType::STATE).unwrap();

    for handle in [PRIMARY, SESSION] {
        let code = run(
            &mut device,
            CommandCode::FLUSH_CONTEXT,
            &[],
            false,
            &handle.to_be_bytes(),
        )
        .unwrap_err();
        assert_eq!(code.base_name(), Some("TPM_RC_HANDLE"), "{handle:#x}");
    }
    assert_eq!(primary(&mut device), first);
    let read = [0, 4, 0, 0];
    assert_eq!(
        run(&mut device, CommandCode::NV_READ, &handles, true, &read).unwrap(),
        [0, 4, 1, 2, 3, 4]
    );
}

#[test]
fn a_power_cycle_takes_nothing_but_startup() {
    let mut device = started();
    device.tpm_init();
    assert_eq!(
        shutdown(&mut device, StartupType::STATE),
        Err(ResponseCode::INITIALIZE)
    );
}

#[test]
fn a_malformed_shutdown_saves_nothing() {
    let mut device = started();
    for (parameters, name) in [
        (&[0, 2][..], "TPM_RC_VALUE"),
        (&[0], "TPM_RC_INSUFFICIENT"),
        (&[0, 1, 0], "TPM_RC_SIZE"),
    ] {
        let code = run(&mut device, CommandCode::SHUTDOWN, &[], false, parameters).unwrap_err();
        assert_eq!(code.base_name(), Some(name));
    }
    let code = run(&mut device, CommandCode::SHUTDOWN, &[0], true, &[0, 1]).unwrap_err();
    assert_eq!(code.base_name(), Some("TPM_RC_AUTH_CONTEXT"));
    let code = power_cycle(&mut device, StartupType::STATE).unwrap_err();
    assert_eq!(code.base_name(), Some("TPM_RC_VALUE"));
}
