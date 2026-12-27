//! `TPM2_SelfTest`, `IncrementalSelfTest`, `GetTestResult`, `StirRandom` and `TestParms`.
//!
//! The commands are written by hand, with the command and response codes of the TCG TPM 2.0 Library Rev 01.59 Part 4
//! defines. Nothing is a result about any other TPM.

use vtpmkit::Device;

const INCREMENTAL: u32 = 0x142;
const SELF_TEST: u32 = 0x143;
const STARTUP: u32 = 0x144;
const STIR: u32 = 0x146;
const RESULT: u32 = 0x17C;
const PARMS: u32 = 0x18A;

const NEEDS_TEST: u32 = 0x153;
const SIZE: u32 = 0x095;
/// The bits of a format-one code about parameter 1.
const P1: u32 = 0x140;

const HMAC: u16 = 0x0005;
const AES: u16 = 0x0006;
const KEYEDHASH: u16 = 0x0008;
const SHA256: u16 = 0x000B;
const SHA384: u16 = 0x000C;
const ECDSA: u16 = 0x0018;
const ECDH: u16 = 0x0019;
const ECC: u16 = 0x0023;
const CFB: u16 = 0x0043;
const XOR: u16 = 0x000A;
const ALL: [u16; 10] = [
    HMAC, AES, KEYEDHASH, XOR, SHA256, SHA384, ECDSA, ECDH, ECC, CFB,
];

fn send(device: &mut Device, code: u32, parameters: &[u8]) -> Result<Vec<u8>, u32> {
    let size = u32::try_from(10 + parameters.len()).unwrap();
    let mut command = vec![0x80, 0x01];
    command.extend_from_slice(&size.to_be_bytes());
    command.extend_from_slice(&code.to_be_bytes());
    command.extend_from_slice(parameters);
    let reply = device.execute(&command);
    match u32::from_be_bytes(reply[6..10].try_into().unwrap()) {
        0 => Ok(reply[10..].to_vec()),
        code => Err(code),
    }
}

fn started() -> Device {
    let mut device = Device::new();
    send(&mut device, STARTUP, &[0, 0]).unwrap();
    device
}

fn words(words: &[u16]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// The `testResult`, after an empty `outData`.
fn result(device: &mut Device) -> u32 {
    let reply = send(device, RESULT, &[]).unwrap();
    assert_eq!(reply[..2], [0, 0]);
    u32::from_be_bytes(reply[2..].try_into().unwrap())
}

/// `toDoList` after testing `algorithms`.
fn incremental(device: &mut Device, algorithms: &[u16]) -> Vec<u16> {
    let mut p = u32::try_from(algorithms.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    p.extend_from_slice(&words(algorithms));
    let reply = send(device, INCREMENTAL, &p).unwrap();
    let count = u32::from_be_bytes(reply[..4].try_into().unwrap());
    let left: Vec<u16> = reply[4..]
        .chunks(2)
        .map(|w| u16::from_be_bytes(w.try_into().unwrap()))
        .collect();
    assert_eq!(u32::try_from(left.len()).unwrap(), count);
    left
}

#[test]
fn nothing_is_tested_until_asked() {
    for full in [0, 1] {
        let mut device = started();
        assert_eq!(result(&mut device), NEEDS_TEST);
        assert_eq!(incremental(&mut device, &[]), ALL);
        assert_eq!(result(&mut device), NEEDS_TEST);
        assert_eq!(send(&mut device, SELF_TEST, &[full]), Ok(Vec::new()));
        assert_eq!(result(&mut device), 0);
        assert_eq!(incremental(&mut device, &[]), Vec::<u16>::new());
        // A power cycle forgets.
        device.tpm_init();
        send(&mut device, STARTUP, &[0, 0]).unwrap();
        assert_eq!(result(&mut device), NEEDS_TEST);
    }
}

#[test]
fn an_incremental_test_takes_what_it_is_asked_and_says_what_is_left() {
    let mut device = started();
    // AES brings CFB, which is its test.
    assert_eq!(
        incremental(&mut device, &[AES]),
        [HMAC, KEYEDHASH, XOR, SHA256, SHA384, ECDSA, ECDH, ECC]
    );
    assert_eq!(
        incremental(&mut device, &[KEYEDHASH, XOR, ECC]),
        [SHA256, SHA384, ECDH]
    );
    assert_eq!(result(&mut device), NEEDS_TEST);
    assert_eq!(
        incremental(&mut device, &[SHA384, SHA256, ECDH]),
        Vec::<u16>::new()
    );
    assert_eq!(result(&mut device), 0);
}

#[test]
fn a_bad_request_for_a_test_tests_nothing() {
    let mut device = started();
    let value = 0x084 + P1;
    let insufficient = 0x09A + P1;
    let cases: [(u32, &[u8], u32); 9] = [
        (SELF_TEST, &[2], value),
        (SELF_TEST, &[], insufficient),
        (SELF_TEST, &[1, 0], SIZE),
        // SHA-256 and then SHA-1, which is not here.
        (INCREMENTAL, &[0, 0, 0, 2, 0, 0x0B, 0, 0x04], value),
        (INCREMENTAL, &[0, 0, 0, 65], SIZE + P1),
        (INCREMENTAL, &[0, 0, 0, 2, 0, 0x0B], insufficient),
        (INCREMENTAL, &[0, 0, 0, 1, 0, 0x0B, 0], SIZE),
        (INCREMENTAL, &[0, 0], insufficient),
        (RESULT, &[0], SIZE),
    ];
    for (code, parameters, expected) in cases {
        assert_eq!(
            send(&mut device, code, parameters),
            Err(expected),
            "{parameters:?}"
        );
    }
    assert_eq!(incremental(&mut device, &[]), ALL);
    // The longest list is taken.
    assert_eq!(incremental(&mut device, &[SHA256; 64]).len(), 9);
}

#[test]
fn stirring_takes_up_to_128_octets() {
    let mut device = started();
    let stir = |device: &mut Device, n: u16, extra: usize| {
        let mut p = n.to_be_bytes().to_vec();
        p.resize(2 + usize::from(n) + extra, 7);
        send(device, STIR, &p)
    };
    for n in [0, 1, 128] {
        assert_eq!(stir(&mut device, n, 0), Ok(Vec::new()), "{n}");
    }
    assert_eq!(stir(&mut device, 129, 0), Err(SIZE + P1));
    assert_eq!(stir(&mut device, 1, 1), Err(SIZE));
    assert_eq!(send(&mut device, STIR, &[0, 2, 7]), Err(0x09A + P1));
}

#[test]
fn the_parameters_of_the_keys_here_are_taken() {
    let mut device = started();
    let (null, p256) = (0x10, 3);
    let taken: [&[u16]; 6] = [
        &[KEYEDHASH, HMAC, SHA256],
        // A sealed data object.
        &[KEYEDHASH, null],
        &[ECC, AES, 128, CFB, null, p256, null],
        &[ECC, null, ECDSA, SHA256, p256, null],
        &[ECC, null, null, p256, null],
        &[ECC, null, ECDH, SHA256, p256, null],
    ];
    for parameters in taken {
        let answer = send(&mut device, PARMS, &words(parameters));
        assert_eq!(answer, Ok(Vec::new()), "{parameters:x?}");
    }
}

#[test]
fn parameters_that_no_key_here_has_are_refused_by_what_is_wrong() {
    let mut device = started();
    let (null, p256) = (0x10, 3);
    let (rsa, sha1, p384, xor) = (0x01, 0x04, 4, 0x0A);
    let refused: [(&[u16], u32); 14] = [
        (&[rsa, null, null, 2048, 0, 0], 0x08A),
        (&[KEYEDHASH, xor], 0x092),
        (&[KEYEDHASH, HMAC, SHA384], 0x083),
        (&[ECC, xor], 0x096),
        (&[ECC, AES, 256, CFB, null, p256, null], 0x084),
        (&[ECC, AES, 128, null, null, p256, null], 0x089),
        // A storage key signs nothing.
        (&[ECC, AES, 128, CFB, ECDSA, SHA256, p256, null], 0x092),
        (&[ECC, null, ECDSA, SHA384, p256, null], 0x083),
        (&[ECC, null, sha1, SHA256, p256, null], 0x092),
        (&[ECC, null, null, p384, null], 0x0A6),
        (&[ECC, null, null, p256, SHA256], 0x08C),
        (&[ECC, null, null, p256], 0x09A),
        (&[ECC, AES, 128, CFB, ECDH, SHA256, p256, null], 0x092),
        (&[ECC, null, ECDH, SHA384, p256, null], 0x083),
    ];
    for (parameters, code) in refused {
        let answer = send(&mut device, PARMS, &words(parameters));
        assert_eq!(answer, Err(code + P1), "{parameters:x?}");
    }
    let long = words(&[ECC, null, null, p256, null, 0]);
    assert_eq!(send(&mut device, PARMS, &long), Err(SIZE));
}
