//! ROADMAP rung 1: the device answers every buffer, and a bad header gets the specified error.
//!
//! The byte vectors are constructed from TCG TPM 2.0 Library Rev 01.59: Part 3 5.2 and 6.1, Part 2 Tables 16 and 19.
//! None is a TPM's output, so nothing here is a statement about how another TPM answers. The command code used is an
//! arbitrary value the device does not implement.

use vtpmkit::Device;

/// Unrecognised tag: `TPM_ST_RSP_COMMAND`, size 10, `TPM_RC_BAD_TAG` (Part 3 6.1, not the Part 2 6.6.1 alternative).
const BAD_TAG: [u8; 10] = [0x00, 0xC4, 0, 0, 0, 10, 0, 0, 0x00, 0x1E];
/// `TPM_ST_NO_SESSIONS`, size 10, `TPM_RC_COMMAND_SIZE`.
const BAD_SIZE: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x42];
/// `TPM_ST_NO_SESSIONS`, size 10, `TPM_RC_COMMAND_CODE`.
const BAD_CODE: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x43];

fn run(command: &[u8]) -> Vec<u8> {
    Device::new().execute(command)
}

fn command(tag: u16, size: u32, rest: &[u8]) -> Vec<u8> {
    let mut c = tag.to_be_bytes().to_vec();
    c.extend_from_slice(&size.to_be_bytes());
    c.extend_from_slice(rest);
    c
}

#[test]
fn an_unimplemented_command_is_refused_by_code_with_either_tag() {
    for tag in [0x8001, 0x8002] {
        assert_eq!(run(&command(tag, 10, &[0xFF; 4])), BAD_CODE);
    }
    // Octets after the header belong to the command and do not change the answer.
    assert_eq!(run(&command(0x8001, 14, &[0xFF; 8])), BAD_CODE);
}

#[test]
fn an_unrecognised_tag_is_answered_first_and_in_the_tpm12_form() {
    // The size is wrong too: the tag is checked before it (Part 3 5.2).
    for tag in [0x0000, 0x00C1, 0x00C4, 0x8000, 0x8003, 0xFFFF] {
        assert_eq!(run(&command(tag, 99, &[0; 4])), BAD_TAG, "tag {tag:#06x}");
    }
    assert_eq!(run(&[]), BAD_TAG);
    assert_eq!(run(&[0x80]), BAD_TAG);
}

#[test]
fn a_size_that_is_not_the_buffer_length_is_refused() {
    for size in [0, 9, 11, u32::MAX] {
        assert_eq!(
            run(&command(0x8001, size, &[0; 4])),
            BAD_SIZE,
            "size {size}"
        );
    }
    // The size field itself is cut off.
    for len in 2..6 {
        assert_eq!(
            run(&command(0x8001, 10, &[0; 4])[..len]),
            BAD_SIZE,
            "length {len}"
        );
    }
}

#[test]
fn every_truncation_of_a_command_is_answered() {
    let whole = command(0x8002, 16, &[0xAB; 10]);
    assert_eq!(run(&whole), BAD_CODE);
    for len in 0..whole.len() {
        let expected = if len < 2 { BAD_TAG } else { BAD_SIZE };
        assert_eq!(run(&whole[..len]), expected, "length {len}");
    }
}

#[test]
fn a_header_too_short_for_a_code_but_truthful_about_its_size_is_refused_by_code() {
    for len in 6..10u32 {
        let c = command(0x8001, len, &vec![0; len as usize - 6]);
        assert_eq!(run(&c), BAD_CODE, "length {len}");
    }
}

/// xorshift64, so the run is the same every time and needs no dependency.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn arbitrary_buffers_get_exactly_one_of_the_three_answers() {
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut device = Device::new();
    let mut seen = [0u32; 3];
    for round in 0..50_000 {
        let len = usize::try_from(next(&mut state) % 40).unwrap();
        let mut buffer: Vec<u8> = (0..len)
            .map(|_| next(&mut state).to_le_bytes()[0])
            .collect();
        // Random octets almost never pass the tag check, so make most headers partly right.
        if round % 2 == 0 && len >= 2 {
            buffer[..2].copy_from_slice(&0x8001_u16.to_be_bytes());
        }
        if round % 4 == 0 && len >= 6 {
            buffer[2..6].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
        }
        let response = device.execute(&buffer);
        let which = [BAD_TAG, BAD_SIZE, BAD_CODE]
            .iter()
            .position(|r| response == r)
            .unwrap_or_else(|| panic!("unexpected answer {response:?} to {buffer:?}"));
        seen[which] += 1;
    }
    assert!(seen.iter().all(|&n| n > 1000), "{seen:?}");
}
