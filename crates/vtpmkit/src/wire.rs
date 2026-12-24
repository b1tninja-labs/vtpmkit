//! Reading a command's octets and writing a response's.

use crate::codes::RC_SIZE;

/// The next `N` octets, if there are that many.
pub(crate) fn take<const N: usize>(from: &mut &[u8]) -> Option<[u8; N]> {
    let (head, tail) = from.split_first_chunk()?;
    *from = tail;
    Some(*head)
}

/// The next `n` octets, if there are that many.
pub(crate) fn take_slice<'a>(from: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = from.split_at_checked(n)?;
    *from = tail;
    Some(head)
}

/// Octets left after the last parameter. Table 3 of Part 3 5.8 does not name this case; `TPM_RC_SIZE` is inferred.
pub(crate) const fn end(rest: &[u8]) -> Result<(), u32> {
    if rest.is_empty() {
        Ok(())
    } else {
        Err(RC_SIZE)
    }
}

/// A length the device built itself, far below `u32::MAX`.
pub(crate) fn length(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The contents of a `TPM2B`.
pub(crate) fn buffer<'a>(from: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = take(from).map(u16::from_be_bytes)?;
    take_slice(from, usize::from(size))
}

/// Appends a `TPM2B`. Everything the device writes this way is far shorter than the size field allows.
pub(crate) fn push_buffer(out: &mut Vec<u8>, contents: &[u8]) {
    out.extend_from_slice(
        &u16::try_from(contents.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(contents);
}
