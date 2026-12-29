//! Shared `EINTR`-retrying read helpers.
use std::io::{self, Read, Seek, SeekFrom};

use crate::Error;

/// Leave the stream at EOF and return the original position and remaining
/// length. Starting exactly at EOF is valid, even for a nonempty stream.
pub(crate) fn seek_end(input: &mut impl Seek) -> io::Result<(u64, u64)> {
    let base = input.stream_position()?;
    let end = input.seek(SeekFrom::End(0))?;
    let len = end.checked_sub(base).ok_or(io::ErrorKind::InvalidInput)?;
    Ok((base, len))
}

pub(crate) fn next_byte(input: &mut impl Read) -> io::Result<Option<u8>> {
    let mut buf = [0];
    loop {
        match input.read(&mut buf) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(buf[0])),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

// `Read::read_exact` conflates a short message with `UnexpectedEof` returned by
// the transport. Only an observed end of input is a protocol truncation.
pub(crate) fn read_exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<(), Error> {
    read_at_least(input, bytes, bytes.len()).map(|_| ())
}

// Stop as soon as the minimum is available, even on a pipe. Discovery can
// process any additional bytes returned by the same read without blocking.
pub(crate) fn read_at_least(
    input: &mut impl Read,
    bytes: &mut [u8],
    minimum: usize,
) -> Result<usize, Error> {
    let mut filled = 0;
    while filled < minimum {
        match input.read(&mut bytes[filled..]) {
            Ok(0) => return Err(Error::InvalidMessage),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(filled)
}
