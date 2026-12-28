//! Staged leaf-batching reader for parallel detached signature hashing.
use std::io::{self, Read};

use crate::{CHUNK_SIZE, Error, io_util::next_byte};

pub(super) fn fill_batch(
    input: &mut impl Read,
    buffer: &mut Vec<u8>,
    capacity: usize,
) -> io::Result<()> {
    // Fill two leaves before reserving a whole batch. Further growth steps
    // would repeatedly copy the first batch on large inputs.
    if capacity > 2 * CHUNK_SIZE && buffer.capacity() < capacity {
        let remaining = 2 * CHUNK_SIZE - buffer.len();
        buffer.reserve_exact(remaining);
        if input.take(remaining as u64).read_to_end(buffer)? < remaining {
            return Ok(());
        }
        let Some(byte) = next_byte(input)? else {
            return Ok(());
        };
        buffer.reserve_exact(capacity - buffer.len());
        buffer.push(byte);
    } else {
        buffer.reserve_exact(capacity - buffer.len());
    }
    let remaining = capacity - buffer.len();
    input.take(remaining as u64).read_to_end(buffer)?;
    Ok(())
}

pub(crate) fn batches(
    capacity: impl FnOnce() -> usize,
    mut input: impl Read,
    mut process: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<u64, Error> {
    let mut buffer = Vec::new();
    let mut total = 0u64;
    let mut submit = |bytes: &[u8]| {
        total = total
            .checked_add(bytes.len() as u64)
            .ok_or(Error::InvalidLength)?;
        process(bytes)
    };

    // Querying the worker count starts Rayon. First check for a second leaf.
    let probe = input
        .by_ref()
        .take((CHUNK_SIZE + 1) as u64)
        .read_to_end(&mut buffer);
    if buffer.len() < CHUNK_SIZE || (buffer.len() == CHUNK_SIZE && probe.is_ok()) {
        probe?;
        if !buffer.is_empty() {
            submit(&buffer)?;
            buffer.clear();
        }
        return Ok(total);
    }

    let capacity = capacity();
    // With one worker the probe crossed a batch boundary. Deliver the complete
    // batch before reporting a read error or consuming the extra byte.
    if capacity == CHUNK_SIZE {
        submit(&buffer[..CHUNK_SIZE])?;
        buffer.drain(..CHUNK_SIZE);
    }
    probe?;
    loop {
        fill_batch(&mut input, &mut buffer, capacity)?;
        let n = buffer.len();
        if n == 0 {
            break;
        }
        submit(&buffer)?;
        buffer.clear();
        if n != capacity {
            break;
        }
    }
    Ok(total)
}
