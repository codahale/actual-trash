use std::io::{self, Read};

use zeroize::Zeroizing;

use crate::{Error, SEGMENT_SIZE};

pub(super) fn read_batch(
    input: &mut impl Read,
    buffer: &mut Vec<u8>,
    capacity: usize,
) -> io::Result<()> {
    debug_assert!(buffer.is_empty());
    // Probe one byte past a segment before committing to a full batch.
    let probe = SEGMENT_SIZE + 1;
    if capacity > probe && buffer.capacity() < capacity {
        input.take(probe as u64).read_to_end(buffer)?;
        if buffer.len() < probe {
            return Ok(());
        }
        buffer.reserve_exact(capacity - buffer.len());
    }
    input
        .take((capacity - buffer.len()) as u64)
        .read_to_end(buffer)?;
    Ok(())
}

pub(super) fn batches(
    capacity: usize,
    mut input: impl Read,
    limit: u64,
    mut process: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    let mut buffer = Zeroizing::new(Vec::new());
    let mut total = 0u64;
    loop {
        read_batch(&mut input, &mut buffer, capacity)?;
        let n = buffer.len();
        if n == 0 {
            break;
        }
        let base = total / SEGMENT_SIZE as u64;
        total = total
            .checked_add(n as u64)
            .filter(|&end| end <= limit)
            .ok_or(Error::InvalidLength)?;
        process(base, &mut buffer)?;
        // Zeroizing wipes spare capacity in bulk, including the final partial batch.
        buffer.clear();
        if n != capacity {
            break;
        }
    }
    Ok(total)
}
