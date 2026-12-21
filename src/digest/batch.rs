use std::io::Read;

use zeroize::Zeroizing;

use crate::{Error, SEGMENT_SIZE};

pub(crate) fn batches(
    capacity: impl FnOnce() -> usize,
    mut input: impl Read,
    limit: u64,
    mut process: impl FnMut(&[u8]) -> Result<(), Error>,
) -> Result<u64, Error> {
    let mut buffer = Zeroizing::new(Vec::new());
    let mut total = 0u64;
    let mut submit = |bytes: &[u8]| {
        total = total
            .checked_add(bytes.len() as u64)
            .filter(|&end| end <= limit)
            .ok_or(Error::InvalidLength)?;
        process(bytes)
    };

    // Querying the worker count starts Rayon. First check for a second leaf.
    let probe = input
        .by_ref()
        .take((SEGMENT_SIZE + 1) as u64)
        .read_to_end(&mut buffer);
    if buffer.len() < SEGMENT_SIZE || (buffer.len() == SEGMENT_SIZE && probe.is_ok()) {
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
    if capacity == SEGMENT_SIZE {
        submit(&buffer[..SEGMENT_SIZE])?;
        buffer.drain(..SEGMENT_SIZE);
    }
    probe?;
    let remaining = capacity - buffer.len();
    buffer.reserve_exact(remaining);
    loop {
        input
            .by_ref()
            .take((capacity - buffer.len()) as u64)
            .read_to_end(&mut buffer)?;
        let n = buffer.len();
        if n == 0 {
            break;
        }
        submit(&buffer)?;
        // Zeroizing wipes spare capacity in bulk, including the final partial batch.
        buffer.clear();
        if n != capacity {
            break;
        }
    }
    Ok(total)
}
