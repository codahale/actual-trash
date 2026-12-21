use std::io::{self, Read};

use zeroize::Zeroizing;

use crate::{Error, SEGMENT_SIZE};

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

pub(super) fn fill_batch(
    input: &mut impl Read,
    buffer: &mut Vec<u8>,
    capacity: usize,
) -> io::Result<()> {
    // Fill two leaves before reserving a whole batch. Further growth steps
    // would repeatedly copy the first batch on large inputs.
    if capacity > 2 * SEGMENT_SIZE && buffer.capacity() < capacity {
        let remaining = 2 * SEGMENT_SIZE - buffer.len();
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
    loop {
        fill_batch(&mut input, &mut buffer, capacity)?;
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
