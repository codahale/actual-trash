//! Ordered batches for the two-level digest and payload transform (§3.1).
use std::io::{self, Read, Write};

use rayon::prelude::*;
use verified_garbage::hashes::sha512::Sha512;
use zeroize::Zeroizing;

use crate::{Error, MAX_PAYLOAD_LEN, SEGMENT_SIZE, dem::Dem};

const BATCH_SEGMENTS: usize = 8;

fn batch_size() -> usize {
    rayon::current_num_threads().min(BATCH_SEGMENTS) * SEGMENT_SIZE
}

pub(crate) fn leaf(segment: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(&[0]);
    h.update(segment);
    h.finalize()
}

fn read_batch(input: &mut impl Read, buffer: &mut Vec<u8>, capacity: usize) -> io::Result<()> {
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

pub(crate) fn batches(
    mut input: impl Read,
    limit: u64,
    mut process: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
) -> Result<u64, Error> {
    let capacity = batch_size();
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

pub(crate) fn transcript(
    prefix: &[u8],
    input: impl Read,
    encrypt: Option<&Dem>,
    mut output: impl Write,
) -> Result<[u8; 64], Error> {
    let mut root = Sha512::default();
    root.update(&[1]);
    root.update(prefix);
    let limit = if encrypt.is_some() {
        MAX_PAYLOAD_LEN
    } else {
        u64::MAX
    };
    batches(input, limit, |base, bytes| {
        let hashes: Vec<_> = bytes
            .par_chunks_mut(SEGMENT_SIZE)
            .enumerate()
            .map(|(i, chunk)| {
                if let Some(dem) = encrypt {
                    dem.apply_segment(base + i as u64, chunk);
                }
                leaf(chunk)
            })
            .collect();
        for hash in hashes {
            root.update(&hash);
        }
        output.write_all(bytes)?;
        Ok(())
    })?;
    Ok(root.finalize())
}

pub(crate) fn digest(prefix: &[u8], input: impl Read) -> Result<[u8; 64], Error> {
    transcript(prefix, input, None, io::sink())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::SIGNATURES;

    #[test]
    fn length_limit_is_checked_before_processing_a_batch() {
        let limit = batch_size() as u64;
        for n in [limit, limit + 1] {
            let mut processed = 0;
            let result = batches(io::repeat(0).take(n), limit, |_, bytes| {
                processed += bytes.len() as u64;
                Ok(())
            });
            assert_eq!(processed, limit);
            if n == limit {
                assert_eq!(result.unwrap(), limit);
            } else {
                assert!(matches!(result, Err(Error::InvalidLength)));
            }
        }
    }

    #[test]
    fn staged_batch_reservation() {
        let capacity = 4 * SEGMENT_SIZE;
        for n in [1024, SEGMENT_SIZE, SEGMENT_SIZE + 1, capacity] {
            let mut input = io::repeat(1).take(n as u64);
            let mut buffer = Vec::new();
            read_batch(&mut input, &mut buffer, capacity).unwrap();
            assert_eq!(buffer.len(), n);
            if n <= SEGMENT_SIZE {
                assert!(buffer.capacity() < capacity);
            } else {
                assert_eq!(buffer.capacity(), capacity);
            }
        }
    }

    #[test]
    fn digest_vectors() {
        for vector in SIGNATURES {
            let file = vector.file();
            for (i, chunk) in file.chunks(SEGMENT_SIZE).enumerate() {
                assert_eq!(leaf(chunk), vector.bytes(&format!("h_{i}")));
            }
            assert_eq!(digest(b"", &file[..]).unwrap(), vector.bytes("d"));
        }
    }

    #[test]
    fn prefix_is_part_of_the_root() {
        assert_eq!(
            digest(b"header", io::empty()).unwrap(),
            Sha512::digest(b"\x01header")
        );
        let mut root = b"\x01header".to_vec();
        root.extend_from_slice(&Sha512::digest(b"\x00body"));
        assert_eq!(
            digest(b"header", &b"body"[..]).unwrap(),
            Sha512::digest(&root)
        );
    }
}
