//! Detached signature digest (§3.1).
use std::io::{self, Read, Write};

use rayon::prelude::*;
use verified_garbage::hashes::sha512::Sha512;

use crate::{Error, SEGMENT_SIZE};

mod batch;

const BATCH_SEGMENTS: usize = 8;

fn batch_size() -> usize {
    rayon::current_num_threads().min(BATCH_SEGMENTS) * SEGMENT_SIZE
}

fn leaf(segment: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(&[0]);
    h.update(segment);
    h.finalize()
}

pub(crate) fn batches(
    input: impl Read,
    limit: u64,
    process: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> Result<u64, Error> {
    batch::batches(batch_size(), input, limit, process)
}

pub(crate) fn hash_batch(root: &mut Sha512, bytes: &[u8]) {
    let hashes: Vec<_> = bytes.par_chunks(SEGMENT_SIZE).map(leaf).collect();
    for hash in hashes {
        root.update(&hash);
    }
}

pub(crate) fn digest(input: impl Read, mut staging: impl Write) -> Result<[u8; 64], Error> {
    let mut root = Sha512::default();
    root.update(&[1]);
    batches(input, u64::MAX, |_, bytes| {
        hash_batch(&mut root, bytes);
        staging.write_all(bytes)
    })?;
    Ok(root.finalize())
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
            batch::read_batch(&mut input, &mut buffer, capacity).unwrap();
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
            assert_eq!(digest(&file[..], io::sink()).unwrap(), vector.bytes("d"));
        }
    }
}
