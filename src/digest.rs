//! Ordered batches for the two-level digest and payload transform (§3.1).
use std::io::{self, Read};

use rayon::prelude::*;
use verified_garbage::hashes::sha512::Sha512;
use zeroize::Zeroizing;

use crate::{Error, SEGMENT_SIZE, dem::Dem};

const BATCH_SEGMENTS: usize = 8;

pub(crate) fn leaf(segment: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(&[0]);
    h.update(segment);
    h.finalize()
}

fn read_batch(input: &mut impl Read, buffer: &mut Vec<u8>, capacity: usize) -> io::Result<usize> {
    // Probe one byte past a segment before committing to a full batch.
    // Reuse the reservation on subsequent reads.
    let probe = SEGMENT_SIZE + 1;
    if capacity <= probe || buffer.capacity() - buffer.len() >= capacity {
        return input.take(capacity as u64).read_to_end(buffer);
    }
    let n = input.take(probe as u64).read_to_end(buffer)?;
    if n < probe {
        return Ok(n);
    }
    // Avoid geometric growth past the batch size at the EOF check.
    let remaining = capacity - n;
    buffer.reserve_exact(remaining);
    Ok(n + input.take(remaining as u64).read_to_end(buffer)?)
}

// Reserve the final trailer.len() bytes, even when EOF falls exactly on
// a segment boundary. Only a complete batch or EOF ends a read.
pub(crate) fn batches(
    mut input: impl Read,
    trailer: &mut [u8],
    mut process: impl FnMut(u64, &mut [u8]) -> Result<(), Error>,
) -> Result<u64, Error> {
    let capacity = rayon::current_num_threads().min(BATCH_SEGMENTS) * SEGMENT_SIZE;
    let mut buffer = Zeroizing::new(Vec::new());
    let mut total = 0u64;
    input.read_exact(trailer)?;
    loop {
        buffer.extend_from_slice(trailer);
        let n = read_batch(&mut input, &mut buffer, capacity)?;
        if n == 0 {
            break;
        }
        let (body, tail) = buffer.split_at_mut(n);
        trailer.copy_from_slice(tail);
        process(total / SEGMENT_SIZE as u64, body)?;
        // Zeroizing wipes spare capacity in bulk, including the final partial batch.
        buffer.clear();
        total = total.checked_add(n as u64).ok_or(Error::InvalidLength)?;
        if n != capacity {
            break;
        }
    }
    Ok(total)
}

pub(crate) fn transcript(
    prefix: &[u8],
    input: impl Read,
    trailer: &mut [u8],
    encrypt: Option<&Dem>,
    mut emit: impl FnMut(&[u8], &[u8; 64]) -> io::Result<()>,
) -> Result<([u8; 64], u64), Error> {
    let mut root = Sha512::default();
    root.update(&[1]);
    root.update(prefix);
    let length = batches(input, trailer, |base, bytes| {
        let hashes: Vec<_> = bytes
            .par_chunks_mut(SEGMENT_SIZE)
            .enumerate()
            .map(|(i, chunk)| {
                if let Some(dem) = encrypt {
                    dem.apply_segment(base + i as u64, chunk)?;
                }
                Ok(leaf(chunk))
            })
            .collect::<Result<_, Error>>()?;
        for (chunk, hash) in bytes.chunks(SEGMENT_SIZE).zip(hashes) {
            root.update(&hash);
            emit(chunk, &hash)?;
        }
        Ok(())
    })?;
    Ok((root.finalize(), length))
}

pub(crate) fn digest(prefix: &[u8], input: impl Read) -> Result<[u8; 64], Error> {
    let (d, _) = transcript(prefix, input, &mut [], None, |_, _| Ok(()))?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::SIGNATURES;

    #[test]
    fn staged_batch_reservation() {
        let capacity = 4 * SEGMENT_SIZE;
        for n in [1024, SEGMENT_SIZE, SEGMENT_SIZE + 1, capacity] {
            let mut input = io::repeat(1).take(n as u64);
            let mut buffer = Vec::new();
            assert_eq!(read_batch(&mut input, &mut buffer, capacity).unwrap(), n);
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
