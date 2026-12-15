//! Two-level SHA-512 digest (§3.1).
use std::io::{self, Read};

use verified_garbage::hashes::sha512::Sha512;

use crate::SEGMENT_SIZE;

fn leaf(segment: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(&[0]);
    h.update(segment);
    h.finalize()
}

pub(crate) fn digest(prefix: &[u8], mut input: impl Read) -> io::Result<[u8; 64]> {
    let mut root = Sha512::default();
    root.update(&[1]);
    root.update(prefix);

    // A short read need not end a segment. Only EOF can do that.
    let mut segment = Vec::new();
    loop {
        segment.clear();
        let n = input
            .by_ref()
            .take(SEGMENT_SIZE as u64)
            .read_to_end(&mut segment)?;
        if n == 0 {
            break;
        }
        root.update(&leaf(&segment));
        if n < SEGMENT_SIZE {
            break;
        }
    }
    Ok(root.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::SIGNATURES;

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
