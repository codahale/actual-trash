//! Salted detached signature tree (§6.3).
use std::io::{self, Read, Write};

use rayon::prelude::*;
use verified_garbage::hashes::sha512::Sha512;

use crate::{Error, SEGMENT_SIZE};

pub(crate) mod batch;

pub(crate) type Salt = [u8; 32];
pub(crate) type Hash = [u8; 64];

pub(crate) fn batch_size() -> usize {
    rayon::current_num_threads().min(8) * SEGMENT_SIZE
}

pub(crate) fn leaf(salt: &Salt, i: u64, segment: &[u8]) -> Hash {
    let mut h = Sha512::default();
    h.update(&[0]);
    h.update(salt);
    h.update(&i.to_be_bytes());
    h.update(segment);
    h.finalize()
}

pub(crate) fn node(salt: &Salt, children: &[Hash; 2]) -> Hash {
    let mut h = Sha512::default();
    h.update(&[1]);
    h.update(salt);
    h.update(children.as_flattened());
    h.finalize()
}

pub(crate) fn empty(salt: &Salt) -> Hash {
    let mut h = Sha512::default();
    h.update(&[2]);
    h.update(salt);
    h.finalize()
}

// Each set bit of the leaf count corresponds to one complete subtree,
// largest first. The final fold combines the smaller right subtrees first.
#[derive(Default)]
pub(crate) struct Tree {
    count: u64,
    stack: Vec<Hash>,
}

pub(crate) fn leaves(salt: &Salt, first: u64, bytes: &[u8], hashes: &mut Vec<Hash>) {
    bytes
        .par_chunks(SEGMENT_SIZE)
        .enumerate()
        .map(|(j, chunk)| leaf(salt, first + j as u64, chunk))
        .collect_into_vec(hashes);
}

impl Tree {
    pub(crate) fn update(
        &mut self,
        salt: &Salt,
        hashes: &[Hash],
        scratch: &mut impl Write,
    ) -> io::Result<()> {
        for mut hash in hashes.iter().copied() {
            self.count += 1;
            for _ in 0..self.count.trailing_zeros() {
                hash = parent(salt, self.stack.pop().unwrap(), hash, scratch)?;
            }
            self.stack.push(hash);
        }
        Ok(())
    }

    pub(crate) fn root(&self, salt: &Salt, scratch: &mut impl Write) -> io::Result<Hash> {
        let mut hashes = self.stack.iter().rev();
        let Some(&right) = hashes.next() else {
            return Ok(empty(salt));
        };
        hashes.try_fold(right, |right, &left| parent(salt, left, right, scratch))
    }
}

fn parent(salt: &Salt, left: Hash, right: Hash, scratch: &mut impl Write) -> io::Result<Hash> {
    let children = [left, right];
    scratch.write_all(children.as_flattened())?;
    Ok(node(salt, &children))
}

pub(crate) fn build(
    salt: &Salt,
    file: impl Read,
    mut scratch: impl Write,
) -> Result<(u64, Hash), Error> {
    let mut tree = Tree::default();
    let mut hashes = Vec::new();
    let length = batch::batches(batch_size(), file, u64::MAX, |bytes| {
        leaves(salt, tree.count, bytes, &mut hashes);
        tree.update(salt, &hashes, &mut scratch)?;
        Ok(())
    })?;
    let root = tree.root(salt, &mut scratch)?;
    scratch.flush()?;
    Ok((length, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, vectors::SIGNATURES};
    use std::io::{self, Read};

    #[test]
    fn length_limit_is_checked_before_processing_a_batch() {
        let capacity = batch_size();
        let limit = capacity as u64;
        for n in [limit, limit + 1] {
            let mut processed = 0;
            let result = batch::batches(capacity, io::repeat(0).take(n), limit, |bytes| {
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
            let salt = vector.bytes("salt");
            let mut tree = Tree::default();
            for (i, chunk) in file.chunks(SEGMENT_SIZE).enumerate() {
                assert_eq!(
                    leaf(&salt, i as u64, chunk),
                    vector.bytes(&format!("leaf_{i}"))
                );
                tree.update(&salt, &[leaf(&salt, i as u64, chunk)], &mut io::sink())
                    .unwrap();
            }
            assert_eq!(
                tree.root(&salt, &mut io::sink()).unwrap(),
                vector.bytes("root")
            );
        }
    }
}
