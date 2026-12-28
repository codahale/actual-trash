//! Salted 1 MiB RFC 9162 compact Merkle tree shared by encrypted bodies and
//! detached signatures (§§3.3, 5.3, 7.1).
use std::io::{Read, Write};

use rayon::prelude::*;
use subtle::ConstantTimeEq;
use verified_garbage::hashes::sha512::Sha512;

use crate::{CHUNK_SIZE, Error};

pub(crate) mod batch;

pub(crate) type Salt = [u8; 32];
pub(crate) type Hash = [u8; 64];

/// Size of an internal Merkle tree node (`left ‖ right`, 128 bytes).
pub(crate) const NODE_SIZE: u64 = 128;

/// Domain-separation labels for a compact Merkle tree instantiation (§3.3).
#[derive(Clone, Copy)]
pub(crate) struct TreeDomain {
    leaf: &'static [u8],
    node: &'static [u8],
    empty: &'static [u8],
}

impl TreeDomain {
    /// Encrypted message body Merkle tree (`domain = "hash:body"`, §5.3).
    pub(crate) const BODY: Self = Self {
        leaf: b"actual-trash-v1 hash:body:leaf",
        node: b"actual-trash-v1 hash:body:node",
        empty: b"actual-trash-v1 hash:body:empty",
    };

    /// Detached signature Merkle tree (`domain = "hash:detached"`, §7.1).
    pub(crate) const DETACHED: Self = Self {
        leaf: b"actual-trash-v1 hash:detached:leaf",
        node: b"actual-trash-v1 hash:detached:node",
        empty: b"actual-trash-v1 hash:detached:empty",
    };

    pub(crate) fn leaf(self, salt: &[u8], i: u64, bytes: &[u8]) -> Hash {
        let mut h = Sha512::default();
        h.update(self.leaf);
        h.update(salt);
        h.update(&i.to_be_bytes());
        h.update(&(bytes.len() as u64).to_be_bytes());
        h.update(bytes);
        h.finalize()
    }

    pub(crate) fn node(self, salt: &[u8], children: &[Hash; 2]) -> Hash {
        let mut h = Sha512::default();
        h.update(self.node);
        h.update(salt);
        h.update(children.as_flattened());
        h.finalize()
    }

    pub(crate) fn empty(self, salt: &[u8]) -> Hash {
        let mut h = Sha512::default();
        h.update(self.empty);
        h.update(salt);
        h.finalize()
    }
}

/// Number of 1 MiB Merkle tree leaves for a byte sequence of length `len` (`0` when `len == 0`).
pub(crate) const fn leaf_count(len: u64) -> u64 {
    len.div_ceil(CHUNK_SIZE as u64)
}

/// Number of internal Merkle tree nodes for a byte sequence of length `len` (`max(leaves - 1, 0)`).
pub(crate) const fn node_count(len: u64) -> u64 {
    leaf_count(len).saturating_sub(1)
}

/// Largest power of two strictly less than `leaves` (`leaves > 1`, §3.3).
pub(crate) const fn left_count(leaves: u64) -> u64 {
    debug_assert!(leaves > 1);
    1 << (leaves - 1).ilog2()
}

pub(crate) fn batch_size() -> usize {
    rayon::current_num_threads().min(8) * CHUNK_SIZE
}

// Each set bit of the leaf count corresponds to one complete subtree,
// largest first. The final fold combines the smaller right subtrees first.
pub(crate) struct Tree<'a> {
    domain: TreeDomain,
    salt: &'a [u8],
    count: u64,
    stack: Vec<Hash>,
}

pub(crate) fn detached_leaves(salt: &Salt, first: u64, bytes: &[u8], hashes: &mut Vec<Hash>) {
    if bytes.len() <= CHUNK_SIZE {
        hashes.clear();
        if !bytes.is_empty() {
            hashes.push(TreeDomain::DETACHED.leaf(salt, first, bytes));
        }
        return;
    }
    bytes
        .par_chunks(CHUNK_SIZE)
        .enumerate()
        .map(|(j, leaf_bytes)| TreeDomain::DETACHED.leaf(salt, first + j as u64, leaf_bytes))
        .collect_into_vec(hashes);
}

impl<'a> Tree<'a> {
    pub(crate) fn new(domain: TreeDomain, salt: &'a [u8]) -> Self {
        Self {
            domain,
            salt,
            count: 0,
            stack: Vec::new(),
        }
    }

    /// Push a single leaf hash and invoke `on_node` for each of the
    /// `trailing_zeros(count + 1)` completed postorder merges.
    pub(crate) fn push(
        &mut self,
        mut hash: Hash,
        mut on_node: impl FnMut(&[Hash; 2]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.count += 1;
        for _ in 0..self.count.trailing_zeros() {
            let children = [self.stack.pop().unwrap(), hash];
            on_node(&children)?;
            hash = self.domain.node(self.salt, &children);
        }
        self.stack.push(hash);
        Ok(())
    }

    pub(crate) fn update(
        &mut self,
        hashes: &[Hash],
        mut on_node: impl FnMut(&[Hash; 2]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        for &hash in hashes {
            self.push(hash, &mut on_node)?;
        }
        Ok(())
    }

    /// Fold the remaining right-spine stack entries right-to-left and return
    /// the tree root (`domain.empty(salt)` when no leaves were pushed).
    pub(crate) fn root(
        &self,
        mut on_node: impl FnMut(&[Hash; 2]) -> Result<(), Error>,
    ) -> Result<Hash, Error> {
        let mut hashes = self.stack.iter().rev();
        let Some(&right) = hashes.next() else {
            return Ok(self.domain.empty(self.salt));
        };
        hashes.try_fold(right, |right, &left| {
            let children = [left, right];
            on_node(&children)?;
            Ok(self.domain.node(self.salt, &children))
        })
    }
}

/// Walk top-down from `root` to leaf `leaf_idx` in a compact tree of
/// `total_leaves > 0` leaves. For each internal node covering `[base, base + leaves)`
/// at preorder index `preorder_idx`, calls `read_node(base, leaves, preorder_idx)`,
/// verifies `domain.node(salt, &children) == expected`, and returns the
/// authenticated expected hash of leaf `leaf_idx`.
pub(crate) fn verify_path(
    domain: TreeDomain,
    salt: &[u8],
    total_leaves: u64,
    root: Hash,
    leaf_idx: u64,
    mismatch: Error,
    mut read_node: impl FnMut(u64, u64, u64) -> Result<[Hash; 2], Error>,
) -> Result<Hash, Error> {
    debug_assert!(leaf_idx < total_leaves);
    let mut base = 0u64;
    let mut leaves = total_leaves;
    let mut preorder = 0u64;
    let mut expected = root;
    while leaves > 1 {
        let children = read_node(base, leaves, preorder)?;
        if !bool::from(domain.node(salt, &children).ct_eq(&expected)) {
            return Err(mismatch);
        }
        let k = left_count(leaves);
        if leaf_idx < base + k {
            expected = children[0];
            leaves = k;
            preorder += 1;
        } else {
            expected = children[1];
            base += k;
            leaves -= k;
            preorder += k;
        }
    }
    Ok(expected)
}

pub(crate) fn build_detached(
    salt: &Salt,
    file: impl Read,
    mut scratch: impl Write,
) -> Result<(u64, Hash), Error> {
    let mut tree = Tree::new(TreeDomain::DETACHED, salt);
    let mut hashes = Vec::new();
    let mut write_node = |children: &[Hash; 2]| -> Result<(), Error> {
        scratch.write_all(children.as_flattened())?;
        Ok(())
    };
    let length = batch::batches(batch_size, file, |bytes| {
        detached_leaves(salt, tree.count, bytes, &mut hashes);
        tree.update(&hashes, &mut write_node)
    })?;
    let root = tree.root(&mut write_node)?;
    scratch.flush()?;
    Ok((length, root))
}

#[cfg(test)]
#[path = "digest/properties.rs"]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::SIGNATURES;
    use std::io::{self, Read};

    #[test]
    fn single_leaf_inputs_skip_the_worker_query() {
        for n in [0, 1024, CHUNK_SIZE] {
            let mut calls = 0;
            let length = batch::batches(
                || panic!("unexpected worker query"),
                io::repeat(1).take(n as u64),
                |bytes| {
                    assert_eq!(bytes.len(), n);
                    calls += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(length, n as u64);
            assert_eq!(calls, usize::from(n != 0));
        }
    }

    #[test]
    fn staged_batch_reservation() {
        let capacity = 8 * CHUNK_SIZE;
        let probe = CHUNK_SIZE + 1;
        let two = 2 * CHUNK_SIZE;
        for (n, expected) in [
            (probe, two),
            (two, two),
            (two + 1, capacity),
            (capacity, capacity),
        ] {
            let mut input = io::repeat(1).take((n - probe) as u64);
            let mut buffer = vec![1; probe];
            batch::fill_batch(&mut input, &mut buffer, capacity).unwrap();
            assert_eq!(buffer.len(), n);
            assert_eq!(buffer.capacity(), expected);
        }
    }

    #[test]
    fn digest_vectors() {
        for vector in SIGNATURES {
            let file = vector.file();
            let salt: Salt = vector.bytes("salt");
            let mut tree = Tree::new(TreeDomain::DETACHED, &salt);
            for (i, leaf_bytes) in file.chunks(CHUNK_SIZE).enumerate() {
                let h = TreeDomain::DETACHED.leaf(&salt, i as u64, leaf_bytes);
                assert_eq!(h, vector.bytes(&format!("leaf_{i}")));
                tree.push(h, |_| Ok(())).unwrap();
            }
            assert_eq!(tree.root(|_| Ok(())).unwrap(), vector.bytes("root"));
        }
    }
}
