//! Salted 1 MiB RFC 9162 compact Merkle tree shared by encrypted bodies and
//! detached signatures (§§3.3, 5.3, 7.1).
use std::io::{Read, Write};

use verified_garbage::hashes::sha512::Sha512;

use crate::{
    CHUNK_SIZE, Error,
    chunks::{
        ChunkBuf,
        pipeline::{Operation, Pipeline},
        read_chunk_with_lookahead,
    },
};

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
    (leaves - 1).isolate_highest_one()
}

// Each set bit of the leaf count corresponds to one complete subtree,
// largest first. The final fold combines the smaller right subtrees first.
pub(crate) struct Tree<'a> {
    domain: TreeDomain,
    salt: &'a [u8],
    count: u64,
    stack: Vec<Hash>,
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

/// One authenticated path through a compact tree. Both storage layouts
/// identify a node by its preorder number here, regardless of its wire offset.
pub(crate) struct TreePath {
    root: Hash,
    nodes: Vec<(u64, [Hash; 2])>,
}

impl TreePath {
    pub(crate) fn new(root: Hash) -> Self {
        Self {
            root,
            nodes: Vec::new(),
        }
    }

    /// On a miss, load and authenticate the child pair against the expected hash.
    pub(crate) fn expected_leaf(
        &mut self,
        length: u64,
        i: u64,
        mut children: impl FnMut(u64, u64, u64, Hash) -> Result<[Hash; 2], Error>,
    ) -> Result<Hash, Error> {
        let mut base = 0;
        let mut leaves = leaf_count(length);
        let mut expected = self.root;
        let mut depth = 0;
        let mut preorder = 0;
        while leaves > 1 {
            if self.nodes.get(depth).map(|p| p.0) != Some(preorder) {
                let pair = children(base, leaves, preorder, expected)?;
                self.nodes.truncate(depth);
                self.nodes.push((preorder, pair));
            }
            let [left, right] = self.nodes[depth].1;
            let k = left_count(leaves);
            if i < base + k {
                expected = left;
                leaves = k;
                preorder += 1;
            } else {
                expected = right;
                base += k;
                leaves -= k;
                preorder += k;
            }
            depth += 1;
        }
        self.nodes.truncate(depth);
        Ok(expected)
    }
}

/// Share one pipeline across signing, index construction and verification.
/// `read` returns true for the final leaf. Deliver nonempty leaves in order.
pub(crate) fn hash_leaves(
    salt: &Salt,
    first: u64,
    operation: Operation,
    read: &mut dyn FnMut(u64, &mut ChunkBuf) -> Result<bool, Error>,
    ready: &mut dyn FnMut(Hash, &ChunkBuf) -> Result<(), Error>,
) -> Result<(), Error> {
    Pipeline::run(
        operation,
        |i, mut buf| {
            let index = first + i;
            let last = read(index, &mut buf)?;
            Ok((last, move || {
                let hash = (!buf.is_empty()).then(|| TreeDomain::DETACHED.leaf(salt, index, &buf));
                Ok((hash, buf))
            }))
        },
        |(hash, buf)| {
            if let Some(hash) = hash {
                ready(hash, &buf)?;
            }
            Ok(buf)
        },
    )
}

/// Flush scratch for index emission. The caller flushes staging after verification.
pub(crate) fn build_detached(
    salt: &Salt,
    mut file: &mut dyn Read,
    scratch: &mut dyn Write,
    staging: &mut dyn Write,
) -> Result<(u64, Hash), Error> {
    let mut tree = Tree::new(TreeDomain::DETACHED, salt);
    let mut write_node = |children: &[Hash; 2]| -> Result<(), Error> {
        scratch.write_all(children.as_flattened())?;
        Ok(())
    };
    let mut length = 0u64;
    let mut carry = None;
    let mut probe_error = None;
    hash_leaves(
        salt,
        0,
        Operation::Hash,
        &mut |_, buf| {
            carry = match read_chunk_with_lookahead(&mut file, carry, buf) {
                // A failed lookahead still leaves a complete leaf to stage.
                Err(err) if buf.len() == CHUNK_SIZE => {
                    probe_error = Some(err);
                    None
                }
                result => result?,
            };
            length = length
                .checked_add(buf.len() as u64)
                .ok_or(Error::InvalidLength)?;
            Ok(carry.is_none())
        },
        &mut |hash, bytes| {
            tree.push(hash, &mut write_node)?;
            staging.write_all(bytes)?;
            Ok(())
        },
    )?;
    if let Some(err) = probe_error {
        return Err(err);
    }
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
    use std::io;

    #[test]
    fn single_leaf_detached_roots() {
        let salt = [7; 32];
        for n in [0, 1024, CHUNK_SIZE] {
            let bytes = vec![1; n];
            let mut scratch = Vec::new();
            let (length, root) =
                build_detached(&salt, &mut bytes.as_slice(), &mut scratch, &mut io::sink())
                    .unwrap();
            let expected = if n == 0 {
                TreeDomain::DETACHED.empty(&salt)
            } else {
                TreeDomain::DETACHED.leaf(&salt, 0, &bytes)
            };
            assert_eq!(length, n as u64);
            assert_eq!(root, expected);
            assert!(scratch.is_empty());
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
