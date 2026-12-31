//! Append-only transparency log (KEYS.md §5).
//!
//! Clients, validating witnesses and directory servers extend a [Frontier]
//! using the same ordered cover of aligned, complete subtrees.

mod proof;
mod tiles;

use verified_garbage::hashes::sha512::Sha512;

pub use proof::{MAX_CONSISTENCY_PROOF, ProofPlan, verify_consistency};
pub use tiles::{
    EventDecoder, EventTile, HashTile, MAX_TILE_ENTRY_SIZE, MAX_TILE_LEVEL, TILE_WIDTH,
};

/// A SHA-512 leaf, subtree or log root.
pub type Hash = [u8; 64];

/// Log structure and consistency errors, independent of event validity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidFrontier,
    TreeFull,
    InvalidTile,
    PrefixMismatch,
    InvalidProof,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidFrontier => "invalid transparency log frontier",
            Self::TreeFull => "transparency log size exceeds u64",
            Self::InvalidTile => "invalid or missing transparency log tile",
            Self::PrefixMismatch => "event tile prefix disagrees with the frontier",
            Self::InvalidProof => "invalid transparency log proof",
        })
    }
}

impl std::error::Error for Error {}

pub const REPLAY_WIDTH: u64 = 256;
pub const MAX_EXTENSION_ROOTS: usize = 126;

/// Exclusive end of the events in an interval response (§7.2). The
/// remaining interval is represented by subtree roots.
pub fn event_end(start: u64, end: u64) -> Result<u64, Error> {
    if start >= end {
        return Err(Error::InvalidProof);
    }
    Ok(if end - start <= REPLAY_WIDTH {
        end
    } else {
        start + (REPLAY_WIDTH - start % REPLAY_WIDTH)
    })
}

/// Canonical (start, height) pairs covering [start, end), in wire order.
pub fn cover(mut start: u64, end: u64) -> Result<impl Iterator<Item = (u64, u32)>, Error> {
    if start > end {
        return Err(Error::InvalidProof);
    }
    Ok(std::iter::from_fn(move || {
        let height = start.trailing_zeros().min((end - start).checked_ilog2()?);
        let at = start;
        start += 1 << height;
        Some((at, height))
    }))
}

/// The unique genesis log root.
pub fn empty_root() -> Hash {
    Sha512::digest(b"actual-trash-v1 hash:tlog:empty")
}

/// Hash an unprefixed raw event, even if it fails standalone or state validation.
pub fn leaf_hash(bytes: &[u8]) -> Hash {
    let mut hash = Sha512::default();
    hash.update(b"actual-trash-v1 hash:tlog:leaf");
    hash.update(bytes);
    hash.finalize()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut hash = Sha512::default();
    hash.update(b"actual-trash-v1 hash:tlog:node");
    hash.update(left);
    hash.update(right);
    hash.finalize()
}

/// Roots of complete subtrees, largest first. At most 64 hashes (4 KiB).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frontier {
    size: u64,
    roots: Vec<Hash>,
}

impl Frontier {
    /// Restore a structurally valid frontier. Compare [Self::root] to the
    /// trusted checkpoint root before using state from untrusted storage.
    pub fn restore(size: u64, roots: &[Hash]) -> Result<Self, Error> {
        if roots.len() != size.count_ones() as usize {
            return Err(Error::InvalidFrontier);
        }
        Ok(Self {
            size,
            roots: roots.to_vec(),
        })
    }

    /// Number of leaves covered by the frontier.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Ordered subtree roots for [Self::restore].
    pub fn roots(&self) -> &[Hash] {
        &self.roots
    }

    /// Fold the rightmost (smallest) subtrees first.
    pub fn root(&self) -> Hash {
        self.roots
            .iter()
            .rev()
            .copied()
            .reduce(|right, left| node(&left, &right))
            .unwrap_or_else(empty_root)
    }

    /// Append a [leaf_hash]. Size overflow leaves the frontier unchanged.
    pub fn append(&mut self, leaf: Hash) -> Result<(), Error> {
        self.append_subtree(0, leaf)
    }

    /// Append one complete aligned subtree. A leaf has height zero.
    pub fn append_subtree(&mut self, height: u32, root: Hash) -> Result<(), Error> {
        self.merge(height, root, |_, _, _| Ok(()))
    }

    /// Append a leaf, reporting each newly completed subtree from height
    /// zero upwards. Coordinates match [cover]. A failed callback leaves
    /// the frontier unchanged. Stage its writes in a single transaction.
    pub fn append_indexed<E: From<Error>>(
        &mut self,
        leaf: Hash,
        mut emit: impl FnMut(u64, u32, Hash) -> Result<(), E>,
    ) -> Result<(), E> {
        self.merge(0, leaf, |end, height, hash| {
            emit(end - (1 << height), height, hash)
        })
    }

    /// Verify a compact extension on a copy. For replication, old_root
    /// names the frontier after appending the candidate batch.
    pub fn extend(
        &self,
        old_root: &Hash,
        end: u64,
        root: &Hash,
        proof: &[Hash],
    ) -> Result<Self, Error> {
        if self.root() != *old_root {
            return Err(Error::InvalidFrontier);
        }
        let mut next = self.clone();
        let mut roots = proof.iter();
        for (_, height) in cover(self.size, end)? {
            next.append_subtree(height, *roots.next().ok_or(Error::InvalidProof)?)?;
        }
        if roots.next().is_some() || next.root() != *root {
            return Err(Error::InvalidProof);
        }
        Ok(next)
    }

    /// Append a leaf and report each newly completed hash tile entry, starting
    /// at level zero. Each tile's width includes the new entry. Stage these
    /// writes alongside the event and the updated frontier.
    pub fn append_with(
        &mut self,
        hash: Hash,
        mut emit: impl FnMut(HashTile, Hash),
    ) -> Result<(), Error> {
        self.merge(0, hash, |size, height, hash| {
            if height % 8 == 0 {
                let index = ((size >> height) - 1) / TILE_WIDTH as u64;
                let tile = HashTile::for_size(size, u64::from(height / 8), index).unwrap();
                emit(tile, hash);
            }
            Ok(())
        })
    }

    fn merge<E: From<Error>>(
        &mut self,
        base: u32,
        mut hash: Hash,
        mut emit: impl FnMut(u64, u32, Hash) -> Result<(), E>,
    ) -> Result<(), E> {
        let width = 1u64.checked_shl(base).ok_or(Error::InvalidProof)?;
        if !self.size.is_multiple_of(width) {
            return Err(Error::InvalidProof.into());
        }
        let size = self.size.checked_add(width).ok_or(Error::TreeFull)?;
        let merges = size.trailing_zeros() - base;
        emit(size, base, hash)?;
        for i in 1..=merges {
            hash = node(&self.roots[self.roots.len() - i as usize], &hash);
            emit(size, base + i, hash)?;
        }
        // Commit only after all callbacks return. Avoid doubling a restored
        // frontier's allocation past the maximum of 64 hashes.
        self.roots.truncate(self.roots.len() - merges as usize);
        self.roots.reserve_exact(1);
        self.roots.push(hash);
        self.size = size;
        Ok(())
    }
}
