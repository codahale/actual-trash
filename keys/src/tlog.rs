//! Append-only transparency log (KEYS.md §5).
//!
//! The log and a returning client use the same [Frontier]. The log stores
//! completed nodes in hash tiles. A client can resume from its last verified
//! frontier with only event tiles. A [ProofPlan] lists the hash tiles needed
//! for a separate consistency check between two checkpoints.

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
            Self::InvalidProof => "invalid consistency proof",
        })
    }
}

impl std::error::Error for Error {}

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
        self.append_with(leaf, |_, _| {})
    }

    /// Append a leaf and report each newly completed hash tile entry, starting
    /// at level zero. Each tile's width includes the new entry. Stage these
    /// writes alongside the event and the updated frontier.
    pub fn append_with(
        &mut self,
        mut hash: Hash,
        mut emit: impl FnMut(HashTile, Hash),
    ) -> Result<(), Error> {
        let size = self.size.checked_add(1).ok_or(Error::TreeFull)?;
        let merges = size.trailing_zeros();
        for height in 0..=merges {
            if height != 0 {
                hash = node(&self.roots[self.roots.len() - height as usize], &hash);
            }
            if height % 8 == 0 {
                let index = ((size >> height) - 1) / TILE_WIDTH as u64;
                let tile = HashTile::for_size(size, u64::from(height / 8), index).unwrap();
                emit(tile, hash);
            }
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
