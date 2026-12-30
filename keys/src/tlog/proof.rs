//! Consistency between compact tree roots (§5).

use std::ops::Range;

use super::{Error, Hash, HashTile, TILE_WIDTH, empty_root, node};

/// Maximum number of hashes in a consistency proof for u64 tree sizes.
pub const MAX_CONSISTENCY_PROOF: usize = 65;

/// Compute the sibling ranges along the old tree's right edge, deepest first.
fn subproof(old: u64, range: Range<u64>, include_old: bool, out: &mut Vec<Range<u64>>) {
    let len = range.end - range.start;
    if old == len {
        if include_old {
            out.push(range);
        }
        return;
    }
    let left = (len - 1).isolate_highest_one();
    let mid = range.start + left;
    if old <= left {
        subproof(old, range.start..mid, include_old, out);
        out.push(mid..range.end);
    } else {
        subproof(old - left, mid..range.end, true, out);
        out.push(range.start..mid);
    }
}

// Split an aligned subtree into complete subtrees, smallest (rightmost)
// first. Each fits in one tile at the highest usable level.
fn pieces(size: u64, mut range: Range<u64>) -> impl Iterator<Item = (HashTile, Range<usize>)> {
    std::iter::from_fn(move || {
        if range.is_empty() {
            return None;
        }
        let height = (range.end - range.start).trailing_zeros();
        range.end -= 1 << height;
        let level = u64::from(height / 8);
        let index = range.end >> (8 * level);
        let tile = HashTile::for_size(size, level, index / TILE_WIDTH as u64).unwrap();
        let start = (index % TILE_WIDTH as u64) as usize;
        Some((tile, start..start + (1 << (height % 8))))
    })
}

// A power-of-two run of adjacent complete nodes in the same tile.
fn complete_root(hashes: &[Hash]) -> Hash {
    if hashes.len() == 1 {
        return hashes[0];
    }
    let (left, right) = hashes.split_at(hashes.len() / 2);
    node(&complete_root(left), &complete_root(right))
}

/// Subtrees and unique hash tile requests for a single consistency proof.
/// Coordinates refer to the newer tree size, even if the log has since grown.
#[derive(Debug)]
pub struct ProofPlan {
    size: u64,
    ranges: Vec<Range<u64>>,
    tiles: Vec<HashTile>,
}

impl ProofPlan {
    /// Plan a proof in bottom-up wire order. Genesis and equal sizes need
    /// no proof hashes. A decrease in tree size is invalid.
    pub fn new(old_size: u64, new_size: u64) -> Result<Self, Error> {
        if old_size > new_size {
            return Err(Error::InvalidProof);
        }
        let mut ranges = Vec::new();
        if old_size != 0 && old_size != new_size {
            subproof(old_size, 0..new_size, false, &mut ranges);
        }
        let mut tiles: Vec<_> = ranges
            .iter()
            .cloned()
            .flat_map(|range| pieces(new_size, range).map(|(tile, _)| tile))
            .collect();
        tiles.sort_unstable();
        tiles.dedup();
        Ok(Self {
            size: new_size,
            ranges,
            tiles,
        })
    }

    /// All required tile coordinates, including exact partial widths.
    pub fn tiles(&self) -> &[HashTile] {
        &self.tiles
    }

    /// Look up each requested tile once in caller-supplied storage. Missing or
    /// incorrectly sized tiles fail construction. Use [verify_consistency] to
    /// check the resulting proof against the two authenticated roots.
    pub fn build<'a>(
        &self,
        mut lookup: impl FnMut(HashTile) -> Option<&'a [u8]>,
    ) -> Result<Vec<Hash>, Error> {
        let mut decoded = Vec::with_capacity(self.tiles.len());
        for &tile in &self.tiles {
            decoded.push(tile.decode(lookup(tile).ok_or(Error::InvalidTile)?)?);
        }
        let mut proof = Vec::with_capacity(self.ranges.len());
        for range in &self.ranges {
            let root = pieces(self.size, range.clone())
                .map(|(tile, span)| {
                    let i = self.tiles.binary_search(&tile).unwrap();
                    complete_root(&decoded[i][span])
                })
                .reduce(|right, left| node(&left, &right))
                .unwrap();
            proof.push(root);
        }
        Ok(proof)
    }
}

/// Verify a bottom-up consistency proof (§5), including the empty-proof
/// cases used by witnesses (§6.2). For growth from genesis, only the old
/// root is constrained. The new root must be authenticated separately.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &Hash,
    new_root: &Hash,
    proof: &[Hash],
) -> Result<(), Error> {
    if old_size > new_size || proof.len() > MAX_CONSISTENCY_PROOF {
        return Err(Error::InvalidProof);
    }
    if old_size == 0 || old_size == new_size {
        if !proof.is_empty()
            || (old_size == 0 && *old_root != empty_root())
            || (old_size == new_size && old_root != new_root)
        {
            return Err(Error::InvalidProof);
        }
        return Ok(());
    }
    if proof.is_empty() {
        return Err(Error::InvalidProof);
    }
    let (first, rest) = if old_size.is_power_of_two() {
        (old_root, proof)
    } else {
        (&proof[0], &proof[1..])
    };
    let mut old = *first;
    let mut new = *first;
    let mut f = old_size - 1;
    let mut s = new_size - 1;
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    for sibling in rest {
        if s == 0 {
            return Err(Error::InvalidProof);
        }
        if f & 1 == 1 || f == s {
            old = node(sibling, &old);
            new = node(sibling, &new);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            new = node(&new, sibling);
        }
        f >>= 1;
        s >>= 1;
    }
    if s != 0 || &old != old_root || &new != new_root {
        return Err(Error::InvalidProof);
    }
    Ok(())
}
