//! Reference roots for a virtual log of identical empty entries.

use actual_trash_keys::tlog::{Frontier, Hash, leaf_hash};
use std::sync::LazyLock;
use verified_garbage::hashes::sha512::Sha512;

pub fn parent(left: &Hash, right: &Hash) -> Hash {
    let mut hash = Sha512::default();
    hash.update(b"actual-trash-v1 hash:tlog:node");
    hash.update(left);
    hash.update(right);
    hash.finalize()
}

pub static UNIFORM: LazyLock<[Hash; 64]> = LazyLock::new(|| {
    let mut roots = [leaf_hash(&[]); 64];
    for height in 1..64 {
        let child = &roots[height - 1];
        roots[height] = parent(child, child);
    }
    roots
});

pub fn uniform_frontier(size: u64) -> Frontier {
    let roots: Vec<_> = (0..64)
        .rev()
        .filter(|height| size & (1 << height) != 0)
        .map(|height| UNIFORM[height])
        .collect();
    Frontier::restore(size, &roots).unwrap()
}
