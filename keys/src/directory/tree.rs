//! Uniform subtree summaries (§5.1). Store only terminals and forks.

use super::{Effect, Error, Hash, Identity, Leaf, VerifiedEvent, number, take};
use std::{collections::BTreeMap, sync::LazyLock};
use verified_garbage::hashes::sha512::Sha512;

pub const MAX_PREFIX_BITS: u16 = 55;
const SPLIT_THRESHOLD: u64 = 800;
pub(super) const BITS: u16 = 512;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Population {
    count: u64,
}

impl Population {
    pub fn depth_for(count: u64) -> u16 {
        let groups = count / SPLIT_THRESHOLD;
        (64 - groups.leading_zeros()) as u16
    }

    pub fn new(count: u64, maximum: u64) -> Result<Self, Error> {
        if count > maximum {
            return Err(Error::InvalidPopulation);
        }
        Ok(Self { count })
    }

    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn depth(&self) -> u16 {
        Self::depth_for(self.count)
    }

    pub(crate) fn check_root(&self, size: u64, root: Summary) -> Result<(), Error> {
        root.validate(0, size)?;
        if (self.count == 0) != (size == 0)
            || self.count > root.modified
            || (self.count >= 2) != (root.pair[0] > 0)
            || (self.count >= 3) != (root.pair[1] > 0)
        {
            return Err(Error::InvalidPopulation);
        }
        Ok(())
    }
}

/// A most-significant-bit prefix. Unused bits of the key are always zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    pub(super) depth: u16,
    pub(super) key: Identity,
}

impl Prefix {
    pub fn new(id: Identity, depth: u16) -> Result<Self, Error> {
        if depth > BITS {
            return Err(Error::InvalidPrefix);
        }
        let mut bytes = *id.as_bytes();
        let n = usize::from(depth / 8);
        if n < bytes.len() {
            bytes[n] &= !(0xff >> (depth % 8));
            bytes[n + 1..].fill(0);
        }
        Ok(Self {
            depth,
            key: Identity::from_bytes(bytes),
        })
    }

    pub fn depth(self) -> u16 {
        self.depth
    }
    pub fn key(self) -> Identity {
        self.key
    }
    pub fn contains(self, id: Identity) -> bool {
        common(self.key, id) >= self.depth
    }

    fn last(self) -> Identity {
        let mut bytes = *self.key.as_bytes();
        let n = usize::from(self.depth / 8);
        if n < bytes.len() {
            bytes[n] |= 0xff >> (self.depth % 8);
            bytes[n + 1..].fill(0xff);
        }
        Identity::from_bytes(bytes)
    }

    pub(super) fn child(self, right: bool) -> Self {
        let mut key = *self.key.as_bytes();
        if right {
            key[usize::from(self.depth / 8)] |= 0x80 >> (self.depth % 8);
        }
        Self {
            depth: self.depth + 1,
            key: Identity::from_bytes(key),
        }
    }
}

pub(super) fn bit(id: Identity, depth: u16) -> bool {
    id.as_bytes()[usize::from(depth / 8)] & (0x80 >> (depth % 8)) != 0
}

pub(super) fn common(a: Identity, b: Identity) -> u16 {
    for (i, (&x, &y)) in a.as_bytes().iter().zip(b.as_bytes()).enumerate() {
        if x != y {
            return 8 * i as u16 + (x ^ y).leading_zeros() as u16;
        }
    }
    BITS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Summary {
    pub modified: u64,
    /// Second and third largest leaf positions, padded with zeroes.
    pub pair: [u64; 2],
    pub digest: Hash,
}

static EMPTY: LazyLock<Vec<Summary>> = LazyLock::new(|| {
    let leaf = Summary {
        modified: 0,
        pair: [0; 2],
        digest: Sha512::digest(b"actual-trash-v1 hash:dir:empty"),
    };
    let mut empty = vec![leaf; usize::from(BITS) + 1];
    for d in (0..BITS).rev() {
        empty[usize::from(d)] = Summary::hash_node(d, [empty[usize::from(d) + 1]; 2]);
    }
    empty
});

impl Summary {
    /// Three big-endian positions followed by a SHA-512 digest.
    pub const SIZE: usize = 3 * 8 + 64;

    pub fn genesis() -> Self {
        Self::empty(0)
    }

    pub(super) fn empty(depth: u16) -> Self {
        EMPTY[usize::from(depth)]
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.modified.to_be_bytes());
        for pos in self.pair {
            out.extend_from_slice(&pos.to_be_bytes());
        }
        out.extend_from_slice(&self.digest);
    }

    /// Decode one summary. Its depth and checkpoint bounds are checked
    /// when verifying the containing tree, checkpoint or proof.
    pub fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            modified: number(input)?,
            pair: [number(input)?, number(input)?],
            digest: take(input)?,
        })
    }

    pub(super) fn validate(self, depth: u16, size: u64) -> Result<(), Error> {
        let [second, third] = self.pair;
        if self.modified > size
            || (self.modified == 0 && self != Self::empty(depth))
            || (second != 0 && (second >= self.modified || depth == BITS))
            || (third != 0 && (third >= second || depth >= BITS - 1))
        {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    pub(super) fn node(depth: u16, children: [Self; 2]) -> Self {
        if children.iter().all(|s| s.modified == 0) {
            return Self::empty(depth);
        }
        Self::hash_node(depth, children)
    }

    fn hash_node(depth: u16, children: [Self; 2]) -> Self {
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:dir:node");
        h.update(&depth.to_be_bytes());
        for child in &children {
            h.update(&child.modified.to_be_bytes());
            for pos in child.pair {
                h.update(&pos.to_be_bytes());
            }
            h.update(&child.digest);
        }
        // The histories are disjoint. Anything below third place in a
        // child is also below third place in the parent.
        let [left, right] = children.map(|s| [s.modified, s.pair[0], s.pair[1]]);
        let (mut i, mut j) = (0, 0);
        let [modified, second, third] = std::array::from_fn(|_| {
            let position = left[i].max(right[j]);
            i += usize::from(left[i] == position);
            j += usize::from(right[j] == position);
            position
        });
        Self {
            modified,
            pair: [second, third],
            digest: h.finalize(),
        }
    }

    fn parent(self, key: Identity, depth: u16) -> Self {
        let mut children = [Self::empty(depth + 1); 2];
        children[usize::from(bit(key, depth))] = self;
        Self::hash_node(depth, children)
    }

    // The outer binding lets a verifier authenticate a displaced identity
    // from the raw leaf summary without its directory value or history head.
    pub(super) fn singleton(mut self, id: Identity) -> Self {
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:dir:singleton");
        h.update(id.as_bytes());
        h.update(&self.digest);
        self.digest = h.finalize();
        self
    }
}

impl Leaf {
    pub fn summary(&self) -> Summary {
        if self.modified == 0 {
            return Summary::empty(BITS);
        }
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:dir:leaf");
        h.update(self.id.as_bytes());
        let mut bytes = Vec::with_capacity(145);
        self.value.encode(&mut bytes);
        h.update(&bytes);
        h.update(&self.head);
        Summary {
            modified: self.modified,
            pair: [0; 2],
            digest: h.finalize(),
        }
    }
}

/// In-memory replay state. A tree opened by a witness proof may update
/// only the fingerprints authenticated by that proof.
#[derive(Clone)]
pub struct Directory {
    pub(super) size: u64,
    pub(super) population: Population,
    pub(super) root: Summary,
    pub(super) leaves: BTreeMap<Identity, Leaf>,
    pub(super) partial: bool,
    // A terminal is a populated leaf or an opaque, nonempty proof sibling.
    pub(super) terminals: BTreeMap<Identity, (u16, Summary)>,
    pub(super) forks: BTreeMap<Prefix, Summary>,
    pub(super) positions: BTreeMap<u64, Identity>,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            size: 0,
            population: Population::default(),
            root: Summary::genesis(),
            leaves: BTreeMap::new(),
            partial: false,
            terminals: BTreeMap::new(),
            forks: BTreeMap::new(),
            positions: BTreeMap::new(),
        }
    }
}

impl Directory {
    pub fn root(&self) -> Summary {
        self.root
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn population(&self) -> &Population {
        &self.population
    }

    pub fn leaf(&self, id: Identity) -> Result<Leaf, Error> {
        match self.leaves.get(&id) {
            Some(leaf) => Ok(*leaf),
            None if self.partial => Err(Error::InvalidProof),
            None => Ok(Leaf::empty(id)),
        }
    }

    pub(super) fn terminal(&mut self, path: Prefix, summary: Summary) {
        if summary.modified != 0 {
            self.terminals.insert(path.key, (path.depth, summary));
        }
    }

    pub(super) fn remember(&mut self, path: Prefix, children: [Summary; 2], summary: Summary) {
        if children.iter().all(|s| s.modified != 0) {
            self.forks.insert(path, summary);
        }
    }

    // First and last terminal determine the highest fork in the range.
    pub(super) fn first(&self, path: Prefix) -> Option<(Prefix, Summary)> {
        let mut range = self.terminals.range(path.key..=path.last());
        let (&first, &(depth, node)) = range.next()?;
        if let Some((&last, _)) = range.next_back() {
            let fork = Prefix::new(first, common(first, last)).unwrap();
            Some((fork, self.forks[&fork]))
        } else {
            Some((Prefix { depth, key: first }, node))
        }
    }

    pub(super) fn summary(&self, path: Prefix) -> Summary {
        let Some((first, mut node)) = self.first(path) else {
            return Summary::empty(path.depth);
        };
        if first.depth == BITS {
            return node.singleton(first.key);
        }
        for d in (path.depth..first.depth).rev() {
            node = node.parent(first.key, d);
        }
        node
    }

    /// Replay the next global event.
    pub fn append(&mut self, event: &VerifiedEvent<'_>) -> Result<Effect, Error> {
        let mut leaf = self.leaf(event.event().identity())?;
        let effect = leaf.apply(self.size, event)?;
        self.size += 1;
        if effect != Effect::RepeatedRevoke {
            self.install(leaf);
        }
        Ok(effect)
    }

    // Both PathView and Directory::open explicitly load absent target leaves.
    // Stage all transitions before changing the authenticated view. A late
    // invalid event or unopened target must leave the entire view intact.
    pub(crate) fn append_batch(
        &mut self,
        events: &[VerifiedEvent<'_>],
    ) -> Result<Vec<Leaf>, Error> {
        let mut latest = BTreeMap::new();
        let mut history = Vec::with_capacity(events.len());
        let mut size = self.size;
        for event in events {
            let id = event.event().identity();
            let leaf = latest
                .entry(id)
                .or_insert(*self.leaves.get(&id).ok_or(Error::InvalidProof)?);
            if leaf.apply(size, event)? != Effect::RepeatedRevoke {
                history.push(*leaf);
            }
            size += 1;
        }
        if !history.is_empty() {
            self.reconstruct(latest);
        }
        self.size = size;
        Ok(history)
    }

    fn record(&mut self, leaf: Leaf) {
        let old = self.leaves.insert(leaf.id, leaf).map_or(0, |l| l.modified);
        if !self.partial {
            self.positions.remove(&old);
            self.positions.insert(leaf.modified, leaf.id);
        }
        if old == 0 {
            self.population.count += 1;
        }
    }

    // self.size still denotes the authenticated base. Only the last change
    // per owner contributes a leaf digest to the new root.
    fn reconstruct(&mut self, latest: BTreeMap<Identity, Leaf>) {
        for leaf in latest.into_values() {
            if leaf.modified > self.size {
                self.record(leaf);
                self.terminal(Prefix::new(leaf.id, BITS).unwrap(), leaf.summary());
            }
        }
        for path in self.changed_forks() {
            let children = [false, true].map(|right| self.summary(path.child(right)));
            let node = Summary::node(path.depth, children);
            self.remember(path, children, node);
        }
        self.root = self.summary(super::proof::root_path());
    }

    // Adjacent terminals meet at exactly one fork. Save its left side
    // until the right side ends, emitting changed forks children first.
    fn changed_forks(&self) -> Vec<Prefix> {
        let mut forks = Vec::new();
        let mut pending: Vec<(Prefix, bool)> = Vec::new();
        let mut terminals = self.terminals.iter().peekable();
        while let Some((&key, &(_, node))) = terminals.next() {
            let next = terminals.peek().map(|&(&id, _)| common(key, id));
            let mut changed = node.modified > self.size;
            while let Some(&(path, left_changed)) = pending.last() {
                if next.is_some_and(|depth| depth > path.depth) {
                    break;
                }
                pending.pop();
                changed |= left_changed;
                if changed {
                    forks.push(path);
                }
            }
            if let Some(depth) = next {
                pending.push((Prefix::new(key, depth).unwrap(), changed));
            }
        }
        forks
    }

    // In sorted order a closest prefix match must be an immediate
    // neighbor. Below the last divergence every sibling is empty.
    pub(super) fn sibling_depth(&self, id: Identity) -> u16 {
        use std::ops::Bound::{Excluded, Unbounded};
        let left = self.terminals.range(..id).next_back();
        let right = self.terminals.range((Excluded(id), Unbounded)).next();
        [left, right]
            .into_iter()
            .flatten()
            .map(|(&other, _)| common(other, id) + 1)
            .max()
            .unwrap_or(0)
    }

    fn install(&mut self, leaf: Leaf) {
        self.record(leaf);
        let id = leaf.id;
        let raw = leaf.summary();
        self.terminal(Prefix::new(id, BITS).unwrap(), raw);
        let mut node = raw.singleton(id);
        let depth = self.sibling_depth(id);
        for d in (0..depth).rev() {
            let path = Prefix::new(id, d).unwrap();
            let right = bit(id, d);
            let sibling = self.summary(path.child(!right));
            let mut children = [sibling; 2];
            children[usize::from(right)] = node;
            node = Summary::node(d, children);
            self.remember(path, children, node);
        }
        self.root = node;
    }
}

#[cfg(test)]
mod tests;
