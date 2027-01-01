//! Sparse directory commitments. Store only terminal subtrees, forks and
//! ranked positions, with one intermediate digest per long unary path.

use super::{Effect, Error, Hash, Identity, Leaf, VerifiedEvent, number, take};
use std::{collections::BTreeMap, sync::LazyLock};
use verified_garbage::hashes::sha512::Sha512;

pub const MAX_PREFIX_BITS: u16 = 55;
const SPLIT_THRESHOLD: u64 = 800;
pub(super) const BITS: u16 = 512;

// Below every possible rank pair. A split cannot change the digest at
// this depth. Only an update inside that prefix can change it.
pub(super) const LIFT_DEPTH: u16 = MAX_PREFIX_BITS + 1;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Population {
    count: u64,
    splits: Vec<u64>,
}

impl Population {
    pub fn depth_for(count: u64) -> u16 {
        let groups = count / SPLIT_THRESHOLD;
        (64 - groups.leading_zeros()) as u16
    }

    pub fn new(count: u64, splits: Vec<u64>, maximum: u64) -> Result<Self, Error> {
        if count > maximum || splits.len() != usize::from(Self::depth_for(count)) {
            return Err(Error::InvalidPopulation);
        }
        let mut previous = 0;
        for (i, &position) in splits.iter().enumerate() {
            if position <= previous || position < SPLIT_THRESHOLD << i || position > maximum {
                return Err(Error::InvalidPopulation);
            }
            previous = position;
        }
        Ok(Self { count, splits })
    }

    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn depth(&self) -> u16 {
        self.splits.len() as u16
    }
    pub fn splits(&self) -> &[u64] {
        &self.splits
    }

    pub(crate) fn check_root(&self, size: u64, root: Summary) -> Result<(), Error> {
        root.validate(0, size)?;
        if (self.count == 0) != (size == 0)
            || self.count > root.modified
            || self.lower(self.depth()) > root.modified
        {
            return Err(Error::InvalidPopulation);
        }
        Ok(())
    }

    pub(super) fn lower(&self, depth: u16) -> u64 {
        if depth == 0 {
            0
        } else {
            self.splits[usize::from(depth) - 1]
        }
    }

    pub(super) fn ranked(&self, depth: u16, position: u64) -> bool {
        depth <= self.depth()
            && self.lower(depth) < position
            && self
                .splits
                .get(usize::from(depth))
                .is_none_or(|&upper| position <= upper)
    }

    fn add(&mut self, position: u64) {
        self.count += 1;
        if Self::depth_for(self.count) > self.depth() {
            self.splits.push(position);
        }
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
    pub digest: Hash,
}

static EMPTY: LazyLock<Vec<Summary>> = LazyLock::new(|| {
    let leaf = Summary {
        modified: 0,
        digest: Sha512::digest(b"actual-trash-v1 hash:dir:empty"),
    };
    let mut empty = vec![leaf; usize::from(BITS) + 1];
    for d in (0..BITS).rev() {
        empty[usize::from(d)] = Summary::hash_node(d, [empty[usize::from(d) + 1]; 2]);
    }
    empty
});

impl Summary {
    pub fn genesis() -> Self {
        Self::empty(0)
    }

    pub(super) fn empty(depth: u16) -> Self {
        EMPTY[usize::from(depth)]
    }

    pub fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.modified.to_be_bytes());
        out.extend_from_slice(&self.digest);
    }

    pub(super) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        Ok(Self {
            modified: number(input)?,
            digest: take(input)?,
        })
    }

    pub(super) fn validate(self, depth: u16, size: u64) -> Result<(), Error> {
        if self.modified > size || (self.modified == 0 && self != Self::empty(depth)) {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    /// Ordinary digest, before applying any rank pair.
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
            h.update(&child.digest);
        }
        Self {
            modified: children[0].modified.max(children[1].modified),
            digest: h.finalize(),
        }
    }

    fn parent(self, key: Identity, depth: u16) -> Self {
        let mut children = [Self::empty(depth + 1); 2];
        children[usize::from(bit(key, depth))] = self;
        Self::hash_node(depth, children)
    }

    fn lift(mut self, first: Prefix, depth: u16) -> Self {
        for d in (depth..first.depth).rev() {
            self = self.parent(first.key, d);
        }
        self
    }

    pub(super) fn ranked(mut self, pair: [u64; 2]) -> Self {
        let mut h = Sha512::default();
        h.update(b"actual-trash-v1 hash:dir:ranked");
        h.update(&self.digest);
        for p in pair {
            h.update(&p.to_be_bytes());
        }
        self.digest = h.finalize();
        self
    }
}

// Each compressed edge consists entirely of unranked unary nodes
// between its endpoint and this depth, independent of the upper tree.
pub(super) fn lift_tails(edges: &mut [(Prefix, Summary)]) {
    let lift = |(path, node): &mut (Prefix, Summary)| {
        *node = node.lift(*path, LIFT_DEPTH);
        *path = Prefix::new(path.key, LIFT_DEPTH).unwrap();
    };
    #[cfg(feature = "parallel")]
    if edges.len() >= 8 && rayon::current_num_threads() > 1 {
        use rayon::prelude::*;
        edges.par_iter_mut().for_each(lift);
        return;
    }
    edges.iter_mut().for_each(lift);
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
    // At most one shortcut per terminal, even with many query paths.
    pub(super) lifted: BTreeMap<Prefix, Summary>,
    pub(super) positions: BTreeMap<u64, Identity>,
    pub(super) ranks: BTreeMap<Prefix, [u64; 3]>,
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
            lifted: BTreeMap::new(),
            ranks: BTreeMap::new(),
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
        if path.depth == LIFT_DEPTH && summary.modified != 0 {
            self.lifted.insert(path, summary);
        }
        if children.iter().all(|s| s.modified != 0) {
            self.forks.insert(path, summary);
        }
    }

    pub(super) fn record_ranks(
        &mut self,
        path: Prefix,
        maximum: u64,
        pair: [u64; 2],
    ) -> Result<(), Error> {
        let mut previous = maximum;
        for pos in pair {
            if pos != 0 && (pos >= previous || pos <= self.population.lower(path.depth)) {
                return Err(Error::InvalidProof);
            }
            previous = pos;
        }
        self.ranks.insert(path, [maximum, pair[0], pair[1]]);
        Ok(())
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

    // Lift a cached digest through the intervening unary path.
    pub(super) fn summary(&self, path: Prefix) -> Summary {
        let Some((first, mut node)) = self.first(path) else {
            return Summary::empty(path.depth);
        };
        let mut depth = first.depth;
        if path.depth <= LIFT_DEPTH
            && depth > LIFT_DEPTH
            && let Some(&cached) = self
                .lifted
                .get(&Prefix::new(first.key, LIFT_DEPTH).unwrap())
        {
            node = cached;
            depth = LIFT_DEPTH;
        }
        for d in (path.depth..depth).rev() {
            node = node.parent(first.key, d);
            if self.population.ranked(d, node.modified) {
                let [_, second, third] = self.ranks[&Prefix::new(first.key, d).unwrap()];
                node = node.ranked([second, third]);
            }
        }
        node
    }

    /// Replay the next global event. Rank changes precede population splits.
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
        for &leaf in &history {
            self.record(leaf);
        }
        if !history.is_empty() {
            self.reconstruct(latest);
        }
        self.size = size;
        Ok(history)
    }

    // Every history entry affects ranks at the pre-split depth, even when
    // another event in this batch will overwrite the same leaf.
    fn record(&mut self, leaf: Leaf) -> (u16, [u64; 2]) {
        let old = self.leaves.insert(leaf.id, leaf).map_or(0, |l| l.modified);
        if !self.partial {
            self.positions.remove(&old);
            self.positions.insert(leaf.modified, leaf.id);
        }
        let b = self.population.depth();
        let bucket = Prefix::new(leaf.id, b).unwrap();
        let mut pair = [0; 2];
        if let Some(positions) = self.ranks.get(&bucket) {
            let mut kept = positions.iter().copied().filter(|&p| p != old);
            pair = [kept.next().unwrap_or(0), kept.next().unwrap_or(0)];
        }
        self.ranks.insert(bucket, [leaf.modified, pair[0], pair[1]]);
        for d in 0..b {
            self.ranks.remove(&Prefix::new(leaf.id, d).unwrap());
        }
        if old == 0 {
            self.population.add(leaf.modified);
        }
        (b, pair)
    }

    // self.size still denotes the authenticated base. Only the last change
    // per owner contributes a leaf digest to the new root.
    fn reconstruct(&mut self, latest: BTreeMap<Identity, Leaf>) {
        let mut tails = Vec::with_capacity(latest.len());
        for leaf in latest.into_values() {
            if leaf.modified > self.size {
                let path = Prefix::new(leaf.id, BITS).unwrap();
                let node = leaf.summary();
                self.terminal(path, node);
                tails.push((path, node));
            }
        }
        // Check against the final terminal set. A newly shared prefix
        // invalidates the shortcut for the old singleton as well.
        tails.retain(|(path, _)| {
            if self.sibling_depth(path.key) > LIFT_DEPTH {
                self.lifted
                    .remove(&Prefix::new(path.key, LIFT_DEPTH).unwrap());
                false
            } else {
                true
            }
        });
        lift_tails(&mut tails);
        self.lifted.extend(tails);

        for path in self.changed_forks() {
            let children = [false, true].map(|right| self.summary(path.child(right)));
            let mut node = Summary::node(path.depth, children);
            if let Some(&[_, second, third]) = self.ranks.get(&path) {
                node = node.ranked([second, third]);
            }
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
        let (b, pair) = self.record(leaf);
        let id = leaf.id;
        let mut node = leaf.summary();
        let terminal = Prefix::new(id, BITS).unwrap();
        self.terminal(terminal, node);
        let depth = self.sibling_depth(id).max(b + 1);
        if depth <= LIFT_DEPTH {
            let path = Prefix::new(id, LIFT_DEPTH).unwrap();
            let tail = node.lift(terminal, LIFT_DEPTH);
            self.lifted.insert(path, tail);
            node = tail.lift(path, depth);
        } else {
            node = node.lift(terminal, depth);
        }
        for d in (0..depth).rev() {
            let path = Prefix::new(id, d).unwrap();
            let right = bit(id, d);
            let sibling = self.summary(path.child(!right));
            let mut children = [sibling; 2];
            children[usize::from(right)] = node;
            node = Summary::node(d, children);
            if d == b {
                node = node.ranked(pair);
            }
            self.remember(path, children, node);
        }
        self.root = node;
    }
}

#[cfg(test)]
mod tests;
