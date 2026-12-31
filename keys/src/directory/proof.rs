//! Canonical paths, witness updates, bucket groups and progressive openings (§5.3).

use super::{
    Directory, Error, Identity, Leaf, Population, Prefix, Summary, number,
    tree::{BITS, bit, common},
};
use std::collections::{BTreeMap, BTreeSet};

enum Step {
    Sibling(Prefix),
    Target(Prefix, usize),
    Join(Prefix),
}

// A bounded heap stack avoids 512 recursive calls. Emitting parents after
// both children also gives the wire order for rank pairs.
fn walk(ids: &[Identity], start: Prefix, depth: u16) -> impl Iterator<Item = Step> + '_ {
    enum Work {
        Visit(Prefix, usize, usize),
        Join(Prefix),
    }
    let mut stack = vec![Work::Visit(start, 0, ids.len())];
    std::iter::from_fn(move || {
        loop {
            match stack.pop()? {
                Work::Join(path) => return Some(Step::Join(path)),
                Work::Visit(path, lo, hi) => {
                    if lo == hi {
                        return Some(Step::Sibling(path));
                    }
                    if path.depth == depth {
                        return Some(Step::Target(path, lo));
                    }
                    let mid = lo + ids[lo..hi].partition_point(|&id| !bit(id, path.depth));
                    stack.push(Work::Join(path));
                    stack.push(Work::Visit(path.child(true), mid, hi));
                    stack.push(Work::Visit(path.child(false), lo, mid));
                }
            }
        }
    })
}

fn slots(ids: &[Identity], start: u16, depth: u16) -> Result<usize, Error> {
    if ids.is_empty() || !ids.is_sorted_by(|a, b| a < b) {
        return Err(Error::InvalidProof);
    }
    // Each additional path replaces one sibling below the common prefix.
    let mut n = usize::from(depth - start);
    for &[a, b] in ids.array_windows() {
        let fork = common(a, b);
        if fork < start || fork >= depth {
            return Err(Error::InvalidProof);
        }
        n = n
            .checked_add(usize::from(depth - fork - 1))
            .ok_or(Error::Malformed)?;
    }
    n.checked_sub(ids.len() - 1).ok_or(Error::InvalidProof)
}

struct Siblings<'a> {
    bitmap: &'a [u8],
    data: &'a [u8],
    index: usize,
}

impl<'a> Siblings<'a> {
    fn read(n: usize, input: &mut &'a [u8]) -> Result<Self, Error> {
        let (bitmap, rest) = input
            .split_at_checked(n.div_ceil(8))
            .ok_or(Error::Malformed)?;
        if !n.is_multiple_of(8) && bitmap[bitmap.len() - 1] & (0xff >> (n % 8)) != 0 {
            return Err(Error::Malformed);
        }
        let count: usize = bitmap.iter().map(|b| b.count_ones() as usize).sum();
        let len = count.checked_mul(72).ok_or(Error::Malformed)?;
        let (data, rest) = rest.split_at_checked(len).ok_or(Error::Malformed)?;
        *input = rest;
        Ok(Self {
            bitmap,
            data,
            index: 0,
        })
    }

    fn next(&mut self, path: Prefix, size: u64) -> Result<Summary, Error> {
        let i = self.index;
        self.index += 1;
        if self.bitmap[i / 8] & (0x80 >> (i % 8)) == 0 {
            return Ok(Summary::empty(path.depth));
        }
        let node = Summary::decode(&mut self.data)?;
        if node == Summary::empty(path.depth) {
            return Err(Error::Malformed);
        }
        node.validate(path.depth, size)?;
        Ok(node)
    }
}

fn group_targets(prefix: Prefix, b: u16) -> Result<Vec<Identity>, Error> {
    if prefix.depth != b.saturating_sub(5) {
        return Err(Error::InvalidPrefix);
    }
    let mut paths = vec![prefix];
    for _ in prefix.depth..b {
        paths = paths
            .into_iter()
            .flat_map(|p| [p.child(false), p.child(true)])
            .collect();
    }
    Ok(paths.into_iter().map(Prefix::key).collect())
}

fn root_path() -> Prefix {
    Prefix {
        depth: 0,
        key: Identity::from_bytes([0; 64]),
    }
}

impl Directory {
    fn proof(
        &self,
        ids: &[Identity],
        start: Prefix,
        depth: u16,
        include_ranks: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        if self.partial {
            return Err(Error::InvalidProof);
        }
        let offset = out.len();
        let n = slots(ids, start.depth, depth)?;
        out.resize(offset + n.div_ceil(8), 0);
        let mut i = 0;
        let mut ranks = Vec::new();
        for step in walk(ids, start, depth) {
            match step {
                Step::Sibling(path) => {
                    let node = self.summary(path);
                    if node.modified != 0 {
                        out[offset + i / 8] |= 0x80 >> (i % 8);
                        node.encode(out);
                    }
                    i += 1;
                }
                Step::Target(path, _) | Step::Join(path) => {
                    if include_ranks
                        && path.depth <= self.population.depth()
                        && let Some([_, second, third]) = self.ranks.get(&path)
                    {
                        ranks.extend_from_slice(&second.to_be_bytes());
                        ranks.extend_from_slice(&third.to_be_bytes());
                    }
                }
            }
        }
        debug_assert_eq!(i, n);
        out.extend_from_slice(&ranks);
        Ok(())
    }

    /// Prior leaves followed by one multiproof for sorted distinct targets.
    pub fn witness_proof(&self, ids: &[Identity]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for &id in ids {
            self.leaf(id)?.encode_prior(&mut out);
        }
        self.proof(ids, root_path(), BITS, true, &mut out)?;
        Ok(out)
    }

    /// Authenticate a witness proof and open only the requested paths for
    /// updates. The caller derives the sorted identities from verified events.
    pub fn open(
        size: u64,
        root: Summary,
        population: Population,
        ids: &[Identity],
        mut input: &[u8],
    ) -> Result<Self, Error> {
        let mut tree = Self {
            size,
            root,
            population,
            partial: true,
            ..Self::default()
        };
        let mut targets = Vec::new();
        for &id in ids {
            let leaf = Leaf::decode_prior(id, size, &mut input)?;
            targets.push(leaf.summary());
            tree.leaves.insert(id, leaf);
        }
        tree.authenticate(ids, BITS, &mut targets, input)?;
        Ok(tree)
    }

    /// Return all bucket targets under one group prefix and their proof.
    pub fn group_proof(&self, group: Prefix) -> Result<Vec<u8>, Error> {
        if self.partial {
            return Err(Error::InvalidProof);
        }
        let b = self.population.depth();
        let ids = group_targets(group, b)?;
        let mut out = Vec::new();
        for &key in &ids {
            let path = Prefix { depth: b, key };
            let node = if self.ranks.contains_key(&path) {
                Summary::node(
                    b,
                    [
                        self.summary(path.child(false)),
                        self.summary(path.child(true)),
                    ],
                )
            } else {
                self.summary(path)
            };
            node.encode(&mut out);
        }
        self.proof(&ids, root_path(), b, true, &mut out)?;
        Ok(out)
    }

    fn authenticate(
        &mut self,
        ids: &[Identity],
        depth: u16,
        targets: &mut [Summary],
        mut input: &[u8],
    ) -> Result<(), Error> {
        self.population.check_root(self.size, self.root)?;
        let mut siblings = Siblings::read(slots(ids, 0, depth)?, &mut input)?;
        let mut stack = Vec::new();
        for step in walk(ids, root_path(), depth) {
            let node = match step {
                Step::Sibling(path) => {
                    let node = siblings.next(path, self.size)?;
                    self.terminal(path, node);
                    node
                }
                Step::Target(path, i) => {
                    let node = self.finish_node(path, targets[i], &mut input)?;
                    targets[i] = node;
                    self.terminal(path, node);
                    node
                }
                Step::Join(path) => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    let children = [left, right];
                    let node =
                        self.finish_node(path, Summary::node(path.depth, children), &mut input)?;
                    self.remember(path, children, node);
                    node
                }
            };
            stack.push(node);
        }
        if !input.is_empty() {
            return Err(Error::Malformed);
        }
        if stack != [self.root] {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    fn finish_node(
        &mut self,
        path: Prefix,
        content: Summary,
        input: &mut &[u8],
    ) -> Result<Summary, Error> {
        content.validate(path.depth, self.size)?;
        if !self.population.ranked(path.depth, content.modified) {
            return Ok(content);
        }
        let pair = [number(input)?, number(input)?];
        let mut previous = content.modified;
        for pos in pair {
            if pos != 0 && (pos >= previous || pos <= self.population.lower(path.depth)) {
                return Err(Error::InvalidProof);
            }
            previous = pos;
        }
        // A descendant's maximum cannot exceed its parent's. The disjoint
        // split intervals therefore preclude nested ranks on an opened path.
        self.ranks
            .insert(path, [content.modified, pair[0], pair[1]]);
        Ok(content.ranked(pair))
    }
}

/// An authenticated group target, including only ranks for the bucket itself.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    prefix: Prefix,
    summary: Summary,
    size: u64,
    pair: Option<[u64; 2]>,
    split: u64,
}

impl Bucket {
    pub fn prefix(&self) -> Prefix {
        self.prefix
    }
    pub fn summary(&self) -> Summary {
        self.summary
    }
    pub fn positions(&self) -> [u64; 3] {
        let [p2, p3] = self.pair.unwrap_or_default();
        [self.summary.modified, p2, p3]
    }

    pub fn openings(self) -> Openings {
        let mut pending = BTreeMap::new();
        if self.summary.modified != 0 {
            pending.insert(self.summary.modified, (self.prefix, self.summary));
        }
        Openings {
            bucket: self,
            pending,
            seen: BTreeSet::new(),
        }
    }
}

/// Authenticate the entire group before exposing any individual bucket.
pub fn verify_group(
    size: u64,
    root: Summary,
    population: &Population,
    group: Prefix,
    mut input: &[u8],
) -> Result<Vec<Bucket>, Error> {
    let b = population.depth();
    let ids = group_targets(group, b)?;
    let mut targets = ids
        .iter()
        .map(|_| Summary::decode(&mut input))
        .collect::<Result<Vec<_>, _>>()?;
    let mut tree = Directory {
        size,
        root,
        population: population.clone(),
        ..Directory::default()
    };
    tree.authenticate(&ids, b, &mut targets, input)?;
    Ok(ids
        .into_iter()
        .zip(targets)
        .map(|(key, summary)| {
            let prefix = Prefix { key, depth: b };
            let pair = tree.ranks.get(&prefix).map(|&[_, s, t]| [s, t]);
            Bucket {
                prefix,
                summary,
                size,
                pair,
                split: population.lower(b),
            }
        })
        .collect())
}

/// Authenticated, unopened subtrees in one bucket. Keep this traversal
/// across batch boundaries. Discard it if an opening fails.
#[derive(Clone)]
pub struct Openings {
    bucket: Bucket,
    pending: BTreeMap<u64, (Prefix, Summary)>,
    seen: BTreeSet<Identity>,
}

impl Openings {
    pub fn newest_remaining(&self) -> u64 {
        self.pending
            .last_key_value()
            .map_or(0, |(&position, _)| position)
    }

    pub fn next_prefix(&self) -> Option<Prefix> {
        self.pending
            .last_key_value()
            .map(|(_, (prefix, _))| *prefix)
    }
}

impl Directory {
    /// Generate one progressive proof and advance the server traversal.
    pub fn next_opening(&self, state: &mut Openings) -> Result<Option<(Leaf, Vec<u8>)>, Error> {
        let Some(start) = state.next_prefix() else {
            return Ok(None);
        };
        let id = *self
            .positions
            .get(&state.newest_remaining())
            .ok_or(Error::InvalidProof)?;
        if !start.contains(id) {
            return Err(Error::InvalidProof);
        }
        let leaf = self.leaf(id)?;
        let mut out = Vec::new();
        self.proof(&[id], start, BITS, false, &mut out)?;
        state.verify(&leaf, &mut out.as_slice())?;
        Ok(Some((leaf, out)))
    }
}

impl Openings {
    /// Check one record against the greatest unopened maximum. Consume
    /// exactly this opening, leaving any subsequent record in the input.
    pub fn verify(&mut self, leaf: &Leaf, input: &mut &[u8]) -> Result<(), Error> {
        self.verify_with(leaf, input, || {})
    }

    /// Notify the owner audit immediately after authenticating the leaf,
    /// even if a later scheduling or ordering check rejects this opening.
    pub fn verify_with(
        &mut self,
        leaf: &Leaf,
        input: &mut &[u8],
        authenticated: impl FnOnce(),
    ) -> Result<(), Error> {
        let (&position, &(start, expected)) =
            self.pending.last_key_value().ok_or(Error::InvalidProof)?;
        if leaf.modified != position || !start.contains(leaf.id) || self.seen.contains(&leaf.id) {
            return Err(Error::InvalidProof);
        }
        leaf.validate(self.bucket.size)?;
        let mut siblings = Siblings::read(usize::from(BITS - start.depth), input)?;
        let mut opened = Vec::new();
        let mut stack = Vec::new();
        for step in walk(&[leaf.id], start, BITS) {
            let node = match step {
                Step::Sibling(path) => {
                    let node = siblings.next(path, self.bucket.size)?;
                    if node.modified != 0 {
                        opened.push((path, node));
                    }
                    node
                }
                Step::Target(_, _) => leaf.summary(),
                Step::Join(path) => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    let mut node = Summary::node(path.depth, [left, right]);
                    if path == self.bucket.prefix
                        && let Some(pair) = self.bucket.pair
                    {
                        node = node.ranked(pair);
                    }
                    node
                }
            };
            stack.push(node);
        }
        if stack != [expected] {
            return Err(Error::InvalidProof);
        }
        authenticated();
        self.seen.insert(leaf.id);
        self.pending.pop_last();
        for (path, node) in opened {
            if node.modified >= position
                || self.pending.insert(node.modified, (path, node)).is_some()
            {
                return Err(Error::InvalidProof);
            }
        }
        if let Some(pair) = self.bucket.pair
            && let Some(&rank) = pair.get(self.seen.len() - 1)
        {
            let next = self.newest_remaining();
            if (rank != 0 && next != rank) || (rank == 0 && next > self.bucket.split) {
                return Err(Error::InvalidProof);
            }
        }
        Ok(())
    }
}
