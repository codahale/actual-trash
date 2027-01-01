//! Canonical paths, witness updates, bucket groups and progressive openings (§5.3).

use super::{
    Directory, Error, Identity, Leaf, MAX_PREFIX_BITS, Population, Prefix, Summary, number, take,
    tree::{BITS, bit},
};
use std::collections::{BTreeMap, BTreeSet};

enum Step {
    Sibling(Prefix),
    Target,
    Join(Prefix),
}

// In left-first order we visit left siblings on the way down to the
// target, then right siblings on the way back up, just before each join.
fn walk(id: Identity, start: Prefix, end: u16) -> impl Iterator<Item = Step> {
    let levels = (start.depth..end).map(move |d| Prefix::new(id, d).unwrap());
    let left = levels
        .clone()
        .filter(move |path| bit(id, path.depth))
        .map(|path| Step::Sibling(path.child(false)));
    let ascent = levels.rev().flat_map(move |path| {
        let right = (!bit(id, path.depth)).then(|| Step::Sibling(path.child(true)));
        right.into_iter().chain([Step::Join(path)])
    });
    left.chain([Step::Target]).chain(ascent)
}

// Traverse only the union of actual searches. One early terminal can
// establish absence for multiple targets. Only a conflicting singleton
// requires an extra key and digest. Unopened siblings stay opaque.
enum Search {
    Visit(Prefix, usize, usize),
    Join(Prefix),
}

fn search(
    ids: &[Identity],
    mut step: impl FnMut(Search) -> Result<bool, Error>,
) -> Result<(), Error> {
    if ids.is_empty() || !ids.is_sorted_by(|a, b| a < b) {
        return Err(Error::InvalidProof);
    }
    let mut stack = vec![Search::Visit(root_path(), 0, ids.len())];
    while let Some(work) = stack.pop() {
        if let Search::Visit(path, lo, hi) = work {
            if step(work)? {
                let mid = lo + ids[lo..hi].partition_point(|&id| !bit(id, path.depth));
                stack.push(Search::Join(path));
                stack.push(Search::Visit(path.child(true), mid, hi));
                stack.push(Search::Visit(path.child(false), lo, mid));
            }
        } else {
            step(work)?;
        }
    }
    Ok(())
}

const EMPTY: u8 = 0;
const OPAQUE: u8 = 1;
const BRANCH: u8 = 2;
const MATCH: u8 = 3;
const DISPLACED: u8 = 4;

/// Maximum group response size in bytes for bucket depth `b` (§5.3).
pub fn group_proof_limit(b: u16) -> Result<usize, Error> {
    if b > MAX_PREFIX_BITS {
        return Err(Error::InvalidPrefix);
    }
    let g = b.saturating_sub(5);
    let q = 1usize << (b - g);
    // Each displaced singleton replaces at least two buckets and a branch.
    Ok((2 + Summary::SIZE) * usize::from(g) + (q - 1) + Summary::SIZE * q)
}

/// Bitmap bytes after the terminal depth in one progressive opening.
pub fn opening_bitmap_len(start: u16, end: u16) -> Result<usize, Error> {
    if end < start || end > BITS {
        return Err(Error::InvalidProof);
    }
    Ok(usize::from(end - start).div_ceil(8))
}

/// Validate an opening bitmap before reading its 88-byte sibling summaries.
pub fn opening_sibling_count(start: u16, end: u16, bitmap: &[u8]) -> Result<usize, Error> {
    if bitmap.len() != opening_bitmap_len(start, end)? {
        return Err(Error::Malformed);
    }
    let used = (end - start) % 8;
    if used != 0 && bitmap[bitmap.len() - 1] & (0xff >> used) != 0 {
        return Err(Error::Malformed);
    }
    Ok(bitmap.iter().map(|b| b.count_ones() as usize).sum())
}

struct Siblings<'a> {
    bitmap: &'a [u8],
    data: &'a [u8],
    index: usize,
}

impl<'a> Siblings<'a> {
    fn read(start: u16, end: u16, input: &mut &'a [u8]) -> Result<Self, Error> {
        let (bitmap, rest) = input
            .split_at_checked(opening_bitmap_len(start, end)?)
            .ok_or(Error::Malformed)?;
        let len = opening_sibling_count(start, end, bitmap)? * Summary::SIZE;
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

/// Zero-padded fingerprints opening every bucket prefix in this group.
pub fn group_targets(prefix: Prefix, b: u16) -> Result<Vec<Identity>, Error> {
    if b > MAX_PREFIX_BITS || prefix.depth != b.saturating_sub(5) {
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

pub(super) fn root_path() -> Prefix {
    Prefix {
        depth: 0,
        key: Identity::from_bytes([0; 64]),
    }
}

impl Directory {
    fn proof(&self, ids: &[Identity], depth: u16, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.partial {
            return Err(Error::InvalidProof);
        }
        search(ids, |work| {
            match work {
                Search::Visit(path, lo, hi) if lo == hi => {
                    // The path supplies the identity at depth 512. Transmit
                    // the raw summary so updates can bind it exactly once.
                    let node = if path.depth == BITS {
                        self.first(path).map_or(Summary::empty(BITS), |(_, s)| s)
                    } else {
                        self.summary(path)
                    };
                    if node.modified == 0 {
                        out.push(EMPTY);
                    } else {
                        out.push(OPAQUE);
                        node.encode(out);
                    }
                    return Ok(false);
                }
                Search::Visit(path, ..) if depth != BITS && path.depth == depth => {
                    self.summary(path).encode(out);
                }
                Search::Visit(path, lo, hi) => {
                    let Some((first, node)) = self.first(path) else {
                        out.push(EMPTY);
                        return Ok(false);
                    };
                    if first.depth != BITS {
                        out.push(BRANCH);
                        return Ok(true);
                    }
                    if depth == BITS && ids[lo..hi].binary_search(&first.key).is_ok() {
                        out.push(MATCH);
                    } else {
                        out.push(DISPLACED);
                        out.extend_from_slice(first.key.as_bytes());
                        node.encode(out);
                    }
                }
                Search::Join(_) => {}
            }
            Ok(false)
        })
    }

    /// Prior leaves followed by one multiproof for sorted distinct targets.
    pub fn witness_proof(&self, ids: &[Identity]) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        for &id in ids {
            self.leaf(id)?.encode_prior(&mut out);
        }
        self.proof(ids, BITS, &mut out)?;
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
        let b = self.population.depth();
        let ids = group_targets(group, b)?;
        let mut out = Vec::new();
        self.proof(&ids, b, &mut out)?;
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
        let mut stack: Vec<Summary> = Vec::new();
        search(ids, |work| {
            let node = match work {
                Search::Visit(path, lo, hi) if lo == hi => match take(&mut input)? {
                    [EMPTY] => Summary::empty(path.depth),
                    [OPAQUE] => {
                        let node = Summary::decode(&mut input)?;
                        if node.modified == 0 {
                            return Err(Error::Malformed);
                        }
                        node.validate(path.depth, self.size)?;
                        self.terminal(path, node);
                        if path.depth == BITS {
                            node.singleton(path.key)
                        } else {
                            node
                        }
                    }
                    _ => return Err(Error::Malformed),
                },
                Search::Visit(path, i, _) if depth != BITS && path.depth == depth => {
                    let node = Summary::decode(&mut input)?;
                    node.validate(path.depth, self.size)?;
                    targets[i] = node;
                    node
                }
                Search::Visit(path, lo, hi) => {
                    let Some(node) = self.read_target(
                        path,
                        depth,
                        &ids[lo..hi],
                        &mut targets[lo..hi],
                        &mut input,
                    )?
                    else {
                        return Ok(true);
                    };
                    node
                }
                Search::Join(path) => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    let children = [left, right];
                    let node = Summary::node(path.depth, children);
                    // Every branch covers at least two histories, even
                    // when one child is opaque or both share a long prefix.
                    if node.pair[0] == 0 || left.modified == right.modified {
                        return Err(Error::InvalidProof);
                    }
                    node.validate(path.depth, self.size)?;
                    self.remember(path, children, node);
                    node
                }
            };
            stack.push(node);
            Ok(false)
        })?;
        if !input.is_empty() {
            return Err(Error::Malformed);
        }
        if stack != [self.root] {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    // A tagged target either descends (None) or authenticates the entire
    // covered range. Witness targets start with their prior summaries.
    // Group targets start empty and receive any projected singleton.
    fn read_target(
        &mut self,
        path: Prefix,
        depth: u16,
        ids: &[Identity],
        targets: &mut [Summary],
        input: &mut &[u8],
    ) -> Result<Option<Summary>, Error> {
        let witness = depth == BITS;
        let [tag] = take(input)?;
        match tag {
            BRANCH if path.depth < depth => return Ok(None),
            MATCH if witness => {}
            EMPTY | DISPLACED => {}
            _ => return Err(Error::Malformed),
        }
        let mut present = ids
            .iter()
            .zip(targets.iter())
            .filter(|(_, node)| node.modified != 0);
        let known = present.next();
        if present.next().is_some() {
            return Err(Error::InvalidProof);
        }
        let (id, node) = match (tag, known) {
            (EMPTY, None) => return Ok(Some(Summary::empty(path.depth))),
            (MATCH, Some((&id, &node))) => (id, node),
            (DISPLACED, None) => {
                let id = Identity::from_bytes(take(input)?);
                let node = Summary::decode(input)?;
                if !path.contains(id) || (witness && ids.binary_search(&id).is_ok()) {
                    return Err(Error::InvalidProof);
                }
                (id, node)
            }
            _ => return Err(Error::InvalidProof),
        };
        if node.modified == 0 || node.modified > self.size || node.pair != [0; 2] {
            return Err(Error::InvalidProof);
        }
        // A displaced leaf participates in reconstruction, but is never
        // inserted into the set of leaves available to witness updates.
        self.terminal(Prefix::new(id, BITS)?, node);
        let bound = node.singleton(id);
        if !witness && let Ok(i) = ids.binary_search(&Prefix::new(id, depth)?.key) {
            targets[i] = bound;
        }
        Ok(Some(bound))
    }
}

/// An authenticated group target with up to three scheduling positions.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    prefix: Prefix,
    summary: Summary,
    size: u64,
}

impl Bucket {
    pub fn prefix(&self) -> Prefix {
        self.prefix
    }
    pub fn summary(&self) -> Summary {
        self.summary
    }
    pub fn positions(&self) -> [u64; 3] {
        let [p2, p3] = self.summary.pair;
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
    input: &[u8],
) -> Result<Vec<Bucket>, Error> {
    verify_group_with(size, root, population, group, input, |_, _| {})
}

/// As [verify_group], reporting each displaced fingerprint and its last
/// modification position only after the entire proof authenticates. This
/// includes a singleton that diverges before the requested group prefix.
pub fn verify_group_with(
    size: u64,
    root: Summary,
    population: &Population,
    group: Prefix,
    input: &[u8],
    mut displaced: impl FnMut(Identity, u64),
) -> Result<Vec<Bucket>, Error> {
    let b = population.depth();
    let ids = group_targets(group, b)?;
    let mut targets = vec![Summary::empty(b); ids.len()];
    let mut tree = Directory {
        size,
        root,
        population: population.clone(),
        ..Directory::default()
    };
    tree.authenticate(&ids, b, &mut targets, input)?;
    // Group cuts and opaque siblings are always shallower than a full
    // fingerprint. Only DISPLACED can supply a raw leaf here.
    for (&id, &(depth, node)) in &tree.terminals {
        if depth == BITS {
            displaced(id, node.modified);
        }
    }
    Ok(ids
        .into_iter()
        .zip(targets)
        .map(|(key, summary)| Bucket {
            prefix: Prefix { key, depth: b },
            summary,
            size,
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

    /// Save the trusted inputs for an immediate owner position check (§8.2).
    /// The selected fingerprint and depth determine the entire prefix.
    pub fn opening_check(&self, id: Identity) -> Result<OpeningCheck, Error> {
        let (&position, &(start, expected)) =
            self.pending.last_key_value().ok_or(Error::InvalidProof)?;
        if position != expected.modified || !start.contains(id) || self.seen.contains(&id) {
            return Err(Error::InvalidProof);
        }
        Ok(OpeningCheck {
            id,
            depth: start.depth,
            size: self.bucket.size,
            expected,
        })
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
        let end = self.sibling_depth(id).max(start.depth);
        out.extend_from_slice(&end.to_be_bytes());
        out.resize(2 + opening_bitmap_len(start.depth, end)?, 0);
        let mut i = 0;
        for step in walk(id, start, end) {
            if let Step::Sibling(path) = step {
                let node = self.summary(path);
                if node.modified != 0 {
                    out[2 + i / 8] |= 0x80 >> (i % 8);
                    node.encode(&mut out);
                }
                i += 1;
            }
        }
        state.verify(&leaf, &mut out.as_slice())?;
        Ok(Some((leaf, out)))
    }
}

/// Local recovery state for one owner leaf. Persist alongside the leaf
/// and its proof before authenticating it. This cannot establish coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpeningCheck {
    id: Identity,
    depth: u16,
    size: u64,
    expected: Summary,
}

impl OpeningCheck {
    /// Encoded length of a saved owner opening check in bytes.
    pub const SIZE: usize = 64 + 2 + 8 + Summary::SIZE;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.depth.to_be_bytes());
        out.extend_from_slice(&self.size.to_be_bytes());
        self.expected.encode(&mut out);
        out
    }

    /// Restore only from trusted local storage. The expected summary was
    /// authenticated by an earlier traversal and is not a wire proof.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, Error> {
        let id = Identity::from_bytes(take(&mut bytes)?);
        let depth = u16::from_be_bytes(take(&mut bytes)?);
        let size = number(&mut bytes)?;
        let expected = Summary::decode(&mut bytes)?;
        if depth > BITS || expected.modified == 0 {
            return Err(Error::InvalidProof);
        }
        expected.validate(depth, size)?;
        if !bytes.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            id,
            depth,
            size,
            expected,
        })
    }

    /// Authenticate the leaf from its exact proof. A later traversal error
    /// cannot undo the owner position check.
    pub fn verify(&self, leaf: &Leaf, mut proof: &[u8]) -> Result<(), Error> {
        self.authenticate(leaf, &mut proof, |_, _| {})?;
        if !proof.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    fn authenticate(
        &self,
        leaf: &Leaf,
        input: &mut &[u8],
        mut opened: impl FnMut(Prefix, Summary),
    ) -> Result<(), Error> {
        if leaf.id != self.id || leaf.modified != self.expected.modified {
            return Err(Error::InvalidProof);
        }
        leaf.validate(self.size)?;
        let start = Prefix::new(self.id, self.depth)?;
        let end = u16::from_be_bytes(take(input)?);
        let mut required = self.depth;
        let mut siblings = Siblings::read(self.depth, end, input)?;
        let mut stack = Vec::new();
        for step in walk(leaf.id, start, end) {
            let node = match step {
                Step::Sibling(path) => {
                    let node = siblings.next(path, self.size)?;
                    if node.modified != 0 {
                        required = required.max(path.depth);
                        opened(path, node);
                    }
                    node
                }
                Step::Target => leaf.summary().singleton(leaf.id),
                Step::Join(path) => {
                    let right = stack.pop().unwrap();
                    let left = stack.pop().unwrap();
                    Summary::node(path.depth, [left, right])
                }
            };
            stack.push(node);
        }
        if end != required || stack != [self.expected] {
            return Err(Error::InvalidProof);
        }
        Ok(())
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
        let check = self.opening_check(leaf.id)?;
        let mut opened = Vec::new();
        check.authenticate(leaf, input, |path, node| opened.push((path, node)))?;
        authenticated();
        self.seen.insert(leaf.id);
        self.pending.pop_last();
        for (path, node) in opened {
            if node.modified >= leaf.modified
                || self.pending.insert(node.modified, (path, node)).is_some()
            {
                return Err(Error::InvalidProof);
            }
        }
        if let Some(&rank) = self.bucket.summary.pair.get(self.seen.len() - 1)
            && self.newest_remaining() != rank
        {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two histories differing at the final path bit. The second opening
    // starts at depth 512 and carries just the two-byte terminal depth.
    fn fixture() -> (Openings, Leaf, Leaf, Vec<u8>) {
        let mut key = [0; 64];
        let mut left = Leaf::empty(Identity::from_bytes(key));
        left.modified = 1;
        key[63] = 1;
        let mut right = Leaf::empty(Identity::from_bytes(key));
        right.modified = 2;
        let sibling = left.summary().singleton(left.id);
        let mut node = Summary::node(511, [sibling, right.summary().singleton(right.id)]);
        for d in (0..511).rev() {
            node = Summary::node(d, [node, Summary::empty(d + 1)]);
        }
        let bucket = Bucket {
            prefix: root_path(),
            summary: node,
            size: 2,
        };
        let mut proof = BITS.to_be_bytes().to_vec();
        proof.resize(66, 0);
        proof[2] = 0x80;
        sibling.encode(&mut proof);
        (bucket.openings(), right, left, proof)
    }

    #[test]
    fn recover_each_opening_without_the_traversal() {
        let (mut state, first, last, proof) = fixture();
        let saved = state.opening_check(first.id).unwrap().encode();
        state.verify(&first, &mut proof.as_slice()).unwrap();
        assert!(state.opening_check(first.id).is_err());
        let next = state.opening_check(last.id).unwrap().encode();
        let last_proof = BITS.to_be_bytes();
        state.verify(&last, &mut last_proof.as_slice()).unwrap();
        assert!(state.opening_check(last.id).is_err());
        drop(state);

        let check = OpeningCheck::decode(&saved).unwrap();
        check.verify(&first, &proof).unwrap();
        assert!(check.verify(&last, &proof).is_err());
        assert!(check.verify(&first, &proof[1..]).is_err());
        let check = OpeningCheck::decode(&next).unwrap();
        check.verify(&last, &last_proof).unwrap();
        assert!(check.verify(&last, &[]).is_err());
        assert!(check.verify(&last, &[0]).is_err());
        assert!(check.verify(&last, &511u16.to_be_bytes()).is_err());
        assert!(check.verify(&last, &513u16.to_be_bytes()).is_err());
        for mut bytes in [saved, next] {
            assert_eq!(bytes.len(), OpeningCheck::SIZE);
            for n in 0..bytes.len() {
                assert!(OpeningCheck::decode(&bytes[..n]).is_err());
            }
            bytes.push(0);
            assert!(OpeningCheck::decode(&bytes).is_err());
            bytes.pop();
            bytes[64..66].copy_from_slice(&513u16.to_be_bytes());
            assert!(OpeningCheck::decode(&bytes).is_err());
        }
    }

    #[test]
    fn opening_stops_at_the_first_singleton() {
        let mut leaf = Leaf::empty(Identity::from_bytes([0; 64]));
        leaf.modified = 1;
        let singleton = leaf.summary().singleton(leaf.id);
        let unary = Summary::node(0, [singleton, Summary::empty(1)]);
        let mut check = OpeningCheck {
            id: leaf.id,
            depth: 0,
            size: 1,
            expected: singleton,
        };
        check.verify(&leaf, &[0, 0]).unwrap();
        assert_eq!(check.verify(&leaf, &[0, 0, 0]), Err(Error::Malformed));
        // Commit to the gratuitous unary node as well. A digest comparison
        // alone would accept this opening.
        check.expected = unary;
        assert_eq!(check.verify(&leaf, &[0, 1, 0]), Err(Error::InvalidProof));
        assert_eq!(check.verify(&leaf, &[0, 0]), Err(Error::InvalidProof));
        assert_eq!(check.verify(&leaf, &[0, 1, 1]), Err(Error::Malformed));
        let mut explicit = vec![0, 1, 0x80];
        Summary::empty(1).encode(&mut explicit);
        assert_eq!(check.verify(&leaf, &explicit), Err(Error::Malformed));
    }

    #[test]
    fn witness_stops_at_the_first_singleton() {
        let mut leaf = Leaf::empty(Identity::from_bytes([0; 64]));
        leaf.modified = 1;
        let single = leaf.summary().singleton(leaf.id);
        let expanded = Summary::node(0, [single, Summary::empty(1)]);
        let mut neighbor = [0; 64];
        neighbor[63] = 1;
        let neighbor = Identity::from_bytes(neighbor);
        let population = Population::new(1, 1).unwrap();
        for id in [leaf.id, neighbor] {
            let open = |root, extra| {
                let mut wire = Vec::new();
                let prior = if id == leaf.id { leaf } else { Leaf::empty(id) };
                prior.encode_prior(&mut wire);
                if extra {
                    wire.push(BRANCH);
                }
                if id == leaf.id {
                    wire.push(MATCH);
                } else {
                    wire.push(DISPLACED);
                    wire.extend(leaf.id.as_bytes());
                    leaf.summary().encode(&mut wire);
                }
                if extra {
                    wire.push(EMPTY);
                }
                Directory::open(1, root, population.clone(), &[id], &wire)
            };
            // Even a single unary step is noncanonical above a lone leaf.
            open(single, false).unwrap();
            assert_eq!(open(expanded, true).err(), Some(Error::InvalidProof));
        }
    }

    #[test]
    fn depth_512_opaque_leaf_cannot_be_the_only_child() {
        let mut id = [0; 64];
        id[63] = 1;
        let mut leaf = Leaf::empty(Identity::from_bytes(id));
        leaf.modified = 1;
        let mut root = Summary::node(
            511,
            [Summary::empty(512), leaf.summary().singleton(leaf.id)],
        );
        for d in (0..511).rev() {
            root = Summary::node(d, [root, Summary::empty(d + 1)]);
        }
        let mut wire = vec![0; 8];
        wire.extend([BRANCH; 512]);
        wire.extend([EMPTY, OPAQUE]);
        leaf.summary().encode(&mut wire);
        wire.extend([EMPTY; 511]);
        let population = Population::new(1, 1).unwrap();
        let target = Identity::from_bytes([0; 64]);
        assert_eq!(
            Directory::open(1, root, population, &[target], &wire).err(),
            Some(Error::InvalidProof)
        );
    }

    #[test]
    fn group_rejects_equal_child_maxima_even_with_a_matching_root() {
        let population = Population::new(800, 800).unwrap();
        let mut wire = vec![BRANCH];
        let children = [799, 798].map(|second| {
            let child = Summary {
                modified: 800,
                pair: [second, second - 2],
                digest: [second as u8; 64],
            };
            child.encode(&mut wire);
            child
        });
        // The merged triple alone cannot distinguish the duplicate.
        let root = Summary::node(0, children);
        assert_eq!(root.pair, [799, 798]);
        assert_eq!(
            verify_group(800, root, &population, root_path(), &wire).unwrap_err(),
            Error::InvalidProof
        );
    }

    #[test]
    fn group_rejects_redundant_branch_above_displaced_leaf() {
        let id = Identity::from_bytes([0; 64]);
        let leaf = Summary {
            modified: 1,
            pair: [0; 2],
            digest: [1; 64],
        };
        let other = Summary {
            modified: 25_600,
            pair: [25_599, 25_598],
            digest: [2; 64],
        };
        let population = Population::new(25_600, 25_600).unwrap();
        let prefix = Prefix::new(id, 1).unwrap();
        let left = Summary::node(
            1,
            [
                Summary::empty(2),
                leaf.singleton(Identity::from_bytes([0x40; 64])),
            ],
        );
        let root = Summary::node(0, [left, other]);
        let mut wire = vec![BRANCH, BRANCH, EMPTY, DISPLACED];
        wire.extend([0x40; 64]);
        leaf.encode(&mut wire);
        wire.push(OPAQUE);
        other.encode(&mut wire);
        assert_eq!(
            verify_group(25_600, root, &population, prefix, &wire).unwrap_err(),
            Error::InvalidProof
        );
    }

    #[test]
    fn witness_tags_and_terminal_placement() {
        let id = Identity::from_bytes([0; 64]);
        let open = |suffix: &[u8]| {
            let mut wire = vec![0; 8];
            wire.extend_from_slice(suffix);
            Directory::open(
                1,
                Summary {
                    modified: 1,
                    pair: [0; 2],
                    digest: [1; 64],
                },
                Population::new(1, 1).unwrap(),
                &[id],
                &wire,
            )
            .err()
        };
        assert_eq!(open(&[OPAQUE]), Some(Error::Malformed));
        assert_eq!(open(&[BRANCH, EMPTY, MATCH]), Some(Error::Malformed));
        assert_eq!(open(&[BRANCH; 513]), Some(Error::Malformed));
        assert_eq!(open(&[BRANCH, EMPTY, EMPTY]), Some(Error::InvalidProof));
        assert_eq!(open(&[BRANCH, MATCH]), Some(Error::InvalidProof));
        let mut displaced = vec![DISPLACED];
        displaced.extend([0xff; 64]);
        Summary {
            modified: 1,
            pair: [0; 2],
            digest: [1; 64],
        }
        .encode(&mut displaced);
        // The bound digest differs at the root. At its left child this
        // identity falls outside the opened prefix.
        assert_eq!(open(&displaced), Some(Error::InvalidProof));
        displaced.insert(0, BRANCH);
        assert_eq!(open(&displaced), Some(Error::InvalidProof));
    }

    #[test]
    fn progressive_opening_checks_committed_sibling_maxima() {
        let mut leaf = Leaf::empty(Identity::from_bytes([0; 64]));
        leaf.modified = 3;
        for (siblings, second, authentic, valid) in [
            ([2, 0], 2, true, true),
            ([3, 0], 0, true, false),  // tied with the opened leaf
            ([4, 0], 0, false, false), // exceeds the opened leaf
            ([2, 2], 2, true, false),  // duplicate pending positions
            ([1, 0], 2, false, false), // next maximum differs from the known rank
            ([0, 0], 2, false, false), // exhausted with a rank outstanding
        ] {
            // Construct the commitment from the same siblings supplied by
            // the opening. Changing the wire alone would fail the root check.
            let end = if siblings[0] == 0 { 0 } else { BITS };
            let mut opening = end.to_be_bytes().to_vec();
            opening.resize(2 + usize::from(end).div_ceil(8), 0);
            let mut node = leaf.summary().singleton(leaf.id);
            for d in (0..end).rev() {
                let i = usize::from(end - d - 1);
                let mut sibling = Summary::empty(d + 1);
                if let Some(&modified) = siblings.get(i)
                    && modified != 0
                {
                    sibling = Summary {
                        modified,
                        pair: [0; 2],
                        digest: [d as u8; 64],
                    };
                    opening[2] |= 0x80 >> i;
                    sibling.encode(&mut opening);
                }
                node = Summary::node(d, [node, sibling]);
            }
            // Keep the digest but substitute the claimed scheduling pair.
            node.pair = [second, 0];
            let bucket = Bucket {
                prefix: root_path(),
                summary: node,
                size: 4,
            };
            let mut state = bucket.openings();
            let mut authenticated = false;
            let result = state.verify_with(&leaf, &mut opening.as_slice(), || authenticated = true);
            // Rank mismatches fail authentication. A tie can reproduce
            // the summary but still fails the ordering checks.
            assert_eq!(authenticated, authentic);
            if valid {
                result.unwrap();
                assert_eq!(state.newest_remaining(), second);
            } else {
                assert_eq!(result, Err(Error::InvalidProof));
            }
        }
    }

    #[test]
    fn recovery_stops_at_authentication_before_ordering_checks() {
        let (mut state, mut first, _, proof) = fixture();
        // A different pending subtree already claims the same position
        // as the sibling opened by this proof. This can only be detected
        // after the leaf itself authenticates.
        state.pending.insert(1, (root_path(), first.summary()));
        let saved = state.opening_check(first.id).unwrap().encode();
        let mut authenticated = false;
        let result = state.verify_with(&first, &mut proof.as_slice(), || authenticated = true);
        assert!(authenticated);
        assert_eq!(result, Err(Error::InvalidProof));
        let restored = OpeningCheck::decode(&saved).unwrap();
        restored.verify(&first, &proof).unwrap();
        first.head[0] ^= 1;
        assert_eq!(restored.verify(&first, &proof), Err(Error::InvalidProof));
    }
}
