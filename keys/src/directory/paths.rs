//! Load a union of paths from a versioned sparse directory. At each
//! fork, keep the first node of any unopened sibling as an opaque terminal.

use super::{
    Directory, Effect, Error, Identity, Leaf, Openings, Population, Prefix, Summary, VerifiedEvent,
    group_targets,
    proof::root_path,
    tree::{BITS, LIFT_DEPTH, lift_tails},
};

/// A real fork and its two nonempty child subtrees in left-to-right order.
/// Each pointer skips a unary path to another fork or a depth-512 leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fork {
    pub summary: Summary,
    pub children: [Prefix; 2],
}

/// Resolve pointers against a single snapshot. A missing referenced row is
/// an error. Absence is established by the compressed paths themselves.
pub trait PathSource {
    type Error: From<Error>;

    fn leaf(&mut self, id: Identity) -> Result<Leaf, Self::Error>;
    fn fork(&mut self, path: Prefix) -> Result<Fork, Self::Error>;
    fn ranks(&mut self, modified: u64) -> Result<[u64; 2], Self::Error>;
}

/// A checked view of selected fingerprints. Only these paths are available
/// for proofs and updates. Persist the changed rows and first pointer in the
/// same transaction as the new checkpoint state.
pub struct PathView {
    tree: Directory,
    initial: u64,
}

impl PathView {
    /// Load sorted, distinct fingerprints and reproduce the expected root.
    /// No storage pointers are followed while replaying subsequent events.
    pub fn load<S: PathSource>(
        source: &mut S,
        size: u64,
        root: Summary,
        population: Population,
        first: Option<Prefix>,
        ids: &[Identity],
    ) -> Result<Self, S::Error> {
        population.check_root(size, root)?;
        if !ids.is_sorted_by(|a, b| a < b)
            || first.is_none() != (size == 0)
            || first.is_some_and(|p| (p.depth == BITS) != (population.count() == 1))
        {
            return Err(Error::InvalidProof.into());
        }
        let mut tree = Directory {
            size,
            root,
            population,
            ..Directory::default()
        };
        if let Some(path) = first {
            tree.load_paths(source, path, ids)?;
        }
        if tree.summary(root_path()) != root
            || tree.terminals.len() as u64 > tree.population.count()
        {
            return Err(Error::InvalidProof.into());
        }
        for &id in ids {
            tree.leaves.entry(id).or_insert_with(|| Leaf::empty(id));
        }
        Ok(Self {
            tree,
            initial: size,
        })
    }

    pub fn size(&self) -> u64 {
        self.tree.size()
    }

    pub fn root(&self) -> Summary {
        self.tree.root()
    }

    pub fn population(&self) -> &Population {
        self.tree.population()
    }

    pub fn first(&self) -> Option<Prefix> {
        self.tree.first(root_path()).map(|(path, _)| path)
    }

    pub fn leaf(&self, id: Identity) -> Result<Leaf, Error> {
        self.tree
            .leaves
            .get(&id)
            .copied()
            .ok_or(Error::InvalidProof)
    }

    pub fn append(&mut self, event: &VerifiedEvent<'_>) -> Result<Effect, Error> {
        self.leaf(event.event().identity())?;
        self.tree.append(event)
    }

    /// Apply verified events in log order. Return each history entry at
    /// its original position, including intermediate updates to one owner.
    pub fn append_batch(&mut self, events: &[VerifiedEvent<'_>]) -> Result<Vec<Leaf>, Error> {
        self.tree.append_batch(events)
    }

    pub fn witness_proof(&self, ids: &[Identity]) -> Result<Vec<u8>, Error> {
        for &id in ids {
            self.leaf(id)?;
        }
        self.tree.witness_proof(ids)
    }

    /// Load the fingerprints returned by [group_targets] for this group.
    pub fn group_proof(&self, group: Prefix) -> Result<Vec<u8>, Error> {
        for id in group_targets(group, self.population().depth())? {
            self.leaf(id)?;
        }
        self.tree.group_proof(group)
    }

    /// Only the current maximum's fingerprint needs to be loaded.
    pub fn next_opening(&self, state: &mut Openings) -> Result<Option<(Leaf, Vec<u8>)>, Error> {
        self.tree.next_opening(state)
    }

    pub fn changed_leaves(&self) -> impl Iterator<Item = Leaf> {
        self.tree
            .leaves
            .values()
            .filter(|l| l.modified > self.initial)
            .copied()
    }

    pub fn changed_forks(&self) -> impl Iterator<Item = (Prefix, Fork)> {
        self.tree
            .forks
            .iter()
            .filter(|(_, s)| s.modified > self.initial)
            .map(|(&path, &summary)| {
                // Only fully opened, nonempty forks enter this index.
                let children =
                    [false, true].map(|right| self.tree.first(path.child(right)).unwrap().0);
                (path, Fork { summary, children })
            })
    }

    /// A history append can create a rank pair at exactly one depth.
    /// Its position therefore identifies the pair across all snapshots.
    pub fn changed_ranks(&self) -> impl Iterator<Item = (u64, [u64; 2])> {
        self.tree
            .ranks
            .values()
            .filter(|p| p[0] > self.initial)
            .map(|&[m, s, t]| (m, [s, t]))
    }
}

impl Directory {
    fn load_paths<S: PathSource>(
        &mut self,
        source: &mut S,
        first: Prefix,
        ids: &[Identity],
    ) -> Result<(), S::Error> {
        let mut edges = Vec::new();
        let mut stack = vec![(first, 0)];
        while let Some((path, start)) = stack.pop() {
            let i = ids.partition_point(|&id| id < path.key);
            let selected = ids.get(i).is_some_and(|&id| path.contains(id));
            let node = if path.depth == BITS {
                let leaf = source.leaf(path.key)?;
                leaf.validate(self.size)?;
                if leaf.id != path.key {
                    return Err(Error::InvalidLeaf.into());
                }
                if selected {
                    self.leaves.insert(leaf.id, leaf);
                    self.positions.insert(leaf.modified, leaf.id);
                }
                leaf.summary()
            } else {
                let fork = source.fork(path)?;
                for (i, child) in fork.children.iter().enumerate() {
                    if child.depth <= path.depth || !path.child(i == 1).contains(child.key) {
                        return Err(Error::InvalidPrefix.into());
                    }
                }
                if selected {
                    self.forks.insert(path, fork.summary);
                    for child in fork.children.into_iter().rev() {
                        stack.push((child, path.depth + 1));
                    }
                }
                fork.summary
            };
            if node.modified == 0 || node.modified > self.size {
                return Err(Error::InvalidProof.into());
            }
            if start <= LIFT_DEPTH && path.depth > LIFT_DEPTH {
                edges.push((path, node));
            }
            if path.depth == BITS || !selected {
                self.terminal(path, node);
            }
            // The maximum is constant along a unary path. Load at most
            // one rank pair, omitting an opaque endpoint's own pair.
            let d = self
                .population
                .splits()
                .partition_point(|&s| s < node.modified) as u16;
            if d >= start && (d < path.depth || (selected && d == path.depth)) {
                let pair = source.ranks(node.modified)?;
                self.record_ranks(Prefix::new(path.key, d)?, node.modified, pair)?;
            }
        }
        lift_tails(&mut edges);
        self.lifted.extend(edges);

        // Prefix ordering visits deeper forks first in reverse. Check
        // every opened fork before relying on it to validate its parent.
        for (&path, &expected) in self.forks.iter().rev() {
            let children = [false, true].map(|right| self.summary(path.child(right)));
            let mut node = Summary::node(path.depth, children);
            if let Some(&[_, second, third]) = self.ranks.get(&path) {
                node = node.ranked([second, third]);
            }
            if node != expected || children[0].modified == children[1].modified {
                return Err(Error::InvalidProof.into());
            }
        }
        Ok(())
    }
}
