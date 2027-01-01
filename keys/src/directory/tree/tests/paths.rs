use super::*;
use crate::directory::{Fork, PathSource, PathView, group_targets, proof::root_path};

#[derive(Default)]
struct Rows {
    first: Option<Prefix>,
    leaves: BTreeMap<Identity, Leaf>,
    forks: BTreeMap<Prefix, Fork>,
    ranks: BTreeMap<u64, [u64; 2]>,
    reads: usize,
}

impl PathSource for Rows {
    type Error = Error;

    fn leaf(&mut self, id: Identity) -> Result<Leaf, Error> {
        self.reads += 1;
        self.leaves.get(&id).copied().ok_or(Error::InvalidLeaf)
    }
    fn fork(&mut self, path: Prefix) -> Result<Fork, Error> {
        self.reads += 1;
        self.forks.get(&path).copied().ok_or(Error::InvalidProof)
    }
    fn ranks(&mut self, modified: u64) -> Result<[u64; 2], Error> {
        self.reads += 1;
        self.ranks
            .get(&modified)
            .copied()
            .ok_or(Error::InvalidProof)
    }
}

impl Rows {
    fn from_tree(tree: &Directory) -> Self {
        let first = |path| tree.first(path).map(|(p, _)| p);
        let mut rows = Self {
            first: first(root_path()),
            leaves: tree.leaves.clone(),
            ..Self::default()
        };
        for (&path, &summary) in &tree.forks {
            let children = [false, true].map(|right| first(path.child(right)).unwrap());
            rows.forks.insert(path, Fork { summary, children });
        }
        for &[m, s, t] in tree.ranks.values() {
            rows.ranks.insert(m, [s, t]);
        }
        rows
    }

    fn load(&mut self, tree: &Directory, ids: &[Identity]) -> Result<PathView, Error> {
        self.reads = 0;
        PathView::load(
            self,
            tree.size,
            tree.root,
            tree.population.clone(),
            self.first,
            ids,
        )
    }

    fn persist(&mut self, view: &PathView) {
        self.first = view.first();
        self.leaves.extend(view.changed_leaves().map(|l| (l.id, l)));
        self.forks.extend(view.changed_forks());
        for (position, pair) in view.changed_ranks() {
            assert!(self.ranks.insert(position, pair).is_none());
        }
    }
}

#[test]
fn reload_changed_rows_and_generate_identical_proofs() {
    let events = owner_events();
    let owner = Event::parse(&events[0]).unwrap().identity();
    for n in [0, 799, 1599] {
        let mut tree = Directory::default();
        for i in 0..n {
            update(&mut tree, id(i));
        }
        let mut rows = Rows::from_tree(&tree);
        for batch in [&events[..1], &events[1..], &events[2..]] {
            let mut view = rows.load(&tree, &[owner]).unwrap();
            assert!(rows.reads < 100);
            assert_eq!(view.leaf(owner), tree.leaf(owner));
            assert_eq!(view.leaf(id(10)), Err(Error::InvalidProof));
            assert_eq!(view.witness_proof(&[id(10)]), Err(Error::InvalidProof));
            assert_eq!(view.group_proof(root_path()), Err(Error::InvalidProof));
            assert_eq!(view.changed_leaves().count(), 0);
            for bytes in batch {
                let event = Event::parse(bytes).unwrap().verify().unwrap();
                assert_eq!(view.append(&event), tree.append(&event));
                assert_eq!(view.root(), tree.root);
                assert_eq!(view.size(), tree.size);
                assert_eq!(view.population(), &tree.population);
            }
            rows.persist(&view);
            assert_eq!(rows.first, tree.first(root_path()).map(|(p, _)| p));
            assert_eq!(rows.leaves, tree.leaves);
            assert_eq!(rows.forks, Rows::from_tree(&tree).forks);

            let mut ids = [owner, id(0), id(4), id(2000)];
            ids.sort();
            let restored = rows.load(&tree, &ids).unwrap();
            assert_eq!(restored.witness_proof(&ids), tree.witness_proof(&ids));
            let targets = group_targets(root_path(), tree.population.depth()).unwrap();
            let group = rows
                .load(&tree, &targets)
                .unwrap()
                .group_proof(root_path())
                .unwrap();
            assert_eq!(group, tree.group_proof(root_path()).unwrap());
            let buckets =
                verify_group(tree.size, tree.root, &tree.population, root_path(), &group).unwrap();
            for bucket in buckets {
                let mut state = bucket.openings();
                let mut reference = state.clone();
                for _ in 0..4 {
                    let Some(&id) = tree.positions.get(&state.newest_remaining()) else {
                        break;
                    };
                    let path = rows.load(&tree, &[id]).unwrap();
                    assert_eq!(
                        path.next_opening(&mut state).unwrap(),
                        tree.next_opening(&mut reference).unwrap()
                    );
                }
            }
        }
    }
}

#[test]
fn reload_untouched_descendant_after_two_splits() {
    let events = owner_events();
    let initial = Event::parse(&events[1]).unwrap().verify().unwrap();
    let revoke = Event::parse(&events[2]).unwrap().verify().unwrap();
    let owner = initial.event().identity();
    let parent = Prefix::new(owner, 1).unwrap();
    let mut tree = Directory::default();
    for i in 0..1598 {
        update(&mut tree, id(i));
    }
    tree.append(&initial).unwrap();
    let before = tree.summary(parent);
    let ranks = tree.ranks[&parent];

    // Trigger both splits with changes confined to the opposite half.
    let mut others = (1598..).map(id).filter(|&key| !parent.contains(key));
    for size in [1600, 3200] {
        while tree.size < size {
            update(&mut tree, others.next().unwrap());
        }
        assert_eq!(tree.summary(parent), before);
        assert_eq!(tree.ranks[&parent], ranks);
    }
    assert_eq!(tree.population.splits(), [800, 1600, 3200]);

    let mut rows = Rows::from_tree(&tree);
    let mut view = rows.load(&tree, &[owner]).unwrap();
    assert_eq!(
        view.witness_proof(&[owner]).unwrap(),
        tree.witness_proof(&[owner]).unwrap()
    );
    view.append(&revoke).unwrap();
    tree.append(&revoke).unwrap();
    let rebuilt = rebuild(&tree);
    assert_eq!(view.root(), rebuilt);
    assert!(!tree.ranks.contains_key(&parent));
    assert_eq!(tree.ranks[&Prefix::new(owner, 3).unwrap()], [3201, 0, 0]);

    rows.persist(&view);
    let restored = rows.load(&tree, &[owner]).unwrap();
    assert_eq!(
        restored.witness_proof(&[owner]).unwrap(),
        tree.witness_proof(&[owner]).unwrap()
    );
    let targets = group_targets(root_path(), tree.population.depth()).unwrap();
    let group = rows
        .load(&tree, &targets)
        .unwrap()
        .group_proof(root_path())
        .unwrap();
    assert_eq!(group, tree.group_proof(root_path()).unwrap());
    verify_group(tree.size, rebuilt, &tree.population, root_path(), &group).unwrap();
}

#[test]
fn corrupted_paths_cannot_be_used_for_replay() {
    let mut tree = Directory::default();
    let left = Identity::from_bytes([0; 64]);
    let right = Identity::from_bytes([255; 64]);
    update(&mut tree, left);
    update(&mut tree, right);
    let mut rows = Rows::from_tree(&tree);
    assert!(rows.load(&tree, &[right, left]).is_err());
    assert!(rows.load(&tree, &[left, left]).is_err());
    assert!(group_targets(root_path(), 513).is_err());
    let event = owner_events();
    let event = Event::parse(&event[0]).unwrap().verify().unwrap();
    let mut view = rows.load(&tree, &[left]).unwrap();
    assert_eq!(view.append(&event), Err(Error::InvalidProof));
    let mut state = verify_group(
        tree.size,
        tree.root,
        &tree.population,
        root_path(),
        &tree.group_proof(root_path()).unwrap(),
    )
    .unwrap()[0]
        .openings();
    assert_eq!(view.next_opening(&mut state), Err(Error::InvalidProof));
    rows.first = None;
    assert!(rows.load(&tree, &[left]).is_err());
    rows.first = Some(root_path());
    rows.forks
        .get_mut(&root_path())
        .unwrap()
        .children
        .swap(0, 1);
    assert!(rows.load(&tree, &[left]).is_err());
    rows.forks
        .get_mut(&root_path())
        .unwrap()
        .children
        .swap(0, 1);
    rows.ranks.insert(2, [2, 0]);
    assert!(rows.load(&tree, &[left]).is_err());
    rows.ranks.insert(2, [0, 0]);
    assert!(rows.load(&tree, &[left]).is_err());
    rows.ranks.insert(2, [1, 0]);
    assert!(rows.load(&tree, &[left]).is_ok());
    rows.leaves.get_mut(&right).unwrap().head[0] ^= 1;
    assert!(rows.load(&tree, &[left]).is_err());
    rows.leaves.remove(&right);
    assert!(rows.load(&tree, &[left]).is_err());
}

#[test]
fn split_and_replace_a_compressed_edge_at_the_cache_boundary() {
    let events = owner_events();
    let owner = Event::parse(&events[1]).unwrap().identity();
    let neighbor = |depth: u16| {
        let mut bytes = *owner.as_bytes();
        bytes[usize::from(depth / 8)] ^= 0x80 >> (depth % 8);
        Identity::from_bytes(bytes)
    };
    let opposite = neighbor(0);
    for depth in [LIFT_DEPTH - 1, LIFT_DEPTH, BITS - 1] {
        let mut tree = Directory::default();
        update(&mut tree, opposite);
        update(&mut tree, neighbor(depth));
        let mut rows = Rows::from_tree(&tree);
        let mut view = rows.load(&tree, &[owner]).unwrap();
        let proof = view.witness_proof(&[owner]).unwrap();
        let mut partial = Directory::open(
            tree.size,
            tree.root,
            tree.population.clone(),
            &[owner],
            &proof,
        )
        .unwrap();
        for raw in [&events[1], &events[2], &events[2]] {
            let event = Event::parse(raw).unwrap().verify().unwrap();
            let effect = tree.append(&event).unwrap();
            assert_eq!(view.append(&event).unwrap(), effect);
            assert_eq!(partial.append(&event).unwrap(), effect);
            assert_eq!(tree.root, rebuild(&tree));
            assert_eq!(view.root(), tree.root);
            assert_eq!(partial.root(), tree.root);
            assert!(tree.lifted.len() <= tree.terminals.len());
            let mut reference = tree.clone();
            reference.lifted.clear();
            for id in [owner, opposite] {
                assert_eq!(tree.witness_proof(&[id]), reference.witness_proof(&[id]));
            }
        }
        // The split is now an unopened fork in the sibling subtree.
        rows.persist(&view);
        let restored = rows.load(&tree, &[opposite]).unwrap();
        assert_eq!(
            restored.witness_proof(&[opposite]),
            tree.witness_proof(&[opposite])
        );
    }
}

#[test]
fn absent_targets_share_a_long_empty_path() {
    let mut tree = Directory::default();
    update(&mut tree, Identity::from_bytes([255; 64]));
    let mut right = [0; 64];
    right[63] = 1;
    let ids = [Identity::from_bytes([0; 64]), Identity::from_bytes(right)];
    let proof = tree.witness_proof(&ids).unwrap();
    let mut partial =
        Directory::open(tree.size, tree.root, tree.population.clone(), &ids, &proof).unwrap();
    for key in ids {
        update(&mut tree, key);
        update(&mut partial, key);
        assert_eq!(tree.root, partial.root);
        assert_eq!(tree.root, rebuild(&tree));
    }
}

#[test]
fn batch_matches_sequential_replay_with_splits_and_repeated_owners() {
    use crate::{SigningRequest, certificate::verify_events};
    use verified_garbage::mldsa87::SigningKey87;

    let mut raw = Vec::new();
    for seed in 0..12 {
        let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
        let request = SigningRequest::publish(key.verifying_key(), None, None).unwrap();
        let signature = key
            .sign_deterministic(request.message(), request.context())
            .unwrap();
        raw.push(request.finish(&signature).unwrap());
    }
    let owner = owner_events();
    raw.extend([
        owner[1].clone(),
        owner[0].clone(),
        owner[2].clone(),
        owner[2].clone(),
        raw[0].clone(),
    ]);
    let events: Vec<_> = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
    let verified = verify_events(&events).unwrap();
    let mut ids: Vec<_> = events.iter().map(Event::identity).collect();
    ids.sort_unstable();
    ids.dedup();

    let mut tree = Directory::default();
    for i in 0..798 {
        update(&mut tree, id(i));
    }
    // One target must use the deep sibling, even during parallel replay.
    let mut near = *events[0].identity().as_bytes();
    near[63] ^= 1;
    update(&mut tree, Identity::from_bytes(near));

    let mut rows = Rows::from_tree(&tree);
    let mut partial = rows.load(&tree, &ids[1..]).unwrap();
    assert_eq!(partial.append_batch(&verified), Err(Error::InvalidProof));
    assert_eq!(partial.size(), tree.size());
    assert_eq!(partial.root(), tree.root());

    let mut view = rows.load(&tree, &ids).unwrap();
    let proof = view.witness_proof(&ids).unwrap();
    let mut witness =
        Directory::open(tree.size, tree.root, tree.population.clone(), &ids, &proof).unwrap();
    let mut history = Vec::new();
    for event in events {
        if tree.append(&event.verify().unwrap()).unwrap() != Effect::RepeatedRevoke {
            history.push(tree.leaf(event.identity()).unwrap());
        }
    }
    assert_eq!(history.len(), raw.len() - 1);
    assert_eq!(tree.population.splits(), [800]);
    assert_eq!(view.append_batch(&verified).unwrap(), history);
    assert_eq!(witness.append_batch(&verified).unwrap(), history);
    assert_eq!(tree.root, rebuild(&tree));
    assert_eq!(view.root(), tree.root);
    assert_eq!(witness.root(), tree.root);
    assert_eq!(view.size(), tree.size);
    assert_eq!(witness.size(), tree.size);
    assert_eq!(view.witness_proof(&ids), tree.witness_proof(&ids));
    rows.persist(&view);
    assert_eq!(rows.leaves, tree.leaves);
    assert_eq!(rows.forks, Rows::from_tree(&tree).forks);
    rows.load(&tree, &ids).unwrap();
    // The opaque child is below the lift cache. Its parent still has to
    // be checked even if higher forks reproduce the authenticated root.
    rows.leaves
        .get_mut(&Identity::from_bytes(near))
        .unwrap()
        .head[0] ^= 1;
    assert!(rows.load(&tree, &ids).is_err());

    let mut damaged = raw[4].clone();
    *damaged.last_mut().unwrap() ^= 1;
    let mut batch = [Event::parse(&raw[1]).unwrap(); 8];
    batch[4] = Event::parse(&damaged).unwrap();
    assert!(matches!(
        verify_events(&batch),
        Err(crate::certificate::Error::InvalidEvent)
    ));
}
