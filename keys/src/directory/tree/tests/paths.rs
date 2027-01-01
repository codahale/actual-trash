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

    fn check_proofs(&mut self, tree: &Directory, ids: &[Identity]) {
        let expected = Rows::from_tree(tree);
        assert_eq!(self.first, expected.first);
        assert_eq!(self.leaves, expected.leaves);
        assert_eq!(self.forks, expected.forks);
        // Older snapshots may still reference superseded rank rows.
        for (position, pair) in expected.ranks {
            assert_eq!(self.ranks[&position], pair);
        }
        let restored = self.load(tree, ids).unwrap();
        assert_eq!(
            restored.witness_proof(ids).unwrap(),
            tree.witness_proof(ids).unwrap()
        );
        let targets = group_targets(root_path(), tree.population.depth()).unwrap();
        let group = self
            .load(tree, &targets)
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
                let path = self.load(tree, &[id]).unwrap();
                assert_eq!(
                    path.next_opening(&mut state).unwrap(),
                    tree.next_opening(&mut reference).unwrap()
                );
                assert_eq!(state.newest_remaining(), reference.newest_remaining());
            }
        }
    }

    fn check_batch(
        &mut self,
        tree: &mut Directory,
        ids: &[Identity],
        events: &[Event<'_>],
    ) -> usize {
        let verified = crate::certificate::verify_events(events).unwrap();
        let mut view = self.load(tree, ids).unwrap();
        let proof = view.witness_proof(ids).unwrap();
        assert_eq!(proof, tree.witness_proof(ids).unwrap());
        let mut witness =
            Directory::open(tree.size, tree.root, tree.population.clone(), ids, &proof).unwrap();

        let mut history = Vec::new();
        for event in events {
            if tree.append(&event.verify().unwrap()).unwrap() != Effect::RepeatedRevoke {
                history.push(tree.leaf(event.identity()).unwrap());
            }
        }
        assert_eq!(view.append_batch(&verified).unwrap(), history);
        assert_eq!(witness.append_batch(&verified).unwrap(), history);
        assert_eq!(tree.root, rebuild(tree));
        assert_eq!(view.root(), tree.root);
        assert_eq!(witness.root(), tree.root);
        assert_eq!(view.size(), tree.size);
        assert_eq!(witness.size(), tree.size);
        assert_eq!(view.population(), &tree.population);
        assert_eq!(witness.population(), &tree.population);
        for &key in ids {
            assert_eq!(view.leaf(key), tree.leaf(key));
            assert_eq!(witness.leaf(key), tree.leaf(key));
        }
        if history.is_empty() {
            assert_eq!(view.changed_leaves().count(), 0);
            assert_eq!(view.changed_forks().count(), 0);
            assert_eq!(view.changed_ranks().count(), 0);
        }
        assert_eq!(
            view.witness_proof(ids).unwrap(),
            tree.witness_proof(ids).unwrap()
        );
        self.persist(&view);
        self.check_proofs(tree, ids);
        history.len()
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
            let mut ids = [owner, id(0), id(4), id(2000)];
            ids.sort();
            rows.check_proofs(&tree, &ids);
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
fn expand_a_singleton_at_the_first_differing_bit() {
    let events = owner_events();
    let batch = [1, 2, 2].map(|i| Event::parse(&events[i]).unwrap());
    let owner = batch[0].identity();
    let neighbor = |depth: u16| {
        let mut bytes = *owner.as_bytes();
        bytes[usize::from(depth / 8)] ^= 0x80 >> (depth % 8);
        Identity::from_bytes(bytes)
    };
    let opposite = neighbor(0);
    for depth in [0, 55, 56, 128, 256, BITS - 1] {
        let mut tree = Directory::default();
        if depth != 0 {
            update(&mut tree, opposite);
        }
        update(&mut tree, neighbor(depth));
        let mut batched = tree.clone();
        Rows::from_tree(&tree).check_batch(&mut batched, &[owner], &batch);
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
        for event in batch {
            let event = event.verify().unwrap();
            let effect = tree.append(&event).unwrap();
            assert_eq!(view.append(&event).unwrap(), effect);
            assert_eq!(partial.append(&event).unwrap(), effect);
            assert_eq!(tree.root, rebuild(&tree));
            assert_eq!(view.root(), tree.root);
            assert_eq!(partial.root(), tree.root);
            assert_eq!(tree.witness_proof(&[owner]), view.witness_proof(&[owner]));
        }
        assert_eq!(tree.root, batched.root);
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
fn batches_ending_at_and_just_after_a_split() {
    let raw = owner_events();
    let batch = [0, 1].map(|i| Event::parse(&raw[i]).unwrap());
    let owner = batch[0].identity();
    for split in [800, 1600] {
        let mut tree = Directory::default();
        for n in 0..split - 1 {
            update(&mut tree, id(n));
        }
        for count in [1, 2] {
            let mut after = tree.clone();
            Rows::from_tree(&tree).check_batch(&mut after, &[owner], &batch[..count]);
            assert_eq!(after.population.splits().last(), Some(&split));
            assert_eq!(after.size, split - 1 + count as u64);
        }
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

fn publication(seed: u8) -> Vec<u8> {
    use verified_garbage::mldsa87::SigningKey87;

    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let request = crate::SigningRequest::publish(key.verifying_key(), None, None).unwrap();
    let signature = key
        .sign_deterministic(request.message(), request.context())
        .unwrap();
    request.finish(&signature).unwrap()
}

#[test]
fn batch_matches_sequential_replay_with_splits_and_repeated_owners() {
    use crate::certificate::verify_events;

    let mut raw: Vec<_> = (0..12).map(publication).collect();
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
    let mut empty = Rows::default();
    assert_eq!(empty.check_batch(&mut tree, &ids, &[]), 0);
    for i in 0..798 {
        update(&mut tree, id(i));
    }
    // One target shares 511 bits with a displaced singleton.
    let mut near = *events[0].identity().as_bytes();
    near[63] ^= 1;
    update(&mut tree, Identity::from_bytes(near));

    let mut rows = Rows::from_tree(&tree);
    let mut partial = rows.load(&tree, &ids[1..]).unwrap();
    assert_eq!(partial.append_batch(&verified), Err(Error::InvalidProof));
    assert_eq!(partial.size(), tree.size());
    assert_eq!(partial.root(), tree.root());

    assert_eq!(rows.check_batch(&mut tree, &ids, &events), raw.len() - 1);
    assert_eq!(tree.population.splits(), [800]);
    // Check the deepest fork even when higher forks match the root.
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

#[test]
fn batch_preserves_then_replaces_a_historical_rank() {
    let signed = owner_events();
    let [rotate, initial, revoke] = signed.each_ref().map(|raw| Event::parse(raw).unwrap());
    let half = Prefix::new(initial.identity(), 1).unwrap();
    let raw: Vec<_> = (20..32).map(publication).collect();
    let (same, other): (Vec<_>, Vec<_>) = raw
        .iter()
        .map(|r| Event::parse(r).unwrap())
        .partition(|e| half.contains(e.identity()));
    let mut ids = [initial, same[0], same[1], other[0]].map(|e| e.identity());
    ids.sort();

    let mut tree = Directory::default();
    for n in 0..1593 {
        update(&mut tree, id(n));
    }
    for depth in [56, 128, 256, 511] {
        let mut key = *same[0].identity().as_bytes();
        key[depth / 8] ^= 0x80 >> (depth % 8);
        update(&mut tree, Identity::from_bytes(key));
    }
    tree.append(&initial.verify().unwrap()).unwrap();
    let mut rows = Rows::from_tree(&tree);

    // A repeated revocation consumes a log position before the split.
    // The last update touches only the opposite half.
    let first = [rotate, revoke, revoke, same[0], same[1], other[0]];
    assert_eq!(rows.check_batch(&mut tree, &ids, &first), 5);
    assert_eq!(tree.population.splits(), [800, 1603]);
    assert_eq!(tree.ranks[&half], [1603, 1602, 1600]);

    let second = [same[0], initial, other[0], same[1], same[0]];
    assert_eq!(rows.check_batch(&mut tree, &ids, &second), second.len());
    assert!(!tree.ranks.contains_key(&half));

    let before = tree.root;
    assert_eq!(rows.check_batch(&mut tree, &ids, &[revoke, revoke]), 0);
    assert_eq!(tree.root, before);
}
