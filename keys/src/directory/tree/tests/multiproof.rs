use super::*;

// Predict the traversal from complete leaf sets. Do not consult the fork
// index, stored ranks, proof tags or production sizing helpers.
pub(super) fn check(tree: &Directory, ids: &[Identity]) -> Directory {
    let prior: usize = ids
        .iter()
        .map(|key| match tree.leaves.get(key).map(|leaf| &leaf.value) {
            None => 8,
            Some(Value::Absent) => 73,
            Some(Value::Active {
                ek_hash: Some(_), ..
            }) => 217,
            Some(Value::Active { .. } | Value::Revoked { .. }) => 153,
        })
        .sum();
    let (mut branches, mut opaque, mut displaced, mut ranks) = (0, 0, 0, 0);
    let mut pending = vec![Prefix::new(ids[0], 0).unwrap()];
    while let Some(path) = pending.pop() {
        let leaves: Vec<_> = tree
            .leaves
            .values()
            .filter(|l| path.contains(l.id))
            .collect();
        let Some(maximum) = leaves.iter().map(|l| l.modified).max() else {
            continue;
        };
        if !ids.iter().any(|&key| path.contains(key)) {
            opaque += 1;
            continue;
        }
        let ranked_at = tree
            .population
            .splits()
            .iter()
            .filter(|&&s| s < maximum)
            .count();
        let depth = usize::from(path.depth);
        if leaves.len() == 1 && depth > ranked_at {
            displaced += usize::from(!ids.contains(&leaves[0].id));
            continue;
        }
        branches += 1;
        ranks += usize::from(depth == ranked_at);
        pending.extend([path.child(false), path.child(true)]);
    }

    let wire = tree.witness_proof(ids).unwrap();
    let tags = 2 * branches + 1;
    assert_eq!(
        wire.len(),
        prior + tags + 72 * opaque + 136 * displaced + 16 * ranks
    );
    assert!(wire.len() <= 38_122 * ids.len());
    let opened =
        Directory::open(tree.size, tree.root, tree.population.clone(), ids, &wire).unwrap();
    // A displaced owner contributes a terminal, never an updatable leaf.
    assert_eq!(opened.leaves.len(), ids.len());
    for &key in ids {
        assert_eq!(opened.leaf(key), tree.leaf(key));
    }
    opened
}

#[test]
fn every_two_bit_occupancy_and_target_set() {
    let subset = |mask: u8| {
        (0..4)
            .filter(move |i| mask & (1 << i) != 0)
            .map(|i| Identity::from_bytes([i << 6; 64]))
    };
    for mask in 0..16 {
        let mut tree = Directory::default();
        for key in subset(mask) {
            let mut leaf = Leaf::empty(key);
            let index = tree.size;
            tree.size += 1;
            leaf.modified = tree.size;
            leaf.head = Sha512::digest(&tree.size.to_be_bytes());
            leaf.value = match key.as_bytes()[0] >> 6 {
                0 => Value::Absent,
                1 => Value::Revoked {
                    index,
                    count: 1,
                    hash: [1; 64],
                },
                kind => Value::Active {
                    index,
                    seq: 0,
                    hash: [2; 64],
                    ek_hash: (kind == 3).then_some([3; 64]),
                },
            };
            tree.install(leaf);
        }
        assert_eq!(tree.root, rebuild(&tree));
        for targets in 1..16 {
            check(&tree, &subset(targets).collect::<Vec<_>>());
        }
    }
}

#[test]
fn one_terminal_covers_several_targets() {
    let keys = [0, 1, 2].map(|last| {
        let mut key = [0; 64];
        key[63] = last;
        Identity::from_bytes(key)
    });
    // DISPLACED when all targets are absent, MATCH when the owner is included.
    for targets in [&keys[1..], &keys[..]] {
        let mut tree = Directory::default();
        update(&mut tree, keys[0]);
        let mut opened = check(&tree, targets);
        for &key in targets {
            update(&mut tree, key);
            update(&mut opened, key);
            assert_eq!(opened.root, tree.root);
        }
    }
}

proptest! {
    #![proptest_config(config::proptest_config(16, file!()))]
    #[test]
    fn witness_size_with_shared_paths(
        owners in prop::collection::vec(0..48u64, 8..64),
        targets in prop::collection::vec(0..56u64, 1..33),
    ) {
        let mut tree = Directory::default();
        for n in owners {
            update(&mut tree, id(n));
        }
        prop_assert_eq!(tree.root, rebuild(&tree));
        let mut ids: Vec<_> = targets.into_iter().map(id).collect();
        ids.sort_unstable();
        ids.dedup();
        check(&tree, &ids);
    }
}
