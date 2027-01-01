use super::*;
use crate::{
    Event,
    directory::{Value, group_targets, verify_group},
};
use proptest::prelude::*;

mod paths;

#[path = "../../../../test-support/proptest.rs"]
mod config;

fn id(n: u64) -> Identity {
    Identity::from_bytes(Sha512::digest(&n.to_be_bytes()))
}

// Reconstruct from the current leaves only. Determine all three ranks by
// sorting positions, independently of the incremental rank updates.
fn rebuild(tree: &Directory) -> Summary {
    let mut layer: Vec<_> = tree
        .leaves
        .values()
        .map(|leaf| (leaf.id, leaf.summary()))
        .collect();
    for d in (0..BITS).rev() {
        let mut next = Vec::new();
        let mut i = 0;
        while i < layer.len() {
            let prefix = Prefix::new(layer[i].0, d).unwrap();
            let mut children = [Summary::empty(d + 1); 2];
            while i < layer.len() && prefix.contains(layer[i].0) {
                let (key, summary) = layer[i];
                children[usize::from(bit(key, d))] = summary;
                i += 1;
            }
            let mut node = Summary::node(d, children);
            let mut splits = std::iter::once(0)
                .chain(tree.population.splits.iter().copied())
                .chain([tree.size]);
            if let Some(lower) = splits.nth(usize::from(d))
                && let Some(upper) = splits.next()
                && lower < node.modified
                && node.modified <= upper
            {
                let mut positions = tree
                    .leaves
                    .values()
                    .filter(|l| prefix.contains(l.id) && l.modified > lower)
                    .map(|l| l.modified)
                    .collect::<Vec<_>>();
                positions.sort_unstable_by(|a, b| b.cmp(a));
                positions.resize(3, 0);
                assert_eq!(positions[0], node.modified);
                assert_eq!(tree.ranks[&prefix].as_slice(), positions);
                node = node.ranked([positions[1], positions[2]]);
            } else {
                assert!(!tree.ranks.contains_key(&prefix));
            }
            next.push((prefix.key, node));
        }
        layer = next;
    }
    layer.first().map_or(Summary::genesis(), |e| e.1)
}

// Synthetic history-only leaf updates let the map tests exercise splits
// and arbitrary shared paths without generating thousands of key pairs.
fn update(tree: &mut Directory, key: Identity) {
    let mut leaf = tree.leaf(key).unwrap();
    let old = leaf.modified;
    tree.size += 1;
    leaf.modified = tree.size;
    leaf.head = Sha512::digest(&tree.size.to_be_bytes());
    tree.install(leaf, old);
}

fn verify_buckets(tree: &Directory) {
    let group = Prefix::new(id(0), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let buckets = verify_group(tree.size, tree.root, &tree.population, group, &proof).unwrap();
    assert_eq!(buckets.len(), 1 << tree.population.depth());
    for bucket in buckets {
        let mut ordered = tree
            .leaves
            .values()
            .filter(|l| bucket.prefix().contains(l.id))
            .collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|l| std::cmp::Reverse(l.modified));
        let mut openings = bucket.openings();
        for leaf in ordered {
            assert_eq!(openings.newest_remaining(), leaf.modified);
            assert_eq!(tree.next_opening(&mut openings).unwrap().unwrap().0, *leaf);
        }
        assert_eq!(openings.newest_remaining(), 0);
    }
}

fn owner_events() -> [Vec<u8>; 3] {
    let data = include_str!("../../../../vectors/key-events.txt");
    let raw = |name: &str| {
        let hex = data
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name} = ")))
            .unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>()
    };
    ["rotate", "initial", "revoke"].map(raw)
}

#[test]
fn splits_during_witness_updates() {
    let mut tree = Directory::default();
    for i in 0..799 {
        update(&mut tree, id(i));
    }
    let events = owner_events();
    let owner = Event::parse(&events[0]).unwrap().identity();
    let proof = tree.witness_proof(&[owner]).unwrap();
    let mut witness = Directory::open(
        tree.size,
        tree.root,
        tree.population.clone(),
        &[owner],
        &proof,
    )
    .unwrap();
    for (i, bytes) in events.iter().enumerate() {
        let event = Event::parse(bytes).unwrap().verify().unwrap();
        tree.append(&event).unwrap();
        witness.append(&event).unwrap();
        assert_eq!(tree.population.splits(), [800]);
        assert_eq!(tree.population.count(), 800);
        assert_eq!(tree.root, witness.root);
        assert_eq!(tree.population, witness.population);
        assert_eq!(tree.root, rebuild(&tree));
        if i == 0 {
            assert_eq!(tree.leaf(owner).unwrap().value, Value::Absent);
            assert_eq!(tree.summary(Prefix::new(owner, 0).unwrap()), tree.root);
            verify_buckets(&tree);
        }
    }
    for i in 800..1600 {
        update(&mut tree, id(i));
    }
    assert_eq!(tree.population.splits(), [800, 1602]);
    let mut ids = [id(0), id(70), id(1800)];
    ids.sort();
    let proof = tree.witness_proof(&ids).unwrap();
    let mut partial =
        Directory::open(tree.size, tree.root, tree.population.clone(), &ids, &proof).unwrap();
    for key in ids {
        update(&mut partial, key);
        update(&mut tree, key);
        assert_eq!(tree.root, partial.root);
    }
    assert_eq!(tree.root, rebuild(&tree));
    verify_buckets(&tree);
    assert!(tree.forks.len() < tree.leaves.len());
}

#[test]
fn historical_and_current_ranks_in_postorder() {
    let mut tree = Directory::default();
    for i in 0..1597 {
        update(&mut tree, id(i));
    }
    let key = |byte| Identity::from_bytes([byte; 64]);
    // The last three positions at depth one belong to 00, 01 and 00.
    // Leave their parent untouched after the split and alternate 10 and 11.
    for byte in [0x00, 0x40, 0x20, 0x80, 0xc0, 0x90, 0xd0, 0xa0, 0xe0] {
        update(&mut tree, key(byte));
    }
    assert_eq!(tree.population.splits(), [800, 1600]);
    assert_eq!(tree.root, rebuild(&tree));

    let group = Prefix::new(key(0), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let verify = |wire: &[u8]| verify_group(tree.size, tree.root, &tree.population, group, wire);
    let buckets = verify(&proof).unwrap();
    assert_eq!(buckets[0].positions(), [1600, 0, 0]);
    assert_eq!(buckets[1].positions(), [1599, 0, 0]);
    assert_eq!(buckets[2].positions(), [1605, 1603, 1601]);
    assert_eq!(buckets[3].positions(), [1606, 1604, 1602]);
    let mut openings = buckets[0].openings();
    let (leaf, _) = tree.next_opening(&mut openings).unwrap().unwrap();
    assert_eq!(leaf.id, key(0x20));
    assert_eq!(openings.newest_remaining(), 1598);
    let mut reordered = proof.clone();
    reordered[..2 * 72].rotate_left(72);
    assert!(verify(&reordered).is_err());

    let ids = [key(0x20), key(0xa0), key(0xe0)];
    let witness = tree.witness_proof(&ids).unwrap();
    let open =
        |wire: &[u8]| Directory::open(tree.size, tree.root, tree.population.clone(), &ids, wire);
    let pairs = [1599u64, 1598, 1603, 1601, 1604, 1602].map(u64::to_be_bytes);
    assert_eq!(&proof[4 * 72..], pairs.as_flattened());
    assert!(witness.ends_with(pairs.as_flattened()));
    // Swapping the two current pairs preserves both local ordering bounds.
    for offset in [0, 16] {
        let swapped = |wire: &[u8]| {
            let mut bad = wire.to_vec();
            let start = bad.len() - pairs.as_flattened().len() + offset;
            bad[start..start + 32].rotate_left(16);
            bad
        };
        assert!(verify(&swapped(&proof)).is_err());
        assert!(open(&swapped(&witness)).is_err());
    }

    let mut partial = open(&witness).unwrap();
    for changed in [ids[1], ids[0]] {
        update(&mut partial, changed);
        update(&mut tree, changed);
        assert_eq!(partial.root, tree.root);
        assert_eq!(partial.ranks, tree.ranks);
    }
    assert_eq!(tree.ranks[&buckets[0].prefix()], [1608, 0, 0]);
}

#[test]
fn population_limits_and_group_shapes() {
    assert_eq!(Population::depth_for(u64::MAX), MAX_PREFIX_BITS);
    assert!(Population::new(800, vec![799], 800).is_err());
    assert!(Population::new(800, vec![801], 800).is_err());
    assert!(Population::new(1600, vec![1600, 1600], 1600).is_err());
    assert!(Population::new(1600, vec![800], 1600).is_err());
    assert!(Prefix::new(id(0), 513).is_err());
    for b in [0u16, 1, 5, 6, 14, 18, 55] {
        let splits = (0..b).map(|d| 800u64 << d).collect::<Vec<_>>();
        let count = splits.last().copied().unwrap_or(0);
        let population = Population::new(count, splits, count).unwrap();
        let group = Prefix::new(id(0), b.saturating_sub(5)).unwrap();
        let mut tree = Directory {
            size: count,
            population,
            ..Directory::default()
        };
        // A synthetic subtree with only one modification since the split.
        update(&mut tree, id(0));
        let data = tree.group_proof(group).unwrap();
        let q = 1usize << b.min(5);
        assert_eq!(
            data.len(),
            q * 72 + usize::from(group.depth).div_ceil(8) + 16
        );
        let check = |wire: &[u8]| verify_group(tree.size, tree.root, &tree.population, group, wire);
        let buckets = check(&data).unwrap();
        assert_eq!(buckets.len(), q);
        assert_eq!(
            buckets.iter().filter(|b| b.summary().modified > 0).count(),
            1
        );
        if !group.depth.is_multiple_of(8) {
            let mut bad = data.clone();
            bad[q * 72 + usize::from(group.depth) / 8] |= 1;
            assert!(matches!(check(&bad), Err(Error::Malformed)));
        }
    }
}

#[test]
fn maximum_group_proof() {
    let splits: Vec<_> = (0..55).map(|d| 800u64 << d).collect();
    let size = splits[54];
    let mut tree = Directory {
        size,
        population: Population::new(size, splits, size).unwrap(),
        ..Directory::default()
    };
    // Fill all 50 sibling slots on the path to the leftmost group and
    // modify each of its 32 buckets after the last split to require a pair.
    let mut group = Prefix::new(id(0), 0).unwrap();
    for _ in 0..50 {
        update(&mut tree, group.child(true).key());
        group = group.child(false);
    }
    for target in group_targets(group, 55).unwrap() {
        update(&mut tree, target);
    }
    let mut proof = tree.group_proof(group).unwrap();
    assert_eq!(proof.len(), 6_423);
    assert_eq!(&proof[32 * 72..][..7], &[255, 255, 255, 255, 255, 255, 192]);
    let check = |wire: &[u8]| verify_group(tree.size, tree.root, &tree.population, group, wire);
    let buckets = check(&proof).unwrap();
    assert_eq!(buckets.len(), 32);
    for (bucket, position) in buckets.iter().zip(size + 51..) {
        assert_eq!(bucket.positions(), [position, 0, 0]);
    }
    assert!(check(&proof[..proof.len() - 1]).is_err());
    proof.push(0);
    assert!(matches!(check(&proof), Err(Error::Malformed)));
}

#[test]
fn deepest_possible_fork_and_explicit_empty() {
    let mut tree = Directory::default();
    let left = Identity::from_bytes([0; 64]);
    let mut right = [0; 64];
    right[63] = 1;
    let right = Identity::from_bytes(right);
    let mut bad = tree.witness_proof(&[left]).unwrap();
    bad[8] = 0x80;
    Summary::empty(BITS).encode(&mut bad);
    assert!(matches!(
        Directory::open(0, tree.root, tree.population.clone(), &[left], &bad),
        Err(Error::Malformed)
    ));
    for key in [left, right, left] {
        update(&mut tree, key);
    }
    let group = Prefix::new(left, 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let mut state =
        verify_group(tree.size, tree.root, &tree.population, group, &proof).unwrap()[0].openings();
    tree.next_opening(&mut state).unwrap().unwrap();
    let (last, proof) = tree.next_opening(&mut state).unwrap().unwrap();
    assert!(proof.is_empty());
    assert_eq!(last.id, right);
}

proptest! {
    #![proptest_config(config::proptest_config(12, file!()))]
    #[test]
    fn reconstruct_every_step(ops in prop::collection::vec(0..8u64, 1..12)) {
        let mut tree = Directory::default();
        for i in ops {
            update(&mut tree, id(i));
            prop_assert_eq!(tree.root, rebuild(&tree));
            let mut uncached = tree.clone();
            uncached.lifted.clear();
            let mut targets = [id(i), id(8)];
            targets.sort_unstable();
            prop_assert_eq!(tree.witness_proof(&targets), uncached.witness_proof(&targets));
        }
        verify_buckets(&tree);
    }
}

#[test]
fn authenticated_owner_position_precedes_rank_failure() {
    let mut tree = Directory::default();
    update(&mut tree, id(1));
    update(&mut tree, id(2));
    let group = Prefix::new(id(1), 0).unwrap();
    let mut proof = tree.group_proof(group).unwrap();
    let bucket = verify_group(2, tree.root, &tree.population, group, &proof).unwrap()[0];
    let (mut leaf, wire) = tree.next_opening(&mut bucket.openings()).unwrap().unwrap();

    // A valid commitment to an inconsistent schedule. The second position
    // cannot be zero because the first opening reveals another identity.
    proof[72..].fill(0);
    let root = Summary::decode(&mut proof.as_slice())
        .unwrap()
        .ranked([0, 0]);
    let bucket = verify_group(2, root, &tree.population, group, &proof).unwrap()[0];
    for expected in [true, false] {
        let mut authenticated = false;
        let result = bucket
            .openings()
            .verify_with(&leaf, &mut wire.as_slice(), || authenticated = true);
        assert_eq!(result, Err(Error::InvalidProof));
        assert_eq!(authenticated, expected);
        leaf.head[0] ^= 1;
    }
}
