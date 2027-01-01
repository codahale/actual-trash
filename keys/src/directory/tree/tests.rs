use super::*;
use crate::{
    Event,
    directory::{Value, group_proof_limit, group_targets, verify_group},
};
use proptest::prelude::*;

mod multiproof;
mod paths;

#[path = "../../../../test-support/proptest.rs"]
mod config;
#[expect(dead_code, reason = "tree tests need only the shared fixture reader")]
#[path = "../../../../test-support/vector.rs"]
mod vector;

fn id(n: u64) -> Identity {
    Identity::from_bytes(Sha512::digest(&n.to_be_bytes()))
}

// Reconstruct from the current leaves only. Determine all three ranks by
// sorting positions, independently of the incremental rank updates.
fn rebuild(tree: &Directory) -> Summary {
    let mut layer: Vec<_> = tree
        .leaves
        .values()
        .map(|leaf| (leaf.id, leaf.summary().singleton(leaf.id), true))
        .collect();
    for d in (0..BITS).rev() {
        let mut next = Vec::new();
        let mut i = 0;
        while i < layer.len() {
            let prefix = Prefix::new(layer[i].0, d).unwrap();
            let mut children = [Summary::empty(d + 1); 2];
            let first = i;
            while i < layer.len() && prefix.contains(layer[i].0) {
                let (key, summary, _) = layer[i];
                children[usize::from(bit(key, d))] = summary;
                i += 1;
            }
            // An unranked singleton passes through. Above a rank, even a
            // chain of one-child nodes must be hashed all the way up.
            let single = i == first + 1 && layer[first].2;
            let mut splits = std::iter::once(0)
                .chain(tree.population.splits.iter().copied())
                .chain([tree.size]);
            let maximum = children[0].modified.max(children[1].modified);
            if let Some(lower) = splits.nth(usize::from(d))
                && let Some(upper) = splits.next()
                && lower < maximum
                && maximum <= upper
            {
                let mut positions = tree
                    .leaves
                    .values()
                    .filter(|l| prefix.contains(l.id) && l.modified > lower)
                    .map(|l| l.modified)
                    .collect::<Vec<_>>();
                positions.sort_unstable_by(|a, b| b.cmp(a));
                positions.resize(3, 0);
                assert_eq!(positions[0], maximum);
                assert_eq!(tree.ranks[&prefix].as_slice(), positions);
                let node = Summary::node(d, children).ranked([positions[1], positions[2]]);
                next.push((prefix.key, node, false));
            } else {
                assert!(!tree.ranks.contains_key(&prefix));
                let node = if single {
                    layer[first].1
                } else {
                    Summary::node(d, children)
                };
                next.push((prefix.key, node, single));
            }
        }
        layer = next;
    }
    layer.first().map_or(Summary::genesis(), |e| e.1)
}

// Synthetic history-only leaf updates let the map tests exercise splits
// and arbitrary shared paths without generating thousands of key pairs.
fn update(tree: &mut Directory, key: Identity) {
    let mut leaf = tree.leaf(key).unwrap();
    tree.size += 1;
    leaf.modified = tree.size;
    leaf.head = Sha512::digest(&tree.size.to_be_bytes());
    tree.install(leaf);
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
    let data = vector::Vector(include_str!("../../../../vectors/key-events.txt"));
    ["rotate", "initial", "revoke"].map(|name| data.bytes_vec(name))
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
    // Root and left BRANCH tags precede the first two bucket summaries.
    reordered[2..2 + 2 * 72].rotate_left(72);
    assert!(verify(&reordered).is_err());

    let ids = [key(0x20), key(0xa0), key(0xe0)];
    multiproof::check(&tree, &ids);
    let witness = tree.witness_proof(&ids).unwrap();
    let open =
        |wire: &[u8]| Directory::open(tree.size, tree.root, tree.population.clone(), &ids, wire);
    // Each pair immediately follows its own subtree in either traversal.
    let pairs =
        [[1599u64, 1598], [1603, 1601], [1604, 1602]].map(|pair| pair.map(u64::to_be_bytes));
    let offsets = |wire: &[u8]| {
        pairs.each_ref().map(|pair| {
            wire.windows(16)
                .position(|w| w == pair.as_flattened())
                .unwrap()
        })
    };
    assert_eq!(offsets(&proof), [146, 235, 323]);
    assert!(offsets(&witness).is_sorted());
    // Swapping the two current pairs preserves both local ordering bounds.
    for i in 0..2 {
        let swapped = |wire: &[u8]| {
            let starts = offsets(wire);
            let mut bad = wire.to_vec();
            for j in 0..16 {
                bad.swap(starts[i] + j, starts[i + 1] + j);
            }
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

// The split positions are real thresholds. Only the paths under test
// need materializing, even for a population requiring 55 prefix bits.
fn at_depth(b: u16) -> Directory {
    let splits: Vec<_> = (0..b).map(|d| 800u64 << d).collect();
    let size = splits.last().copied().unwrap_or(0);
    Directory {
        size,
        population: Population::new(size, splits, size).unwrap(),
        ..Directory::default()
    }
}

#[test]
fn population_limits_and_group_shapes() {
    assert_eq!(Population::depth_for(u64::MAX), MAX_PREFIX_BITS);
    assert!(Population::new(800, vec![799], 800).is_err());
    assert!(Population::new(800, vec![801], 800).is_err());
    assert!(Population::new(1600, vec![1600, 1600], 1600).is_err());
    assert!(Population::new(1600, vec![800], 1600).is_err());
    assert!(Prefix::new(id(0), 513).is_err());
    assert!(group_proof_limit(56).is_err());
    for b in [0u16, 1, 5, 6, 14, 18, 55] {
        let group = Prefix::new(id(0), b.saturating_sub(5)).unwrap();
        let mut tree = at_depth(b);
        update(&mut tree, id(0));
        let data = tree.group_proof(group).unwrap();
        // Each level before the last contributes a branch and an empty
        // sibling. The last branch reaches two untagged bucket summaries.
        let expected = if b == 0 {
            88
        } else {
            2 * usize::from(b - 1) + 1 + 2 * 72 + 16
        };
        assert_eq!(data.len(), expected);
        let check = |wire: &[u8]| verify_group(tree.size, tree.root, &tree.population, group, wire);
        let buckets = check(&data).unwrap();
        assert_eq!(buckets.len(), 1usize << b.min(5));
        assert_eq!(
            buckets.iter().filter(|b| b.summary().modified > 0).count(),
            1
        );
        if b > 0 {
            let mut bad = data.clone();
            bad[0] = 5;
            assert!(matches!(check(&bad), Err(Error::Malformed)));
        }
        if b > 5 {
            let opposite = Prefix::new(id(0), 0).unwrap().child(!bit(id(0), 0));
            let empty = Prefix::new(opposite.key(), b - 5).unwrap();
            let proof = tree.group_proof(empty).unwrap();
            assert_eq!(proof.len(), 1 + 1 + 73);
            let buckets =
                verify_group(tree.size, tree.root, &tree.population, empty, &proof).unwrap();
            assert_eq!(buckets.len(), 32);
            assert!(
                buckets
                    .iter()
                    .all(|bucket| bucket.summary() == Summary::empty(b))
            );
        }
    }
}

#[test]
fn maximum_group_proof() {
    for (b, maximum) in [
        (0u16, 88),
        (1, 177),
        (5, 2847),
        (6, 2921),
        (14, 3513),
        (18, 3809),
        (55, 6547),
    ] {
        let mut tree = at_depth(b);
        // Populate every sibling above the group, then rank every bucket.
        let mut group = Prefix::new(id(0), 0).unwrap();
        for _ in 0..b.saturating_sub(5) {
            update(&mut tree, group.child(true).key());
            group = group.child(false);
        }
        let first = tree.size + 1;
        let targets = group_targets(group, b).unwrap();
        for &target in &targets {
            update(&mut tree, target);
        }
        let root = rebuild(&tree);
        assert_eq!(tree.root, root);
        let mut proof = tree.group_proof(group).unwrap();
        let branches = usize::from(group.depth) + targets.len() - 1;
        let siblings = usize::from(group.depth);
        assert_eq!(proof.len(), branches + 73 * siblings + 88 * targets.len());
        assert_eq!(proof.len(), maximum);
        assert_eq!(group_proof_limit(b).unwrap(), maximum);
        let check = |wire: &[u8]| verify_group(tree.size, root, &tree.population, group, wire);
        let buckets = check(&proof).unwrap();
        assert_eq!(buckets.len(), targets.len());
        for (bucket, position) in buckets.iter().zip(first..) {
            assert_eq!(bucket.positions(), [position, 0, 0]);
        }
        assert!(check(&proof[..proof.len() - 1]).is_err());
        proof.push(0);
        assert!(matches!(check(&proof), Err(Error::Malformed)));
    }
}

#[test]
fn singleton_above_group_and_bucket_cuts() {
    let owner = Identity::from_bytes([0; 64]);
    // Leave one old owner in the left half through two real splits.
    let mut tree = Directory::default();
    update(&mut tree, owner);
    for key in (0..).map(id).filter(|&key| bit(key, 0)).take(1599) {
        update(&mut tree, key);
    }
    assert_eq!(tree.population.depth(), 2);
    assert_eq!(tree.root, rebuild(&tree));
    verify_buckets(&tree);

    // The same singleton now ends before either 00 or 01. Only 00
    // may project it into one of its buckets.
    let mut later = Directory::default();
    update(&mut later, owner);
    let split = at_depth(7);
    later.size = split.size;
    later.population = split.population;
    update(&mut later, Identity::from_bytes([255; 64]));
    let root = rebuild(&later);
    assert_eq!(root, later.root);
    for byte in [0x00, 0x40] {
        let group = Prefix::new(Identity::from_bytes([byte; 64]), 2).unwrap();
        let proof = later.group_proof(group).unwrap();
        assert_eq!(&proof[..2], &[2, 4]);
        assert_eq!(&proof[2..66], owner.as_bytes());
        let buckets = verify_group(later.size, root, &later.population, group, &proof).unwrap();
        for bucket in buckets {
            let present = bucket.prefix().contains(owner);
            assert_eq!(bucket.summary().modified, u64::from(present));
            let mut state = bucket.openings();
            let next = later.next_opening(&mut state).unwrap();
            assert_eq!(next.map(|(l, _)| l.id), present.then_some(owner));
            assert_eq!(state.newest_remaining(), 0);
        }
    }
}

fn one_bit(depth: usize) -> Identity {
    let mut bytes = [0; 64];
    bytes[depth / 8] = 0x80 >> (depth % 8);
    Identity::from_bytes(bytes)
}

fn root_openings(tree: &Directory, root: Summary) -> crate::directory::Openings {
    let group = Prefix::new(id(0), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    verify_group(tree.size, root, &tree.population, group, &proof).unwrap()[0].openings()
}

#[test]
fn deepest_sibling_wire_encodings() {
    let data = vector::Vector(include_str!("../../../../vectors/directory.txt"));
    let mut tree = Directory::default();
    let mut key = [0; 64];
    for first in [0x20, 0xe0, 0x80] {
        key[0] = first;
        update(&mut tree, Identity::from_bytes(key));
    }
    key[0] = 0xa0;
    let target = Identity::from_bytes(key);
    key[63] = 1;
    update(&mut tree, Identity::from_bytes(key));
    update(&mut tree, target);

    let mut root = Vec::new();
    tree.root.encode(&mut root);
    assert_eq!(root, data.bytes_vec("deep_root"));
    // Both traversals visit siblings at depths 1, 3, 512 and 2. The
    // witness sends the raw leaf at depth 512. The opening binds its ID.
    let witness = tree.witness_proof(&[target]).unwrap();
    assert_eq!(witness, data.bytes_vec("deep_witness"));
    Directory::open(
        tree.size,
        tree.root,
        tree.population.clone(),
        &[target],
        &witness,
    )
    .unwrap();
    let mut state = root_openings(&tree, tree.root);
    let (leaf, proof) = tree.next_opening(&mut state).unwrap().unwrap();
    assert_eq!(leaf.id, target);
    assert_eq!(proof, data.bytes_vec("deep_opening"));
}

#[test]
fn maximum_witness_and_progressive_proofs() {
    let mut tree = Directory::default();
    let target = Identity::from_bytes([0; 64]);
    for d in 0..512 {
        update(&mut tree, one_bit(d));
    }

    // There are 511 branches with opaque siblings, then the final
    // conflicting occupant. The root is the only ranked node.
    let absent = tree.witness_proof(&[target]).unwrap();
    assert_eq!(absent.len(), 8 + 511 * (1 + 73) + 137 + 16);
    assert_eq!(absent.len(), 37_975);
    assert_eq!(&absent[8..8 + 511], &[2; 511]);
    assert_eq!(absent[8 + 511], 4);
    let mut partial = Directory::open(
        tree.size,
        rebuild(&tree),
        tree.population.clone(),
        &[target],
        &absent,
    )
    .unwrap();
    let leaf = Leaf {
        id: target,
        modified: tree.size + 1,
        value: Value::Active {
            index: tree.size,
            seq: 0,
            hash: [1; 64],
            ek_hash: Some([2; 64]),
        },
        head: [3; 64],
    };
    for directory in [&mut tree, &mut partial] {
        directory.size += 1;
        directory.install(leaf);
    }
    let root = rebuild(&tree);
    assert_eq!(tree.root, root);
    assert_eq!(partial.root, root);
    let present = tree.witness_proof(&[target]).unwrap();
    assert_eq!(present.len(), 217 + 512 * (1 + 73) + 1 + 16);
    assert_eq!(present.len(), 38_122);
    assert_eq!(present[217 + 512], 3);
    let restored = Directory::open(
        tree.size,
        root,
        tree.population.clone(),
        &[target],
        &present,
    )
    .unwrap();
    assert_eq!(restored.leaf(target), Ok(leaf));

    let mut server = root_openings(&tree, root);
    let mut client = server.clone();
    let (first, wire) = tree.next_opening(&mut server).unwrap().unwrap();
    assert_eq!(first, leaf);
    assert_eq!(wire.len(), 2 + 64 + 512 * 72);
    assert_eq!(wire.len(), 36_930);
    assert_eq!(&wire[..2], &512u16.to_be_bytes());
    assert_eq!(&wire[2..66], &[255; 64]);
    let check = client.opening_check(target).unwrap();
    for end in (0..66).chain((66..wire.len()).step_by(72)) {
        assert_eq!(check.verify(&leaf, &wire[..end]), Err(Error::Malformed));
    }
    client.verify(&leaf, &mut wire.as_slice()).unwrap();
    for d in (0..512).rev() {
        let (other, proof) = tree.next_opening(&mut server).unwrap().unwrap();
        assert_eq!(other.id, one_bit(d));
        assert_eq!(proof, (d as u16 + 1).to_be_bytes());
        client.verify(&other, &mut proof.as_slice()).unwrap();
    }
    assert_eq!(client.newest_remaining(), 0);
    assert!(tree.next_opening(&mut server).unwrap().is_none());
}

#[test]
fn progressive_bitmap_boundaries() {
    for start in [0u16, 1] {
        for len in [1, 7, 8, 9, 511, 512] {
            let end = start + len;
            if end > BITS {
                continue;
            }
            let mut tree = Directory::default();
            update(&mut tree, one_bit(usize::from(end - 1)));
            update(&mut tree, Identity::from_bytes([0; 64]));
            if start == 1 {
                // Open the opposite half first to leave an unranked start.
                update(&mut tree, one_bit(0));
            }
            let mut server = root_openings(&tree, rebuild(&tree));
            if start == 1 {
                tree.next_opening(&mut server).unwrap().unwrap();
            }
            assert_eq!(server.next_prefix().unwrap().depth, start);
            let mut client = server.clone();
            let (first, mut wire) = tree.next_opening(&mut server).unwrap().unwrap();
            let (last, tail) = tree.next_opening(&mut server).unwrap().unwrap();
            assert_eq!(wire.len(), 2 + usize::from(len).div_ceil(8) + 72);
            assert_eq!(&wire[..2], &end.to_be_bytes());
            assert_eq!(wire[2], 0x80);
            assert_eq!(tail, end.to_be_bytes());
            wire.extend_from_slice(&tail);
            let mut input = wire.as_slice();
            client.verify(&first, &mut input).unwrap();
            assert_eq!(input, tail);
            client.verify(&last, &mut input).unwrap();
            assert!(input.is_empty());
            assert_eq!(client.newest_remaining(), 0);
        }
    }
}

#[test]
fn deepest_possible_fork_and_explicit_empty() {
    let mut tree = Directory::default();
    let left = Identity::from_bytes([0; 64]);
    let mut right = [0; 64];
    right[63] = 1;
    let right = Identity::from_bytes(right);
    let mut bad = vec![0; 8];
    bad.extend([2, 0, 1]);
    Summary::empty(1).encode(&mut bad);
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
    assert_eq!(proof, 512u16.to_be_bytes());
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
            let mut targets = [id(i), id(8)];
            targets.sort_unstable();
            let proof = tree.witness_proof(&targets).unwrap();
            let partial = Directory::open(tree.size,tree.root,tree.population.clone(),&targets,&proof).unwrap();
            for target in targets {
                prop_assert_eq!(partial.leaf(target), tree.leaf(target));
            }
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
