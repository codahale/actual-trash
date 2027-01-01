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

// Resolve each prefix from all current leaves, sorting the entire slice for
// its positions independently of the production merge and path indexes.
fn rebuild(tree: &Directory) -> Summary {
    let leaves: Vec<_> = tree.leaves.values().filter(|l| l.modified > 0).collect();
    let mut work = vec![(0, leaves.as_slice(), false)];
    let mut stack: Vec<Summary> = Vec::new();
    while let Some((depth, slice, joined)) = work.pop() {
        match slice {
            [] => stack.push(Summary::empty(depth)),
            [leaf] => stack.push(leaf.summary().singleton(leaf.id)),
            _ if !joined => {
                let split = slice.partition_point(|leaf| !bit(leaf.id, depth));
                work.push((depth, slice, true));
                work.push((depth + 1, &slice[split..], false));
                work.push((depth + 1, &slice[..split], false));
            }
            _ => {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                let mut positions: Vec<_> = slice.iter().map(|l| l.modified).collect();
                positions.sort_unstable_by(|a, b| b.cmp(a));
                positions.resize(3, 0);
                let mut hash = Sha512::default();
                hash.update(b"actual-trash-v1 hash:dir:node");
                hash.update(&depth.to_be_bytes());
                for child in [left, right] {
                    for position in [child.modified, child.pair[0], child.pair[1]] {
                        hash.update(&position.to_be_bytes());
                    }
                    hash.update(&child.digest);
                }
                stack.push(Summary {
                    modified: positions[0],
                    pair: [positions[1], positions[2]],
                    digest: hash.finalize(),
                });
            }
        }
    }
    assert_eq!(stack.len(), 1);
    stack[0]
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
        let mut expected = [0; 3];
        for (position, leaf) in expected.iter_mut().zip(&ordered) {
            *position = leaf.modified;
        }
        assert_eq!(bucket.positions(), expected);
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
        assert_eq!(tree.population.depth(), 1);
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
    assert_eq!(tree.population.depth(), 2);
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
fn all_bucket_positions_survive_a_split() {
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
    assert_eq!(tree.population.depth(), 2);
    assert_eq!(tree.root, rebuild(&tree));

    let group = Prefix::new(key(0), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let verify = |wire: &[u8]| verify_group(tree.size, tree.root, &tree.population, group, wire);
    let buckets = verify(&proof).unwrap();
    assert_eq!(buckets[0].positions()[..2], [1600, 1598]);
    assert_eq!(buckets[1].positions()[0], 1599);
    verify_buckets(&tree);
    assert_eq!(buckets[2].positions(), [1605, 1603, 1601]);
    assert_eq!(buckets[3].positions(), [1606, 1604, 1602]);
    let mut openings = buckets[0].openings();
    let (leaf, _) = tree.next_opening(&mut openings).unwrap().unwrap();
    assert_eq!(leaf.id, key(0x20));
    assert_eq!(openings.newest_remaining(), 1598);
    let mut reordered = proof.clone();
    // Root and left BRANCH tags precede the first two bucket summaries.
    reordered[2..2 + 2 * 88].rotate_left(88);
    assert!(verify(&reordered).is_err());

    let ids = [key(0x20), key(0xa0), key(0xe0)];
    multiproof::check(&tree, &ids);
    let witness = tree.witness_proof(&ids).unwrap();
    let open =
        |wire: &[u8]| Directory::open(tree.size, tree.root, tree.population.clone(), &ids, wire);
    // Swap the last two buckets' pairs, preserving local order and bounds.
    let mut swapped = proof.clone();
    for j in 0..16 {
        swapped.swap(3 + 2 * 88 + 8 + j, 3 + 3 * 88 + 8 + j);
    }
    assert!(verify(&swapped).is_err());
    // The witness leaves bucket 01 opaque. Its two extra positions are
    // still authenticated by the parent, even below the global top three.
    let mut opaque = vec![1];
    buckets[1].summary().encode(&mut opaque);
    let offset = witness
        .windows(opaque.len())
        .position(|w| w == opaque)
        .unwrap();
    let mut corrupt = witness.clone();
    corrupt[offset + 1 + 23] ^= 1;
    assert!(open(&corrupt).is_err());

    let mut partial = open(&witness).unwrap();
    for changed in [ids[1], ids[0]] {
        update(&mut partial, changed);
        update(&mut tree, changed);
        assert_eq!(partial.root, tree.root);
        assert_eq!(partial.root, rebuild(&tree));
    }
    assert_eq!(tree.summary(buckets[0].prefix()).modified, 1608);
    assert_eq!(
        tree.summary(buckets[0].prefix()).pair,
        buckets[0].summary().pair
    );
}

// Use the actual population thresholds. Only the paths under test
// need materializing, even for a population requiring 55 prefix bits.
fn at_depth(b: u16) -> Directory {
    let size = if b == 0 { 0 } else { 800u64 << (b - 1) };
    Directory {
        size,
        population: Population::new(size, size).unwrap(),
        ..Directory::default()
    }
}

#[test]
fn population_limits_and_group_shapes() {
    assert_eq!(Population::depth_for(u64::MAX), MAX_PREFIX_BITS);
    assert!(Population::new(800, 799).is_err());
    assert_eq!(Population::new(799, 800).unwrap().depth(), 0);
    assert_eq!(Population::new(800, 800).unwrap().depth(), 1);
    assert_eq!(Population::new(1600, 1800).unwrap().depth(), 2);
    assert!(Prefix::new(id(0), 513).is_err());
    assert!(group_proof_limit(56).is_err());
    for b in [0u16, 1, 5, 6, 14, 18, 55] {
        let group = Prefix::new(id(0), b.saturating_sub(5)).unwrap();
        let mut tree = at_depth(b);
        for suffix in 0..3 {
            let mut key = *id(0).as_bytes();
            key[63] ^= suffix;
            update(&mut tree, Identity::from_bytes(key));
        }
        let data = tree.group_proof(group).unwrap();
        // Each level before the last contributes a branch and an empty
        // sibling. The last branch reaches two untagged bucket summaries.
        let expected = if b == 0 {
            88
        } else {
            2 * usize::from(b - 1) + 1 + 2 * 88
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
            assert_eq!(proof.len(), 1 + 1 + 89);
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
        (6, 2937),
        (14, 3657),
        (18, 4017),
        (55, 7347),
    ] {
        let mut tree = at_depth(b);
        // Populate every sibling above the group, then every bucket.
        let mut group = Prefix::new(id(0), 0).unwrap();
        for _ in 0..b.saturating_sub(5) {
            update(&mut tree, group.child(true).key());
            group = group.child(false);
        }
        if b == 1 {
            update(&mut tree, one_bit(1));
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
        assert_eq!(proof.len(), branches + 89 * siblings + 88 * targets.len());
        assert_eq!(proof.len(), maximum);
        assert_eq!(group_proof_limit(b).unwrap(), maximum);
        let check = |wire: &[u8]| verify_group(tree.size, root, &tree.population, group, wire);
        let buckets = check(&proof).unwrap();
        assert_eq!(buckets.len(), targets.len());
        for (bucket, position) in buckets.iter().zip(first..) {
            let second = if b == 1 && position == first {
                first - 1
            } else {
                0
            };
            assert_eq!(bucket.positions(), [position, second, 0]);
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
    update(&mut later, one_bit(0));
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

#[test]
fn summary_positions_fit_the_remaining_fingerprint_bits() {
    let mut tree = Directory::default();
    let id = Identity::from_bytes([0; 64]);
    update(&mut tree, id);
    update(&mut tree, one_bit(511));
    update(&mut tree, one_bit(510));
    for depth in [510, 511, 512] {
        let node = tree.summary(Prefix::new(id, depth).unwrap());
        assert_eq!(node.validate(depth, tree.size), Ok(()));
        if depth < 512 {
            assert_eq!(
                node.validate(depth + 1, tree.size),
                Err(Error::InvalidProof)
            );
        }
    }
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
    // The witness visits depths 1, 3, 512 and 2 and sends the raw leaf at
    // depth 512. The opening visits 512, 3, 2 and 1 and binds the leaf ID.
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
    assert_eq!(proof[2], 0x80);
    assert_eq!(proof[65], 0x07);
    assert!(proof[3..65].iter().all(|&b| b == 0));
}

#[test]
fn maximum_witness_and_progressive_proofs() {
    let mut tree = Directory::default();
    let target = Identity::from_bytes([0; 64]);
    for d in 0..512 {
        update(&mut tree, one_bit(d));
    }

    // There are 511 branches with opaque siblings, then the final
    // conflicting occupant.
    let absent = tree.witness_proof(&[target]).unwrap();
    assert_eq!(absent.len(), 8 + 511 * (1 + 89) + 153);
    assert_eq!(absent.len(), 46_151);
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
    assert_eq!(present.len(), 217 + 512 * (1 + 89) + 1);
    assert_eq!(present.len(), 46_298);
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
    assert_eq!(wire.len(), 2 + 64 + 512 * 88);
    assert_eq!(wire.len(), 45_122);
    assert_eq!(&wire[..2], &512u16.to_be_bytes());
    assert_eq!(&wire[2..66], &[255; 64]);
    let check = client.opening_check(target).unwrap();
    for end in (0..66).chain((66..wire.len()).step_by(88)) {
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
                // Open the opposite half first to leave a deeper start.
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
            assert_eq!(wire.len(), 2 + usize::from(len).div_ceil(8) + 88);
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
fn authenticated_owner_position_precedes_ordering_failure() {
    // The two oldest siblings claim the same position, outside the top
    // three. Authentication succeeds before traversal detects the tie.
    let mut leaf = Leaf::empty(Identity::from_bytes([0; 64]));
    leaf.modified = 5;
    let mut root = leaf.summary().singleton(leaf.id);
    let mut wire = vec![0, 4, 0xf0];
    for (depth, position) in (0..4).rev().zip([4, 3, 1, 1]) {
        let mut other = Leaf::empty(one_bit(depth));
        other.modified = position;
        let sibling = other.summary().singleton(other.id);
        sibling.encode(&mut wire);
        root = Summary::node(depth as u16, [root, sibling]);
    }
    let population = Population::new(5, 5).unwrap();
    let group = Prefix::new(leaf.id, 0).unwrap();
    let mut proof = Vec::new();
    root.encode(&mut proof);
    let bucket = verify_group(5, root, &population, group, &proof).unwrap()[0];
    for expected in [true, false] {
        let mut authenticated = false;
        let result = bucket
            .openings()
            .verify_with(&leaf, &mut wire.as_slice(), || authenticated = true);
        assert_eq!(result, Err(Error::InvalidProof));
        assert_eq!(authenticated, expected);
        leaf.head[0] ^= 1;
    }
    for pair in [[5, 3], [4, 4], [3, 4], [0, 1], [0, 0], [4, 0]] {
        let malformed = Summary { pair, ..root };
        proof.clear();
        malformed.encode(&mut proof);
        assert!(verify_group(5, malformed, &population, group, &proof).is_err());
    }
}
