use super::{
    log::{Log, UniformLog, parent},
    proptest_config,
};
use actual_trash_keys::tlog::{
    Error, EventTile, Frontier, Hash, HashTile, MAX_CONSISTENCY_PROOF, MAX_TILE_ENTRY_SIZE,
    ProofPlan, empty_root, leaf_hash, verify_consistency,
};
use proptest::prelude::*;
use std::sync::LazyLock;

fn root(entries: &[Vec<u8>]) -> Hash {
    match entries {
        [] => empty_root(),
        [raw] => leaf_hash(raw),
        _ => {
            let (left, right) = entries.split_at(entries.len().next_power_of_two() / 2);
            parent(&root(left), &root(right))
        }
    }
}

static UNIFORM: LazyLock<UniformLog> = LazyLock::new(UniformLog::default);

#[test]
fn every_small_prefix() {
    let mut log = Log::default();
    let mut roots = vec![empty_root()];
    for size in 1..=33 {
        log.grow_to(size);
        roots.push(log.frontier.root());
    }
    for new in 0..=33 {
        for old in 0..=new {
            let proof = log.proof(old, new);
            assert_eq!(proof.is_empty(), old == 0 || old == new);
            verify_consistency(old, new, &roots[old as usize], &roots[new as usize], &proof)
                .unwrap();
        }
    }
}

#[test]
fn frontier_limits_and_completed_levels() {
    assert_eq!(
        Frontier::restore(3, &[[0; 64]]),
        Err(Error::InvalidFrontier)
    );
    assert_eq!(
        Frontier::restore(0, &[[0; 64]]),
        Err(Error::InvalidFrontier)
    );
    let mut full = UNIFORM.frontier(u64::MAX);
    let before = full.clone();
    assert_eq!(
        full.append_with(leaf_hash(&[]), |_, _| panic!()),
        Err(Error::TreeFull)
    );
    assert_eq!(full, before);

    let mut frontier = UNIFORM.frontier((1 << 56) - 1);
    let mut levels = Vec::new();
    frontier
        .append_with(leaf_hash(&[]), |tile, hash| {
            levels.push(tile.level());
            assert_eq!(tile.width(), if tile.level() < 7 { 256 } else { 1 });
            assert_eq!(hash, UNIFORM.hash_tile(tile)[..64]);
        })
        .unwrap();
    assert_eq!(levels, [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(frontier, UNIFORM.frontier(1 << 56));
}

#[test]
fn reject_wrong_roots_sizes_and_tile_data() {
    let empty = empty_root();
    let one = leaf_hash(&[]);
    assert!(ProofPlan::new(2, 1).is_err());
    assert!(verify_consistency(2, 1, &one, &one, &[]).is_err());
    assert!(verify_consistency(0, 0, &one, &one, &[]).is_err());
    assert!(verify_consistency(0, 1, &one, &one, &[]).is_err());
    assert!(verify_consistency(0, 1, &empty, &one, &[one]).is_err());
    assert!(verify_consistency(1, 1, &empty, &one, &[]).is_err());
    assert!(verify_consistency(1, 1, &one, &one, &[one]).is_err());
    assert!(verify_consistency(1, 2, &one, &one, &[]).is_err());

    let plan = ProofPlan::new(256, 257).unwrap();
    let tile = HashTile::for_size(257, 0, 1).unwrap();
    assert_eq!(plan.tiles(), &[tile]);
    assert_eq!(plan.build(|_| None), Err(Error::InvalidTile));
    for bytes in [&[0; 63][..], &[0; 65], &[0; 128]] {
        assert_eq!(plan.build(|_| Some(bytes)), Err(Error::InvalidTile));
    }
    assert!(tile.encode(&[]).is_err());
    for width in [0, 2, usize::MAX] {
        assert!(tile.prefix(&one, width).is_err());
    }
}

#[test]
fn event_framing_limits() {
    let tile = EventTile::for_size(2, 0).unwrap();
    let large = vec![1; MAX_TILE_ENTRY_SIZE + 1];
    assert!(tile.encode([&[][..]]).is_err());
    assert!(tile.encode([&[][..]; 3]).is_err());
    assert!(tile.encode([&[][..], &large]).is_err());
    let bytes = tile.encode([&[][..], &large[1..]]).unwrap();
    for width in [0, 3, usize::MAX] {
        assert!(tile.prefix(&bytes, width).is_err());
    }
    let mut decoder = tile.decoder();
    let mut lengths = vec![];
    for byte in bytes.chunks(1) {
        decoder.feed(byte, |raw| lengths.push(raw.len())).unwrap();
    }
    decoder.finish().unwrap();
    assert_eq!(lengths, [0, MAX_TILE_ENTRY_SIZE]);
    for len in [0, 1, 3, 4, 5, 8, bytes.len() - 1] {
        let mut decoder = tile.decoder();
        decoder.feed(&bytes[..len], |_| {}).unwrap();
        assert!(decoder.finish().is_err());
        assert!(tile.prefix(&bytes[..len], 1).is_err());
    }
    for invalid in [&[0, 0, 64, 1][..], &[255; 4], &[0; 9]] {
        let mut decoder = tile.decoder();
        assert_eq!(decoder.feed(invalid, |_| {}), Err(Error::InvalidTile));
        assert!(decoder.feed(&bytes, |_| panic!()).is_err());
        assert!(decoder.finish().is_err());
        assert!(tile.prefix(invalid, 1).is_err());
    }
}

#[test]
fn verify_all_skipped_roots_before_releasing_any_entries() {
    let mut log = Log::default();
    log.grow_to(263);
    let old = log.frontier.clone();
    log.grow_to(265);
    let tile = EventTile::for_size(265, 1).unwrap();
    assert!(tile.resume(&Frontier::default()).is_err());
    assert!(EventTile::for_size(262, 1).unwrap().resume(&old).is_err());
    for index in 0..7 {
        let mut bytes = log.event_tile(tile);
        bytes[index * 12 + 4] ^= 1;
        let mut decoder = tile.resume(&old).unwrap();
        assert_eq!(
            decoder.feed(&bytes, |_| panic!()),
            Err(Error::PrefixMismatch)
        );
        assert!(decoder.finish().is_err());
    }
    assert_eq!(log.resume(&old, 265, 1), log.frontier);
}

fn size() -> impl Strategy<Value = u64> {
    prop_oneof![
        any::<u64>(),
        0..=1025u64,
        (0..64u32, 0..=2u64).prop_map(|(bit, offset)| (1u64 << bit) - 1 + offset),
        (0..=512u64).prop_map(|delta| u64::MAX - delta),
    ]
}

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn resume_from_arbitrary_prefix(
        entries in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..32), 0..=530),
        a in any::<usize>(), b in any::<usize>(), chunk in 1usize..=512,
    ) {
        let new = a % (entries.len() + 1);
        let old = b % (new + 1);
        let mut log = Log::default();
        for entry in &entries[..old] {
            log.append(entry);
        }
        let saved = log.frontier.clone();
        for entry in &entries[old..] {
            log.append(entry);
        }
        let resumed = log.resume(&saved, new as u64, chunk);
        let old_root = root(&entries[..old]);
        let new_root = root(&entries[..new]);
        prop_assert_eq!(saved.root(), old_root);
        prop_assert_eq!(resumed.root(), new_root);
        prop_assert_eq!(resumed.roots().len(), new.count_ones() as usize);
        let roots = actual_trash_keys::tlog::cover(old as u64, new as u64).unwrap()
            .map(|(start, height)| root(&entries[start as usize..start as usize + (1 << height)]))
            .collect::<Vec<_>>();
        prop_assert_eq!(saved.extend(&old_root, new as u64, &new_root, &roots).unwrap(), resumed);
        let proof = log.proof(old as u64, new as u64);
        verify_consistency(old as u64, new as u64, &old_root, &new_root, &proof).unwrap();
    }

    #[test]
    fn tile_availability(
        size in size(), level in prop_oneof![0..=8u64, any::<u64>()],
        arbitrary in any::<u64>(),
    ) {
        let count = if level < 8 { u128::from(size) >> (level * 8) } else { 0 };
        let last = (count.saturating_sub(1) / 256) as u64;
        for index in [0, last, last + 1, arbitrary, u64::MAX] {
            let width = count.saturating_sub(256 * u128::from(index)).min(256) as usize;
            let expected = (width > 0).then_some(width);
            prop_assert_eq!(HashTile::for_size(size, level, index).map(HashTile::width), expected);
            if level == 0 {
                prop_assert_eq!(EventTile::for_size(size, index).map(EventTile::width), expected);
            }
        }
    }

    #[test]
    fn consistency_across_u64_sizes(a in size(), b in size(), position in any::<usize>()) {
        let (old, new) = (a.min(b), a.max(b));
        let first = UNIFORM.frontier(old).root();
        let last = UNIFORM.frontier(new).root();
        let mut proof = ProofPlan::new(old, new).unwrap()
            .build(|tile| Some(UNIFORM.hash_tile(tile))).unwrap();
        prop_assert!(proof.len() <= MAX_CONSISTENCY_PROOF);
        let verify = |hashes: &[Hash]| verify_consistency(old, new, &first, &last, hashes);
        prop_assert_eq!(verify(&proof), Ok(()));
        let mut wrong = first;
        wrong[position % 64] ^= 1;
        prop_assert!(verify_consistency(old, new, &wrong, &last, &proof).is_err());
        if old != 0 || new == 0 {
            wrong = last;
            wrong[position % 64] ^= 1;
            prop_assert!(verify_consistency(old, new, &first, &wrong, &proof).is_err());
        }
        if !proof.is_empty() {
            prop_assert!(verify(&proof[1..]).is_err());
            prop_assert!(verify(&proof[..proof.len() - 1]).is_err());
            let index = position % proof.len();
            proof[index][position % 64] ^= 1;
            prop_assert!(verify(&proof).is_err());
            proof[index][position % 64] ^= 1;
        }
        proof.push([0; 64]);
        prop_assert!(verify(&proof).is_err());
    }

    #[test]
    fn append_across_u64_sizes(n in size()) {
        let mut frontier = UNIFORM.frontier(n);
        let result = frontier.append(leaf_hash(&[]));
        if n == u64::MAX {
            prop_assert_eq!(result, Err(Error::TreeFull));
        } else {
            prop_assert_eq!(result, Ok(()));
            prop_assert_eq!(frontier, UNIFORM.frontier(n + 1));
        }
    }

    #[test]
    fn streaming_agrees_with_whole_tile(
        entries in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..=64), 1..=256),
        split in any::<usize>(), mutation in any::<usize>(), width in any::<usize>(),
    ) {
        let tile = EventTile::for_size(entries.len() as u64, 0).unwrap();
        let width = width % entries.len() + 1;
        let mut bytes = tile.encode(entries.iter().map(Vec::as_slice)).unwrap();
        let prefix = EventTile::for_size(width as u64, 0).unwrap();
        prop_assert_eq!(tile.prefix(&bytes, width).unwrap(),
            prefix.encode(entries[..width].iter().map(Vec::as_slice)).unwrap());
        let at = mutation % bytes.len();
        bytes[at] ^= 1;
        let mut decoder = tile.decoder();
        let mut decoded = Vec::new();
        let mut receive = |raw: &[u8]| decoded.push(raw.to_vec());
        let (left, right) = bytes.split_at(split % (bytes.len() + 1));
        let streamed = decoder.feed(left, &mut receive)
            .and_then(|_| decoder.feed(right, &mut receive))
            .and_then(|_| decoder.finish());
        prop_assert_eq!(streamed.is_ok(), tile.prefix(&bytes, width).is_ok());
        if streamed.is_ok() {
            prop_assert_eq!(tile.encode(decoded.iter().map(Vec::as_slice)).unwrap(), bytes);
        }
    }
}
