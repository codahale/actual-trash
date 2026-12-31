use super::{
    proptest_config,
    support::extensions::{UNIFORM, parent, uniform_frontier},
};
use actual_trash_keys::tlog::{
    Error, Frontier, Hash, MAX_EXTENSION_ROOTS, REPLAY_WIDTH, cover, empty_root, event_end,
    leaf_hash,
};
use proptest::prelude::*;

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

fn check_interval(entries: &[Vec<u8>], old: usize, new: usize) {
    let mut saved = Frontier::default();
    for raw in &entries[..old] {
        saved.append(leaf_hash(raw)).unwrap();
    }
    let mut resumed = Frontier::restore(old as u64, saved.roots()).unwrap();
    for raw in &entries[old..new] {
        resumed.append(leaf_hash(raw)).unwrap();
    }
    let old_root = root(&entries[..old]);
    let new_root = root(&entries[..new]);
    assert_eq!(saved.root(), old_root);
    assert_eq!(resumed.root(), new_root);
    assert_eq!(resumed.roots().len(), new.count_ones() as usize);
    let roots = cover(old as u64, new as u64)
        .unwrap()
        .map(|(start, height)| root(&entries[start as usize..start as usize + (1 << height)]))
        .collect::<Vec<_>>();
    assert_eq!(
        saved
            .extend(&old_root, new as u64, &new_root, &roots)
            .unwrap(),
        resumed
    );
}

#[test]
fn every_small_prefix() {
    let entries: Vec<_> = (0..33u8).map(|i| vec![i]).collect();
    for new in 0..=entries.len() {
        for old in 0..=new {
            check_interval(&entries, old, new);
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
    let mut full = uniform_frontier(u64::MAX);
    let before = full.clone();
    assert_eq!(
        full.append_indexed::<Error>(leaf_hash(&[]), |_, _, _| panic!()),
        Err(Error::TreeFull)
    );
    assert_eq!(full, before);

    let mut frontier = uniform_frontier((1 << 63) - 1);
    let saved = frontier.clone();
    let append = |f: &mut Frontier, fail_at| {
        let mut next = 0;
        f.append_indexed(leaf_hash(&[]), |at, height, hash| {
            assert_eq!(height, next);
            assert_eq!(at, (1 << 63) - (1 << height));
            assert_eq!(hash, UNIFORM[height as usize]);
            next += 1;
            if height == fail_at {
                return Err(Error::InvalidProof);
            }
            Ok(())
        })?;
        assert_eq!(next, 64);
        Ok(())
    };
    for fail_at in 0..64 {
        assert_eq!(append(&mut frontier, fail_at), Err(Error::InvalidProof));
        assert_eq!(frontier, saved);
    }
    append(&mut frontier, 64).unwrap();
    assert_eq!(frontier, uniform_frontier(1 << 63));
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
        a in any::<usize>(), b in any::<usize>(),
    ) {
        let new = a % (entries.len() + 1);
        let old = b % (new + 1);
        check_interval(&entries, old, new);
    }

    #[test]
    fn response_boundaries_and_cover(start in size(), end in size()) {
        prop_assert_eq!(cover(start, end).is_ok(), start <= end);
        prop_assert_eq!(event_end(start, end).is_ok(), start < end);
        if start < end {
            let boundary = event_end(start, end).unwrap();
            prop_assert!(boundary > start && boundary <= end);
            prop_assert!(boundary - start <= REPLAY_WIDTH);
            if end - start <= REPLAY_WIDTH {
                prop_assert_eq!(boundary, end);
            } else {
                prop_assert!(boundary.is_multiple_of(REPLAY_WIDTH));
            }
            let mut position = start;
            for (at, h) in cover(start, end).unwrap() {
                let width = 1u64 << h;
                prop_assert_eq!(at, position);
                prop_assert!(at.is_multiple_of(width));
                prop_assert!(2 * u128::from(width) > u128::from(end - at) || (at >> h) & 1 != 0);
                position += width;
            }
            prop_assert_eq!(position, end);
        }
    }

    #[test]
    fn extension_across_u64_sizes(a in size(), b in size(), position in any::<usize>()) {
        let (old, new) = (a.min(b), a.max(b));
        let saved = uniform_frontier(old);
        let expected = uniform_frontier(new);
        let first = saved.root();
        let last = expected.root();
        let mut proof: Vec<_> = cover(old, new).unwrap()
            .map(|(_, h)| UNIFORM[h as usize]).collect();
        prop_assert!(proof.len() <= MAX_EXTENSION_ROOTS);
        let verify = |hashes: &[Hash]| saved.extend(&first, new, &last, hashes);
        prop_assert_eq!(verify(&proof), Ok(expected));
        let mut wrong = first;
        wrong[position % 64] ^= 1;
        prop_assert!(saved.extend(&wrong, new, &last, &proof).is_err());
        wrong = last;
        wrong[position % 64] ^= 1;
        prop_assert!(saved.extend(&first, new, &wrong, &proof).is_err());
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
        let mut frontier = uniform_frontier(n);
        let result = frontier.append(leaf_hash(&[]));
        if n == u64::MAX {
            prop_assert_eq!(result, Err(Error::TreeFull));
        } else {
            prop_assert_eq!(result, Ok(()));
            prop_assert_eq!(frontier, uniform_frontier(n + 1));
        }
    }
}
