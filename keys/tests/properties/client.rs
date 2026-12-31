//! Incremental client verification against independent replay checkpoints.
use super::{
    proptest_config,
    support::certificates::{expected, history},
};
use actual_trash_keys::{
    Event,
    directory::{Directory, Prefix, verify_group},
    tlog::{Frontier, cover, leaf_hash},
};
use proptest::prelude::*;
use std::sync::LazyLock;

const END: usize = 12;
static ENTRIES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(history);

fn subtree(at: u64, height: u32) -> [u8; 64] {
    let mut frontier = Frontier::default();
    for raw in &ENTRIES[at as usize..at as usize + (1 << height)] {
        frontier.append(leaf_hash(raw)).unwrap();
    }
    frontier.root()
}

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn incremental_matches_replay(cuts in prop::collection::btree_set(0usize..=END, 0..=10),
        chunk in 1usize..=4096) {
        let mut frontier = Frontier::default();
        let mut tree = Directory::default();
        let mut previous = expected(0);
        for size in cuts.into_iter().chain([END]) {
            let start = previous.tree_size();
            let target = expected(size);
            let proof = cover(start, size as u64).unwrap()
                .map(|(at, height)| subtree(at, height)).collect::<Vec<_>>();
            let candidate = target.extend(&previous, &frontier, &proof).unwrap();

            // The directory sees raw event frames, while the client only
            // receives subtree roots and authenticated bucket openings.
            let wire = ENTRIES[start as usize..size].concat();
            let mut consumed = 0;
            for end in (0..wire.len()).step_by(chunk) {
                let available = &wire[..wire.len().min(end + chunk)];
                while let Some((event, _)) = Event::decode(&available[consumed..]).unwrap() {
                    tree.append(&event.verify().unwrap()).unwrap();
                    frontier.append(leaf_hash(event.as_bytes())).unwrap();
                    consumed += event.as_bytes().len();
                }
            }
            prop_assert_eq!(consumed, wire.len());
            prop_assert_eq!(&frontier, &candidate);
            prop_assert_eq!(tree.root(), target.directory_root());
            let prefix = Prefix::new(target.log_id(), 0).unwrap();
            let buckets = verify_group(
                target.tree_size(), target.directory_root(), target.population(),
                prefix, &tree.group_proof(prefix).unwrap(),
            ).unwrap();
            let mut found = 0u64;
            for bucket in buckets {
                let mut client = bucket.openings();
                let mut server = bucket.openings();
                while let Some((leaf, raw)) = tree.next_opening(&mut server).unwrap() {
                    let mut remaining = raw.as_slice();
                    client.verify(&leaf, &mut remaining).unwrap();
                    prop_assert!(remaining.is_empty());
                    prop_assert_eq!(leaf, tree.leaf(leaf.id).unwrap());
                    found += 1;
                }
                prop_assert_eq!(client.newest_remaining(), 0);
            }
            prop_assert_eq!(found, target.population().count());
            previous = target;
        }
    }
}
