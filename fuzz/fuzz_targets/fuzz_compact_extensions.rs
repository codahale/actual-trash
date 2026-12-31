#![no_main]
use std::{collections::BTreeMap, sync::LazyLock};

use actual_trash_fuzz::{
    Cursor,
    key_events::extensions::{UNIFORM, uniform_frontier},
    mutate_template,
};
use actual_trash_keys::tlog::{Error, Frontier, Hash, MAX_EXTENSION_ROOTS, cover, leaf_hash};
use libfuzzer_sys::fuzz_target;

// Distinct indexed leaves catch wrong offsets. Uniform subtrees exercise
// every u64 boundary with just one hash per height.
struct Log {
    frontiers: Vec<Frontier>,
    nodes: BTreeMap<(u64, u32), Hash>,
}

static SMALL: LazyLock<Log> = LazyLock::new(|| {
    let mut nodes = BTreeMap::new();
    let mut frontier = Frontier::default();
    let mut frontiers = vec![frontier.clone()];
    for i in 0..513u64 {
        frontier
            .append_indexed::<Error>(leaf_hash(&i.to_be_bytes()), |at, height, hash| {
                assert!(nodes.insert((at, height), hash).is_none());
                Ok(())
            })
            .unwrap();
        frontiers.push(frontier.clone());
    }
    Log { frontiers, nodes }
});

fn check(data: &[u8]) {
    let mut input = Cursor::new(data);
    let large = input.bool();
    let mut size = || {
        if large {
            input.u64()
        } else {
            u64::from(input.u16() % 514)
        }
    };
    let a = size();
    let b = size();
    let (old, new) = (a.min(b), a.max(b));
    let get = |size: u64| {
        if large {
            uniform_frontier(size)
        } else {
            SMALL.frontiers[size as usize].clone()
        }
    };
    let base = get(old);
    let target = get(new);
    let proof: Vec<_> = cover(old, new)
        .unwrap()
        .map(|(at, h)| {
            if large {
                UNIFORM[h as usize]
            } else {
                SMALL.nodes[&(at, h)]
            }
        })
        .collect();
    assert!(proof.len() <= MAX_EXTENSION_ROOTS);
    let first = base.root();
    let last = target.root();
    let verify = |roots: &[Hash]| base.extend(&first, new, &last, roots);
    assert_eq!(verify(&proof).unwrap(), target);
    if old < new {
        assert!(target.extend(&last, old, &first, &proof).is_err());
    }
    let bytes = mutate_template(
        proof.as_flattened(),
        input.u8(),
        input.u32(),
        input.u16(),
        input.rest(),
    );
    let (candidate, tail) = bytes.as_chunks::<64>();
    let valid = tail.is_empty() && verify(candidate).is_ok();
    assert_eq!(valid, bytes == proof.as_flattened());
}

fuzz_target!(
    init: {
        LazyLock::force(&SMALL);
        LazyLock::force(&UNIFORM);
    },
    |data: &[u8]| check(data)
);
