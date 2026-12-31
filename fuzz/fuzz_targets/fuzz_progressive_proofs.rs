#![no_main]
use actual_trash_fuzz::{
    Cursor,
    key_events::{
        certificates::{expected, history},
        vector::Vector,
    },
    mutate_template,
};
use actual_trash_keys::{
    Event,
    certificate::Body,
    directory::{Leaf, Prefix, verify_group},
};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeMap, sync::LazyLock};

struct Fixture {
    body: Body,
    group: Vec<u8>,
    openings: Vec<(Leaf, Vec<u8>)>,
}

static DATA: LazyLock<Fixture> = LazyLock::new(|| {
    let vectors = Vector(include_str!("../../vectors/directory.txt"));
    let mut leaves = BTreeMap::new();
    for (index, raw) in history().iter().enumerate() {
        let event = Event::parse(raw).unwrap();
        let id = event.identity();
        leaves
            .entry(id)
            .or_insert_with(|| Leaf::empty(id))
            .apply(index as u64, &event.verify().unwrap())
            .unwrap();
    }
    let mut leaves = leaves.into_values().collect::<Vec<_>>();
    assert_eq!(leaves.len(), 2);
    leaves.sort_by_key(|leaf| std::cmp::Reverse(leaf.modified));
    let openings = leaves
        .into_iter()
        .zip(["first", "second"].map(|name| vectors.bytes_vec(name)))
        .collect();
    Fixture {
        body: expected(12),
        group: vectors.bytes_vec("group"),
        openings,
    }
});

fn check(data: &[u8]) {
    let mut input = Cursor::new(data);
    let selected = usize::from(input.bool());
    let mode = input.u8() % 5;
    let op = input.u8();
    let pos = input.u32();
    let aux = input.u16();
    let raw = input.rest();
    let mutate = |template: &[u8]| mutate_template(template, op, pos, aux, raw);
    let group = if mode == 0 {
        mutate(&DATA.group)
    } else {
        DATA.group.clone()
    };
    let body = &DATA.body;
    let prefix = Prefix::new(body.log_id(), 0).unwrap();
    let result = verify_group(
        body.tree_size(),
        body.directory_root(),
        body.population(),
        prefix,
        &group,
    );
    assert_eq!(result.is_ok(), group == DATA.group);
    let Ok(buckets) = result else { return };
    let mut state = buckets[0].openings();
    for (i, (original, proof)) in DATA.openings.iter().enumerate() {
        assert_eq!(state.newest_remaining(), original.modified);
        let mut leaf = *original;
        let mut wire = proof.clone();
        if i == selected {
            match mode {
                1 => wire = mutate(proof),
                2 => wire = raw.to_vec(),
                3 => {
                    let mut prior = Vec::new();
                    original.encode_prior(&mut prior);
                    let changed = mutate(&prior);
                    let mut tail = changed.as_slice();
                    let Ok(decoded) = Leaf::decode_prior(original.id, body.tree_size(), &mut tail)
                    else {
                        return;
                    };
                    let mut encoded = Vec::new();
                    decoded.encode_prior(&mut encoded);
                    assert_eq!(encoded, changed[..changed.len() - tail.len()]);
                    leaf = decoded;
                }
                4 => leaf = DATA.openings[1 - selected].0,
                _ => {}
            }
        }
        let check = state.opening_check(original.id).unwrap();
        assert_eq!(
            check.verify(&leaf, &wire).is_ok(),
            leaf == *original && wire == *proof
        );
        let mut remaining = wire.as_slice();
        let mut authenticated = false;
        let accepted = state
            .verify_with(&leaf, &mut remaining, || authenticated = true)
            .is_ok();
        assert_eq!(accepted, leaf == *original && wire.starts_with(proof));
        assert_eq!(authenticated, accepted);
        if !accepted {
            return;
        }
        assert_eq!(remaining, &wire[proof.len()..]);
    }
    assert_eq!(state.newest_remaining(), 0);
}

fuzz_target!(
    init: { LazyLock::force(&DATA); },
    |data: &[u8]| check(data)
);
