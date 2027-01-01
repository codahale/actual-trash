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
    Event, Identity,
    directory::{Leaf, Population, Prefix, Summary, verify_group},
};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeMap, sync::LazyLock};
use verified_garbage::hashes::sha512::Sha512;

const MAP: Vector = Vector(include_str!("../../vectors/directory.txt"));

struct Fixture {
    size: u64,
    root: Summary,
    population: Population,
    group: Vec<u8>,
    openings: Vec<(Leaf, Vec<u8>)>,
}

static DATA: LazyLock<Fixture> = LazyLock::new(|| {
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
        .zip(["first", "second"].map(|name| MAP.bytes_vec(name)))
        .collect();
    let body = expected(12);
    Fixture {
        size: body.tree_size(),
        root: body.directory_root(),
        population: body.population().clone(),
        group: MAP.bytes_vec("group"),
        openings,
    }
});

// Two splits put the first history above the bucket cut. Its group proof
// carries a displaced singleton and its opening has no bitmap bytes.
static SPLIT: LazyLock<Fixture> = LazyLock::new(|| {
    let root = MAP.bytes::<72>("split_root");
    let mut leaf = Leaf::empty(Identity::from_bytes([0; 64]));
    leaf.modified = 1;
    leaf.head = Sha512::digest(&leaf.modified.to_be_bytes());
    Fixture {
        size: 1600,
        root: Summary {
            modified: u64::from_be_bytes(root[..8].try_into().unwrap()),
            digest: root[8..].try_into().unwrap(),
        },
        population: Population::new(1600, vec![800, 1600], 1600).unwrap(),
        group: MAP.bytes_vec("split_group"),
        openings: vec![(leaf, MAP.bytes_vec("split_first"))],
    }
});

fn check(data: &[u8]) {
    let mut input = Cursor::new(data);
    let (fixture, selected) = match input.u8() % 3 {
        0 => (&DATA, 0),
        1 => (&DATA, 1),
        _ => (&SPLIT, 0),
    };
    let mode = input.u8() % 6;
    let op = input.u8();
    let pos = input.u32();
    let aux = input.u16();
    let raw = input.rest();
    let mutate = |template: &[u8]| mutate_template(template, op, pos, aux, raw);
    let group = if mode == 0 {
        mutate(&fixture.group)
    } else {
        fixture.group.clone()
    };
    let prefix = Prefix::new(fixture.openings[0].0.id, 0).unwrap();
    let result = verify_group(
        fixture.size,
        fixture.root,
        &fixture.population,
        prefix,
        &group,
    );
    assert_eq!(result.is_ok(), group == fixture.group);
    let Ok(buckets) = result else { return };
    let mut state = buckets[0].openings();
    for (i, (original, proof)) in fixture.openings.iter().enumerate() {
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
                    let Ok(decoded) = Leaf::decode_prior(original.id, fixture.size, &mut tail)
                    else {
                        return;
                    };
                    let mut encoded = Vec::new();
                    decoded.encode_prior(&mut encoded);
                    assert_eq!(encoded, changed[..changed.len() - tail.len()]);
                    leaf = decoded;
                }
                4 => leaf = DATA.openings[1 - selected].0,
                5 => wire[..2].copy_from_slice(&aux.to_be_bytes()),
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
    init: {
        LazyLock::force(&DATA);
        LazyLock::force(&SPLIT);
    },
    |data: &[u8]| check(data)
);
