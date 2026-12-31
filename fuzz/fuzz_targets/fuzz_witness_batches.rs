#![no_main]
use actual_trash_fuzz::{
    Cursor,
    key_events::certificates::{expected, history, validation_data},
    mutate_template,
};
use actual_trash_keys::{
    Event,
    certificate::{Body, validate_batch},
    directory::Directory,
    tlog::{Frontier, leaf_hash},
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

struct Batch {
    base: Body,
    saved: Frontier,
    target: Body,
    result: Frontier,
    data: Vec<u8>,
    events_len: usize,
}

static BATCHES: LazyLock<Vec<Batch>> = LazyLock::new(|| {
    let events = history();
    let mut tree = Directory::default();
    let mut saved = Frontier::default();
    let mut batches = Vec::new();
    for start in 0..events.len() {
        for end in start + 1..=events.len().min(start + 2) {
            let tail = &events[start..end];
            let mut result = saved.clone();
            for raw in tail {
                result.append(leaf_hash(raw)).unwrap();
            }
            batches.push(Batch {
                base: expected(start),
                saved: saved.clone(),
                target: expected(end),
                result,
                data: validation_data(&tree, tail),
                events_len: tail.iter().map(Vec::len).sum(),
            });
        }
        tree.append(&Event::parse(&events[start]).unwrap().verify().unwrap())
            .unwrap();
        saved.append(leaf_hash(&events[start])).unwrap();
    }
    batches
});

fn check(data: &[u8]) {
    let mut input = Cursor::new(data);
    let batch = &BATCHES[usize::from(input.u8()) % BATCHES.len()];
    let mode = input.u8() % 4;
    let op = input.u8();
    let pos = input.u32();
    let aux = input.u16();
    let raw = input.rest();
    let mutate = |template: &[u8]| mutate_template(template, op, pos, aux, raw);
    let mut target = batch.target.clone();
    let bytes = match mode {
        0 => mutate(&batch.data),
        1 => {
            // Preserve the authenticated event prefix to exercise the multiproof.
            let (events, proof) = batch.data.split_at(batch.events_len);
            let mut bytes = events.to_vec();
            bytes.extend(mutate(proof));
            bytes
        }
        2 => {
            let Ok(body) = Body::parse(&mutate(&target.encode())) else {
                return;
            };
            target = body;
            batch.data.clone()
        }
        _ => raw.to_vec(),
    };
    let result = validate_batch(&batch.base, &batch.saved, &target, &bytes);
    assert_eq!(
        result.is_ok(),
        bytes == batch.data && target == batch.target
    );
    if let Ok(frontier) = result {
        assert_eq!(frontier, batch.result);
    }
}

fuzz_target!(
    init: { LazyLock::force(&BATCHES); },
    |data: &[u8]| check(data)
);
