#![no_main]
use actual_trash_fuzz::{
    Cursor,
    key_events::{
        CLIENT, KEYS,
        certificates::{expected, history, validation_data},
        vector::Vector,
    },
    mutate_template,
};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, validate_batch},
    directory::{Directory, Leaf},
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

// These targets all refer to the final checkpoint. A missing neighbor
// alone needs DISPLACED, while a shared search can use MATCH instead.
struct Witness {
    ids: Vec<Identity>,
    prior_len: usize,
    proof: Vec<u8>,
}

static WITNESSES: LazyLock<[Witness; 3]> = LazyLock::new(|| {
    let vectors = Vector(include_str!("../../vectors/directory.txt"));
    let owner = Identity::from_bytes(KEYS.bytes("id"));
    let peer = Identity::from_bytes(CLIENT.bytes("peer_id"));
    let mut neighbor = *owner.as_bytes();
    neighbor[63] ^= 1;
    let neighbor = Identity::from_bytes(neighbor);
    [
        ("witness", vec![owner]),
        ("displaced", vec![neighbor]),
        ("multi", vec![owner, neighbor, peer]),
    ]
    .map(|(name, mut ids)| {
        ids.sort_unstable();
        let proof = vectors.bytes_vec(name);
        let mut tail = proof.as_slice();
        for &id in &ids {
            Leaf::decode_prior(id, 12, &mut tail).unwrap();
        }
        Witness {
            ids,
            prior_len: proof.len() - tail.len(),
            proof,
        }
    })
});

fn check(data: &[u8]) {
    let mut input = Cursor::new(data);
    let selector = usize::from(input.u8());
    let mode = input.u8() % 5;
    let op = input.u8();
    let pos = input.u32();
    let aux = input.u16();
    let raw = input.rest();
    let mutate = |template: &[u8]| mutate_template(template, op, pos, aux, raw);
    if mode == 4 {
        // Keep all prior leaves intact to exercise just the tagged traversal.
        let witness = &WITNESSES[selector % WITNESSES.len()];
        let body = &BATCHES.last().unwrap().target;
        let (priors, tags) = witness.proof.split_at(witness.prior_len);
        let mut bytes = priors.to_vec();
        bytes.extend(mutate(tags));
        let result = Directory::open(
            body.tree_size(),
            body.directory_root(),
            body.population().clone(),
            &witness.ids,
            &bytes,
        );
        assert_eq!(result.is_ok(), bytes == witness.proof);
        return;
    }
    let batch = &BATCHES[selector % BATCHES.len()];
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
    init: {
        LazyLock::force(&BATCHES);
        LazyLock::force(&WITNESSES);
    },
    |data: &[u8]| check(data)
);
