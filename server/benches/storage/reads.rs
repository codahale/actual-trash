use actual_trash_keys::{
    Event, Identity,
    directory::{Directory, Leaf, Openings, Prefix, verify_group},
};
use actual_trash_server::storage::Snapshot;
use std::{collections::BTreeMap, time::Instant};

fn group(view: &Snapshot, id: Identity) -> Prefix {
    Prefix::new(id, view.body().population().depth().saturating_sub(5)).unwrap()
}

fn openings(view: &Snapshot, id: Identity, proof: &[u8]) -> Openings {
    let body = view.body();
    verify_group(
        body.tree_size(),
        body.directory_root(),
        body.population(),
        group(view, id),
        proof,
    )
    .unwrap()
    .into_iter()
    .find(|b| b.prefix().contains(id))
    .unwrap()
    .openings()
}

// Serve the second half of a 32-opening bucket request.
pub fn bucket(view: &Snapshot) -> Vec<u8> {
    let id = Event::parse(&view.event(0).unwrap()).unwrap().identity();
    let proof = view.group_proof(group(view, id)).unwrap();
    let mut state = openings(view, id, &proof);
    let mut data = Vec::new();
    for rank in 1..=32 {
        let Some((leaf, proof)) = view.next_opening(&mut state).unwrap() else {
            break;
        };
        if rank > 16 {
            let index = leaf.value.index().unwrap();
            data.extend(view.event(index).unwrap());
            leaf.encode_prior(&mut data);
            data.extend(proof);
        }
    }
    assert!(!data.is_empty());
    data
}

pub fn run(view: &Snapshot, raw: &[Vec<u8>]) {
    let mut expected = BTreeMap::new();
    for (index, bytes) in raw.iter().enumerate() {
        let id = Event::parse(bytes).unwrap().identity();
        expected
            .entry(id)
            .or_insert_with(Vec::new)
            .push(index as u64);
    }
    let ids: Vec<_> = expected.keys().copied().collect();
    let body = view.body();
    let mut witnesses = Vec::new();
    for i in 0..12 {
        let mut targets: Vec<_> = (0..76)
            .map(|k| ids[(i * 37 + k * 73) % ids.len()])
            .collect();
        targets.sort_unstable();
        targets.dedup();
        let start = Instant::now();
        let proof = view.witness_proof(&targets).unwrap();
        witnesses.push(start.elapsed());
        Directory::open(
            body.tree_size(),
            body.directory_root(),
            body.population().clone(),
            &targets,
            &proof,
        )
        .unwrap();
    }
    crate::stats("witness76", &mut witnesses);

    let mut groups = Vec::new();
    let mut first = Vec::new();
    let mut histories = Vec::new();
    for i in 0..48 {
        let id = ids[(i * 239) % ids.len()];
        let prefix = group(view, id);
        let start = Instant::now();
        let proof = view.group_proof(prefix).unwrap();
        groups.push(start.elapsed());

        let mut state = openings(view, id, &proof);
        let start = Instant::now();
        let (leaf, _) = view.next_opening(&mut state).unwrap().unwrap();
        let index = leaf.value.index().unwrap();
        let event = view.event(index).unwrap();
        first.push(start.elapsed());
        assert_eq!(event, raw[index as usize]);

        let old = Leaf::empty(id).head;
        let new = view.leaf(id).unwrap().head;
        let mut records = Vec::new();
        let start = Instant::now();
        assert!(
            view.history(id, &old, &new, |index, event| {
                records.push((index, event.to_vec()));
                Ok(())
            })
            .unwrap()
        );
        histories.push(start.elapsed());
        assert_eq!(records.len(), expected[&id].len());
        for ((index, bytes), &want) in records.into_iter().zip(&expected[&id]) {
            assert_eq!(index, want);
            assert_eq!(bytes, raw[want as usize]);
        }
    }
    crate::stats("group", &mut groups);
    crate::stats("first_opening", &mut first);
    crate::stats("history", &mut histories);
}
