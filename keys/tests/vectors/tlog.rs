use super::{
    EVENTS, Event, State, Vector,
    log::{Log, UniformLog},
};
use actual_trash_keys::tlog::{
    EventTile, Frontier, HashTile, MAX_CONSISTENCY_PROOF, MAX_EXTENSION_ROOTS, ProofPlan, cover,
    empty_root, event_end, leaf_hash, verify_consistency,
};

const TLOG: Vector = Vector(include_str!("../../../vectors/tlog.txt"));

#[test]
fn compact_extensions() {
    for (start, end) in [
        (0, 13),
        (13, 24),
        (255, 257),
        (256, 512),
        (10000, 10230),
        (65535, 65537),
        (1, u64::MAX),
    ] {
        let (old, target) = if end == u64::MAX {
            let log = UniformLog::default();
            (log.frontier(start), log.frontier(end))
        } else {
            let mut log = Log::default();
            log.grow_to(start);
            let old = log.frontier.clone();
            log.grow_to(end);
            (old, log.frontier)
        };
        let raw = TLOG.bytes_vec(&format!("extension_{start}_{end}"));
        let (roots, tail) = raw.as_chunks::<64>();
        assert!(tail.is_empty());
        assert_eq!(cover(start, end).unwrap().count(), roots.len());
        let before = old.clone();
        let verify = |proof: &[_]| old.extend(&before.root(), end, &target.root(), proof);
        assert_eq!(verify(roots), Ok(target.clone()));
        assert!(old.extend(&[0; 64], end, &target.root(), roots).is_err());
        assert!(verify(&roots[1..]).is_err());
        let mut bad = roots.to_vec();
        bad[0][0] ^= 1;
        assert!(verify(&bad).is_err());
        bad[0][0] ^= 1;
        bad.push([0; 64]);
        assert!(verify(&bad).is_err());
        if roots.len() > 1 {
            bad.pop();
            bad.swap(0, 1);
            assert!(verify(&bad).is_err());
        }
        assert_eq!(old, before);
    }
}

#[test]
fn interval_bounds() {
    assert_eq!(cover(1, u64::MAX).unwrap().count(), MAX_EXTENSION_ROOTS);
    assert_eq!(cover(256, u64::MAX).unwrap().count(), 118);
    assert_eq!(cover(0, 0).unwrap().count(), 0);
    assert!(cover(2, 1).is_err());
    assert_eq!(event_end(255, 257).unwrap(), 257);
    assert_eq!(event_end(255, 511).unwrap(), 511);
    assert_eq!(event_end(255, 513).unwrap(), 256);
    assert_eq!(event_end(u64::MAX - 1, u64::MAX).unwrap(), u64::MAX);
    assert!(event_end(1, 1).is_err());
    assert!(event_end(2, 1).is_err());
    let mut frontier = Frontier::default();
    assert!(frontier.append_subtree(64, [0; 64]).is_err());
    frontier.append_subtree(63, [1; 64]).unwrap();
    assert!(frontier.append_subtree(63, [1; 64]).is_err());
    frontier.append([2; 64]).unwrap();
    let before = frontier.clone();
    assert!(frontier.append_subtree(1, [3; 64]).is_err());
    assert_eq!(frontier, before);
}

#[test]
fn frontier_tiles_and_consistency() {
    let mut log = Log::default();
    let mut checkpoints = vec![Frontier::default()];
    assert_eq!(empty_root(), TLOG.bytes("root_0"));
    for size in [1, 2, 3, 255, 256, 257, 513, 65535, 65536, 65537, 65538] {
        log.grow_to(size);
        assert_eq!(log.frontier.root(), TLOG.bytes(&format!("root_{size}")));
        assert_eq!(
            log.frontier.roots().as_flattened(),
            TLOG.bytes_vec(&format!("frontier_{size}"))
        );
        checkpoints.push(log.frontier.clone());
    }

    for [old, new] in checkpoints.array_windows() {
        let m = old.size();
        let n = new.size();
        assert_eq!(log.resume(old, n, 7), *new);
        let proof = log.proof(m, n);
        if m == 0 {
            assert!(proof.is_empty());
        } else {
            assert_eq!(
                proof.as_flattened(),
                TLOG.bytes_vec(&format!("proof_{m}_{n}"))
            );
        }
        verify_consistency(m, n, &old.root(), &new.root(), &proof).unwrap();
    }
    for (size, index, width) in [(256, 0, 256), (257, 1, 1)] {
        let tile = EventTile::for_size(size, index).unwrap();
        assert_eq!(
            log.event_tile(tile),
            TLOG.bytes_vec(&format!("events_{index}_{width}"))
        );
    }
    for (size, level, index, width) in [
        (256, 0, 0, 256),
        (257, 0, 1, 1),
        (513, 1, 0, 2),
        (65537, 2, 0, 1),
    ] {
        let tile = HashTile::for_size(size, level, index).unwrap();
        assert_eq!(
            log.hash_tile(tile).unwrap(),
            TLOG.bytes_vec(&format!("hashes_{level}_{index}_{width}"))
        );
    }
}

#[test]
fn maximum_consistency_proof() {
    let log = UniformLog::default();
    let old = log.frontier(3).root();
    let new = log.frontier(u64::MAX).root();
    assert_eq!(old, TLOG.bytes("uniform_root_3"));
    assert_eq!(new, TLOG.bytes("uniform_root_max"));
    let plan = ProofPlan::new(3, u64::MAX).unwrap();
    let proof = plan.build(|tile| Some(log.hash_tile(tile))).unwrap();
    assert_eq!(proof.len(), MAX_CONSISTENCY_PROOF);
    assert_eq!(proof.as_flattened(), TLOG.bytes_vec("uniform_proof"));
    verify_consistency(3, u64::MAX, &old, &new, &proof).unwrap();
    let mut extra = proof;
    extra.push(old);
    assert!(verify_consistency(3, u64::MAX, &old, &new, &extra).is_err());
}

#[test]
fn invalid_entries_contribute_to_the_root_without_changing_identity_state() {
    let initial = EVENTS.bytes_vec("initial");
    let rotate = EVENTS.bytes_vec("rotate");
    let revoke = EVENTS.bytes_vec("revoke");
    let mut bad_signature = revoke.clone();
    bad_signature[1 + 2592] ^= 1;
    let entries: [&[u8]; 8] = [
        &initial,
        &[],
        &[0xff],
        &[1, 2],
        &initial,
        &bad_signature,
        &rotate,
        &revoke,
    ];
    let mut log = Log::default();
    for entry in entries {
        log.append(entry);
    }
    let tile = EventTile::for_size(log.frontier.size(), 0).unwrap();
    let mut decoder = tile.decoder();
    let mut frontier = Frontier::default();
    let mut state = None;
    let mut accepted = Vec::new();
    for chunk in log.event_tile(tile).chunks(131) {
        decoder
            .feed(chunk, |raw| {
                assert_eq!(raw, entries[frontier.size() as usize]);
                frontier.append(leaf_hash(raw)).unwrap();
                if let Ok(next) = Event::parse(raw)
                    .and_then(Event::verify)
                    .and_then(|event| event.transition(state.as_ref()))
                {
                    accepted.push(frontier.size() - 1);
                    state = Some(next);
                }
            })
            .unwrap();
    }
    decoder.finish().unwrap();
    assert_eq!(frontier, log.frontier);
    assert_eq!(accepted, [0, 6, 7]);
    assert_eq!(state, Some(State::Revoked));
}
