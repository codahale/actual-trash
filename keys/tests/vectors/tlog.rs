use super::{
    EVENTS, Event, State, Vector,
    log::{Log, UniformLog},
};
use actual_trash_keys::tlog::{
    EventTile, Frontier, HashTile, MAX_CONSISTENCY_PROOF, ProofPlan, empty_root, leaf_hash,
    verify_consistency,
};

const TLOG: Vector = Vector(include_str!("../../../vectors/tlog.txt"));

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
