use super::Vector;
use crate::support::extensions::uniform_frontier;
use actual_trash_keys::tlog::{
    Frontier, MAX_EXTENSION_ROOTS, cover, empty_root, event_end, leaf_hash,
};

fn grow_to(frontier: &mut Frontier, size: u64) {
    for index in frontier.size()..size {
        frontier.append(leaf_hash(&index.to_be_bytes())).unwrap();
    }
}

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
            (uniform_frontier(start), uniform_frontier(end))
        } else {
            let mut frontier = Frontier::default();
            grow_to(&mut frontier, start);
            let old = frontier.clone();
            grow_to(&mut frontier, end);
            (old, frontier)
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
fn replayed_frontiers() {
    let mut frontier = Frontier::default();
    assert_eq!(empty_root(), TLOG.bytes("root_0"));
    for size in [1, 2, 3, 255, 256, 257, 513, 65535, 65536, 65537, 65538] {
        grow_to(&mut frontier, size);
        assert_eq!(frontier.root(), TLOG.bytes(&format!("root_{size}")));
        assert_eq!(
            frontier.roots().as_flattened(),
            TLOG.bytes_vec(&format!("frontier_{size}"))
        );
    }
    assert_eq!(uniform_frontier(3).root(), TLOG.bytes("uniform_root_3"));
    assert_eq!(
        uniform_frontier(u64::MAX).root(),
        TLOG.bytes("uniform_root_max")
    );
}
