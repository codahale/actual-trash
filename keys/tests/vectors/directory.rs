use super::{EVENTS, Event, Identity, KEYS, Vector};
use actual_trash_keys::directory::{Error, Leaf};

const REDUCTION: Vector = Vector(include_str!("../../../vectors/reduction.txt"));

#[test]
fn raw_event_stream() {
    let events = ["initial", "revoke", "register"].map(|name| EVENTS.bytes_vec(name));
    let mut input = events.concat();
    input.extend_from_slice(&[0xff; 64]);
    let mut rest = input.as_slice();
    for raw in events {
        for n in 0..raw.len() {
            assert!(Event::decode(&raw[..n]).unwrap().is_none());
        }
        assert!(Event::parse(rest).is_err());
        let (event, tail) = Event::decode(rest).unwrap().unwrap();
        assert_eq!(event.as_bytes(), raw);
        event.verify().unwrap();
        rest = tail;
    }
    assert_eq!(rest, &[0xff; 64]);
    assert!(Event::decode(rest).is_err());
    input[2665] = 2;
    assert!(Event::decode(&input[..2666]).is_err());
}

#[test]
fn indexed_histories() {
    let id = Identity::from_bytes(KEYS.bytes("id"));
    let empty = Leaf::empty(id);
    assert_eq!(empty.head, REDUCTION.bytes("start"));
    let mut bytes = Vec::new();
    empty.encode_prior(&mut bytes);
    assert_eq!(bytes, [0; 8]);
    assert_eq!(Leaf::decode_prior(id, 0, &mut bytes.as_slice()), Ok(empty));
    for case in ["competing", "signing", "direct"] {
        let mut leaf = empty;
        for (j, name) in REDUCTION.field(case).split_whitespace().enumerate() {
            let raw = EVENTS.bytes_vec(name);
            let event = Event::parse(&raw).unwrap().verify().unwrap();
            leaf.apply(j as u64, &event).unwrap();
            bytes.clear();
            leaf.encode_prior(&mut bytes);
            assert_eq!(
                bytes,
                REDUCTION.bytes_vec(&format!("{case}_{j}")),
                "{case} {j}"
            );
            for n in 0..bytes.len() {
                assert!(Leaf::decode_prior(id, j as u64 + 1, &mut &bytes[..n]).is_err());
            }
            bytes.push(0xab);
            let mut remaining = bytes.as_slice();
            assert_eq!(
                Leaf::decode_prior(id, j as u64 + 1, &mut remaining),
                Ok(leaf)
            );
            assert_eq!(remaining, [0xab]);
        }
    }
}

#[test]
fn invalid_prior_leaves_and_order() {
    let id = Identity::from_bytes(KEYS.bytes("id"));
    let read = |bytes: &[u8]| Leaf::decode_prior(id, 9, &mut &*bytes);
    for (record, offset, value) in [
        ("competing_8", 0, 10u64),     // M beyond base
        ("competing_8", 9, 9),         // i >= M
        ("competing_8", 17, 0),        // c = 0
        ("competing_8", 17, 10),       // c > i + 1
        ("competing_1", 17, u64::MAX), // seq + 1 overflows
    ] {
        let mut bytes = REDUCTION.bytes_vec(record);
        bytes[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        assert_eq!(read(&bytes), Err(Error::InvalidLeaf));
    }
    let mut bytes = REDUCTION.bytes_vec("competing_8");
    bytes[8] = 4;
    assert_eq!(read(&bytes), Err(Error::Malformed));
    let raw = EVENTS.bytes_vec("revoke");
    let event = Event::parse(&raw).unwrap().verify().unwrap();
    let mut leaf = read(&REDUCTION.bytes_vec("competing_1")).unwrap();
    let old = leaf;
    for j in [0, 1, u64::MAX] {
        assert_eq!(leaf.apply(j, &event), Err(Error::InvalidLeaf));
        assert_eq!(leaf, old);
    }
    let mut other = Leaf::empty(Identity::from_bytes([0; 64]));
    assert_eq!(other.apply(3, &event), Err(Error::InvalidLeaf));
    leaf.apply(u64::MAX - 1, &event).unwrap();
    leaf.validate(u64::MAX).unwrap();
}

use super::client_support::CLIENT;
use actual_trash_keys::directory::{Directory, Population, Prefix, Summary, verify_group};

const MAP: Vector = Vector(include_str!("../../../vectors/directory.txt"));

fn check_root(key: &str, root: Summary) {
    let mut out = Vec::new();
    root.encode(&mut out);
    assert_eq!(out, MAP.bytes_vec(key));
}

#[test]
fn commitments_and_openings() {
    let owner = Identity::from_bytes(KEYS.bytes("id"));
    let peer = Identity::from_bytes(CLIENT.bytes("peer_id"));
    let group = Prefix::new(owner, 0).unwrap();
    let mut directory = Directory::default();
    check_root("empty_leaf", Leaf::empty(owner).summary());
    check_root("genesis", directory.root());
    let empty = directory.group_proof(group).unwrap();
    let buckets = verify_group(0, directory.root(), directory.population(), group, &empty).unwrap();
    assert_eq!(buckets[0].openings().newest_remaining(), 0);
    for (j, name) in REDUCTION.field("competing").split_whitespace().enumerate() {
        let raw = EVENTS.bytes_vec(name);
        directory
            .append(&Event::parse(&raw).unwrap().verify().unwrap())
            .unwrap();
        check_root(&format!("root_{j}"), directory.root());
    }
    let raw = CLIENT.bytes_vec("peer_publish");
    directory
        .append(&Event::parse(&raw).unwrap().verify().unwrap())
        .unwrap();
    check_root("root_peer", directory.root());
    let proof = directory.group_proof(group).unwrap();
    assert_eq!(proof, MAP.bytes_vec("group"));
    let buckets = verify_group(
        directory.size(),
        directory.root(),
        directory.population(),
        group,
        &proof,
    )
    .unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].positions(), [12, 11, 0]);
    let mut server = buckets[0].openings();
    let mut client = server.clone();
    for (name, id) in [("first", peer), ("second", owner)] {
        let (leaf, bytes) = directory.next_opening(&mut server).unwrap().unwrap();
        assert_eq!(leaf, directory.leaf(id).unwrap());
        assert_eq!(bytes, MAP.bytes_vec(name));
        assert_eq!(client.newest_remaining(), leaf.modified);
        let mut modified = leaf;
        modified.head[0] ^= 1;
        assert!(
            client
                .clone()
                .verify(&modified, &mut bytes.as_slice())
                .is_err()
        );
        let mut input = bytes.as_slice();
        client.verify(&leaf, &mut input).unwrap();
        assert!(input.is_empty());
        assert_eq!(client.newest_remaining(), server.newest_remaining());
    }
    assert_eq!(client.newest_remaining(), 0);
    assert!(directory.next_opening(&mut server).unwrap().is_none());
    let prior = directory.witness_proof(&[owner]).unwrap();
    assert_eq!(prior, MAP.bytes_vec("witness"));
    let mut partial = Directory::open(
        directory.size(),
        directory.root(),
        directory.population().clone(),
        &[owner],
        &prior,
    )
    .unwrap();
    assert!(partial.leaf(peer).is_err());
    let raw = EVENTS.bytes_vec("initial");
    let event = Event::parse(&raw).unwrap().verify().unwrap();
    partial.append(&event).unwrap();
    directory.append(&event).unwrap();
    assert_eq!(partial.root(), directory.root());
}

#[test]
fn reject_malformed_or_inconsistent_proofs() {
    let owner = Identity::from_bytes(KEYS.bytes("id"));
    let prefix = Prefix::new(owner, 0).unwrap();
    let root = Summary {
        modified: 12,
        digest: MAP.bytes_vec("root_peer")[8..].try_into().unwrap(),
    };
    let pop = Population::new(2, vec![], 12).unwrap();
    let group = MAP.bytes_vec("group");
    let check = |wire: &[u8]| verify_group(12, root, &pop, prefix, wire);
    for n in 0..group.len() {
        assert!(check(&group[..n]).is_err());
    }
    for i in 0..group.len() {
        let mut bad = group.clone();
        bad[i] ^= 1;
        assert!(check(&bad).is_err());
    }
    let witness = MAP.bytes_vec("witness");
    let open = |wire: &[u8]| Directory::open(12, root, pop.clone(), &[owner], wire);
    for i in [0, 8, 153, 217, witness.len() - 1] {
        let mut bad = witness.clone();
        bad[i] ^= 1;
        assert!(open(&bad).is_err());
        assert!(open(&witness[..i]).is_err());
    }
    assert!(open(&[witness.as_slice(), &[0]].concat()).is_err());
}

#[test]
fn proof_replays_the_same_batch_across_distinct_and_missing_targets() {
    let mut tree = Directory::default();
    let owner = Identity::from_bytes(KEYS.bytes("id"));
    let peer = Identity::from_bytes(CLIENT.bytes("peer_id"));
    let mut ids = [owner, peer];
    ids.sort();
    let events = [
        EVENTS.bytes_vec("rotate"),
        CLIENT.bytes_vec("peer_publish"),
        EVENTS.bytes_vec("initial"),
        EVENTS.bytes_vec("rotate"),
        CLIENT.bytes_vec("peer_revoke"),
        EVENTS.bytes_vec("revoke"),
    ];
    assert!(tree.witness_proof(&[peer, peer]).is_err());
    assert!(tree.witness_proof(&[ids[1], ids[0]]).is_err());
    for raw in events {
        let proof = tree.witness_proof(&ids).unwrap();
        let mut witness = Directory::open(
            tree.size(),
            tree.root(),
            tree.population().clone(),
            &ids,
            &proof,
        )
        .unwrap();
        let verified = Event::parse(&raw).unwrap().verify().unwrap();
        assert_eq!(tree.append(&verified), witness.append(&verified));
        assert_eq!(tree.root(), witness.root());
        assert_eq!(tree.population(), witness.population());
        for id in ids {
            assert_eq!(tree.leaf(id), witness.leaf(id));
        }
    }
}
