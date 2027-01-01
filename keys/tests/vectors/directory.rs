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
    for tag in [0, 4, 255] {
        assert!(Event::size_for_tag(tag).is_err());
        assert!(Event::decode(&[tag]).is_err());
    }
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

use crate::support::CLIENT;
use actual_trash_keys::directory::{Directory, Population, Prefix, Summary, verify_group};
use verified_garbage::hashes::sha512::Sha512;

const MAP: Vector = Vector(include_str!("../../../vectors/directory.txt"));

fn root(key: &str) -> Summary {
    let bytes = MAP.bytes::<88>(key);
    Summary {
        modified: u64::from_be_bytes(bytes[..8].try_into().unwrap()),
        pair: [
            u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            u64::from_be_bytes(bytes[16..24].try_into().unwrap()),
        ],
        digest: bytes[24..].try_into().unwrap(),
    }
}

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
    // Owner and peer occupy opposite halves. A search in the owner's
    // half ends at the singleton, even for several targets at once.
    let mut neighbor = *owner.as_bytes();
    neighbor[63] ^= 1;
    let missing = Identity::from_bytes(neighbor);
    let mut ids = [peer, owner, missing];
    ids.sort();
    for (name, targets) in [("displaced", &[missing][..]), ("multi", &ids[..])] {
        let wire = MAP.bytes_vec(name);
        assert_eq!(directory.witness_proof(targets).unwrap(), wire);
        let opened = Directory::open(
            directory.size(),
            directory.root(),
            directory.population().clone(),
            targets,
            &wire,
        )
        .unwrap();
        assert_eq!(opened.leaf(missing), Ok(Leaf::empty(missing)));
        for id in [peer, owner] {
            if targets.contains(&id) {
                assert_eq!(opened.leaf(id), directory.leaf(id));
            } else {
                assert_eq!(opened.leaf(id), Err(Error::InvalidProof));
            }
        }
    }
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
fn singleton_above_the_split_and_expansion() {
    // The first history is alone in the left half. Every subsequent
    // history is on the right, including the one that triggers split 2.
    let root = root("split_root");
    let population = Population::new(1600, 1600).unwrap();
    let zero = Identity::from_bytes([0; 64]);
    let group = Prefix::new(zero, 0).unwrap();
    let buckets = verify_group(
        1600,
        root,
        &population,
        group,
        &MAP.bytes_vec("split_group"),
    )
    .unwrap();
    assert_eq!(buckets.len(), 4);
    assert_eq!(buckets[0].positions(), [1, 0, 0]);
    assert_eq!(buckets[1].positions(), [0; 3]);
    // Each child retains its three newest positions across the split.
    assert_eq!(buckets[2].positions(), [1599, 1596, 1593]);
    assert_eq!(buckets[3].positions(), [1600, 1598, 1597]);
    let history = |id: Identity, position: u64| Leaf {
        modified: position,
        head: Sha512::digest(&position.to_be_bytes()),
        ..Leaf::empty(id)
    };
    let mut openings = buckets[0].openings();
    let wire = MAP.bytes_vec("split_first");
    assert_eq!(wire, 2u16.to_be_bytes());
    let mut input = wire.as_slice();
    openings.verify(&history(zero, 1), &mut input).unwrap();
    assert!(input.is_empty());
    assert_eq!(openings.newest_remaining(), 0);

    let peer = Identity::from_bytes(CLIENT.bytes("peer_id"));
    let mut last = Sha512::digest(&1600u64.to_be_bytes());
    last[0] |= 0x80;
    let last = Identity::from_bytes(last);
    let mut tree = Directory::open(
        1600,
        root,
        population,
        &[peer, last],
        &MAP.bytes_vec("split_witness"),
    )
    .unwrap();
    assert_eq!(tree.leaf(peer), Ok(Leaf::empty(peer)));
    assert_eq!(tree.leaf(last), Ok(history(last, 1600)));
    assert_eq!(tree.leaf(zero), Err(Error::InvalidProof));
    let raw = CLIENT.bytes_vec("peer_publish");
    tree.append(&Event::parse(&raw).unwrap().verify().unwrap())
        .unwrap();
    check_root("split_after_peer", tree.root());
}

#[test]
fn reject_malformed_or_inconsistent_proofs() {
    let owner = Identity::from_bytes(KEYS.bytes("id"));
    let prefix = Prefix::new(owner, 0).unwrap();
    let root = root("root_peer");
    let pop = Population::new(2, 12).unwrap();
    let group = MAP.bytes_vec("group");
    let check = |wire: &[u8]| verify_group(12, root, &pop, prefix, wire);
    for n in 0..group.len() {
        assert_eq!(check(&group[..n]).unwrap_err(), Error::Malformed);
    }
    for i in 0..group.len() {
        let mut bad = group.clone();
        bad[i] ^= 1;
        assert!(check(&bad).is_err());
    }
    let witness = MAP.bytes_vec("witness");
    let open = |wire: &[u8]| Directory::open(12, root, pop.clone(), &[owner], wire);
    for i in 0..witness.len() {
        let mut bad = witness.clone();
        bad[i] ^= 1;
        assert!(open(&bad).is_err());
        assert_eq!(open(&witness[..i]).err(), Some(Error::Malformed));
    }
    assert_eq!(
        open(&[witness.as_slice(), &[0]].concat()).err(),
        Some(Error::Malformed)
    );
    let mut bad = witness;
    // The owner's revoked prior is 153 bytes, followed by the root tag.
    bad[153] = 0xff;
    assert_eq!(open(&bad).err(), Some(Error::Malformed));
    // This proves the absence of the owner's neighbor. The same wire and
    // root cannot prove the absence of the displaced identity itself.
    assert_eq!(
        open(&MAP.bytes_vec("displaced")).err(),
        Some(Error::InvalidProof)
    );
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
