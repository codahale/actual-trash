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
