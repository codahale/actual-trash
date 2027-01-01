use super::{EVENTS, mldsa_sign_with_rnd};
use actual_trash_keys::{
    Event, Identity, SigningRequest,
    certificate::{Body, CosignResponse, Error, Pins, Signature, validate_batch},
    directory::{Directory, Leaf, Population, Prefix, Summary, Value, verify_group},
    tlog::{Frontier, leaf_hash},
};
use std::collections::BTreeMap;
use verified_garbage::mldsa87::SigningKey87;

use crate::support::certificates::{DATA, KEYS, LOG, expected, history, pins, validation_data};

#[test]
fn certificate_quorum_order_and_freshness() {
    let pins = pins();
    assert_eq!(pins.max_catchup_len(), 31472);
    for n in [0, 12] {
        for (name, len, bitmap) in [("quorum", 18765, 0xe0), ("all", 23400, 0xf0)] {
            let bytes = DATA.bytes_vec(&format!("{name}_{n}"));
            let offset = Body::SIZE + size_of::<Signature>();
            assert_eq!(bytes.len(), len);
            assert_eq!(bytes[offset], bitmap);
            let cert = pins.verify(&bytes).unwrap();
            assert_eq!(cert.body().encode(), DATA.bytes_vec(&format!("body_{n}")));
            assert_eq!(cert.as_bytes(), bytes);
            assert_eq!(cert.observed_at(199), None);
            assert_eq!(cert.observed_at(200), Some(100));
            assert_eq!(cert.observed_at(400), Some(100));
            assert_eq!(cert.observed_at(401), None);
            assert_eq!(cert.observed_at(460), None);
            assert_eq!(cert.observed_at(u64::MAX), None);
            assert_eq!(
                pins.assemble(cert.body(), cert.signature(), cert.replies())
                    .unwrap(),
                bytes
            );
            for index in [0, 136, offset - 1, offset, offset + 1, len - 1] {
                let mut bad = bytes.clone();
                bad[index] ^= 1;
                assert!(pins.verify(&bad).is_err());
            }
            let mut bad = bytes.clone();
            bad[offset + 1..offset + 1 + 2 * CosignResponse::SIZE]
                .rotate_left(CosignResponse::SIZE);
            assert_eq!(
                pins.verify(&bad).unwrap_err(),
                Error::InvalidWitnessSignature
            );
            assert!(pins.verify(&bytes[..len - 1]).is_err());
            let mut bad = bytes.clone();
            bad.push(0);
            assert!(pins.verify(&bad).is_err());
            bad[offset] = 0xc0;
            bad.truncate(offset + 1 + 2 * CosignResponse::SIZE);
            assert_eq!(pins.verify(&bad).unwrap_err(), Error::InsufficientWitnesses);
        }
    }
    let mut extra = DATA.bytes_vec("all_0");
    let mut wrong = extra.clone();
    wrong[0] ^= 1;
    wrong[143] = 1;
    assert_eq!(pins.verify(&wrong).unwrap_err(), Error::WrongLog);
    *extra.last_mut().unwrap() ^= 1;
    assert_eq!(
        pins.verify(&extra).unwrap_err(),
        Error::InvalidWitnessSignature
    );
}

#[test]
fn catchup_defers_only_the_local_witness() {
    let pins = pins();
    let bytes = DATA.bytes_vec("quorum_12");
    let cert = pins.verify(&bytes).unwrap();
    let base = cert.body();
    let absent = Identity::from(&KEYS[3]);
    let checked = pins.check_catchup(&bytes, absent, 12, Some(base)).unwrap();
    assert_eq!(checked.body(), base);
    assert_eq!(checked.signature(), cert.signature());
    assert!(checked.own().is_none());

    let offset = Body::SIZE + size_of::<Signature>() + pins.bitmap_len();
    for (i, key) in KEYS[..3].iter().enumerate() {
        let own = Identity::from(key);
        let checked = pins.check_catchup(&bytes, own, 12, None).unwrap();
        let reply = checked.own().unwrap();
        assert_eq!(reply, cert.replies()[&own]);
        checked.body().verify_reply(key, reply).unwrap();

        let mut corrupt = bytes.clone();
        corrupt[offset + i * CosignResponse::SIZE] ^= 1;
        let deferred = pins.check_catchup(&corrupt, own, 12, Some(base)).unwrap();
        assert_eq!(
            deferred.body().verify_reply(key, deferred.own().unwrap()),
            Err(Error::InvalidWitnessSignature)
        );
        assert_eq!(
            pins.verify(&corrupt).unwrap_err(),
            Error::InvalidWitnessSignature
        );
        assert_eq!(
            pins.check_catchup(&corrupt, absent, 12, None).unwrap_err(),
            Error::InvalidWitnessSignature
        );
    }
}

#[test]
fn catchup_checks_the_policy_quorum_and_exact_base() {
    let pins = pins();
    let bytes = DATA.bytes_vec("all_12");
    let own = Identity::from(&KEYS[0]);
    let check =
        |data: &[u8], id, size, renewal| pins.check_catchup(data, id, size, renewal).unwrap_err();
    assert_eq!(
        check(&bytes, Identity::from(&*LOG), 12, None),
        Error::InvalidPolicy
    );
    assert_eq!(check(&bytes, own, 11, None), Error::InvalidBody);
    let conflicting = body(12, 12, 2);
    assert_eq!(
        check(&bytes, own, 12, Some(&conflicting)),
        Error::InvalidBody
    );
    let offset = Body::SIZE + size_of::<Signature>();
    let mut bad = bytes.clone();
    bad[offset - 1] ^= 1;
    assert_eq!(check(&bad, own, 12, None), Error::InvalidLogSignature);
    let mut bad = bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(check(&bad, own, 12, None), Error::InvalidWitnessSignature);
    bad[offset] = 0xc0;
    bad.truncate(offset + 1 + 2 * CosignResponse::SIZE);
    assert_eq!(check(&bad, own, 12, None), Error::InsufficientWitnesses);
    bad.push(0);
    assert_eq!(check(&bad, own, 12, None), Error::Malformed);
}

fn body(size: u64, modified: u64, count: u64) -> Body {
    Body::from_parts(
        Identity::from(&*LOG),
        size,
        [77; 64],
        Summary {
            modified,
            pair: [modified - 1, if count > 2 { modified - 2 } else { 0 }],
            digest: [88; 64],
        },
        Population::new(count, modified).unwrap(),
    )
    .unwrap()
}

#[test]
fn successor_and_extension_are_independent() {
    let genesis = Body::genesis(&LOG);
    let frontier = Frontier::default();
    let mut invalid = genesis.encode();
    for i in [71, 72, 143, 151, 159, 160, 231] {
        invalid[i] ^= 1;
        assert!(Body::parse(&invalid).is_err());
        invalid[i] ^= 1;
    }
    let old = body(1000, 999, 800);
    assert_eq!(Body::parse(&old.encode()), Ok(old.clone()));
    assert_eq!(old.check_successor(&old), Ok(()));
    assert_eq!(
        body(999, 999, 800).check_successor(&old),
        Err(Error::Rollback)
    );
    assert_eq!(
        body(1000, 998, 800).check_successor(&old),
        Err(Error::Equivocation)
    );
    for bad in [
        body(1001, 1001, 799),
        body(1001, 1001, 802),
        body(1001, 1000, 800),
        body(1001, 999, 801),
    ] {
        assert_eq!(bad.check_successor(&old), Err(Error::InvalidBody));
    }
    assert!(body(1001, 999, 800).check_successor(&old).is_ok());
    assert!(old.check_successor(&body(950, 900, 799)).is_ok());
    assert!(old.check_successor(&body(899, 899, 799)).is_ok());
    assert!(old.check_successor(&genesis).is_ok());
    assert!(old.extend(&genesis, &frontier, &[]).is_err());
    let bytes = DATA.bytes_vec("body_1");
    let first = Body::parse(&bytes).unwrap();
    let root = leaf_hash(&EVENTS.bytes_vec("rotate"));
    let extended = first.extend(&genesis, &frontier, &[root]).unwrap();
    assert!(first.extend(&genesis, &extended, &[root]).is_err());
    assert_eq!(first.extend(&first, &extended, &[]).unwrap(), extended);
    assert!(first.extend(&first, &extended, &[root]).is_err());
    assert!(Body::parse(&old.encode()[..231]).is_err());
    for (offset, value) in [
        (144, 999u64), // second position equals the maximum
        (152, 998),    // third position equals the second
        (152, 0),      // too few positions for the population
        (224, 2),      // too many positions for the population
        (224, 1000),   // population exceeds the maximum
    ] {
        let mut broken = old.encode();
        broken[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
        assert!(Body::parse(&broken).is_err());
    }
}

#[test]
fn policy_bounds_and_maximum_certificate() {
    // KEYS.md §10.2 allows a full path for each distinct target. A
    // displaced singleton has a longer terminal but only an 8-byte prior.
    let present = 217 + 512 * (1 + 1 + 88) + 1;
    let displaced = 8 + 511 * (1 + 1 + 88) + 1 + 152;
    assert_eq!((present, displaced), (46_298, 46_151));
    let allowance = Event::MAX_SIZE + present.max(displaced);
    assert_eq!(allowance, 55_159);
    let check_capacity = |budget: usize, count: usize, spare: usize| {
        assert_eq!(budget, count * allowance + spare);
        assert!((count + 1) * allowance > budget);
    };
    for (k, f) in [(0, 0), (2, 0), (3, 2), (5, 0), (4, 4)] {
        assert!(Pins::new(&LOG, &*KEYS, k, f).is_err());
    }
    assert!(Pins::new(&LOG, [&*LOG], 1, 0).is_err());
    assert!(Pins::new(&LOG, [&KEYS[0]; 2], 2, 0).is_err());
    let largest = body(u64::MAX, u64::MAX, u64::MAX);
    assert_eq!(largest.encode().len(), 232);
    assert_eq!(largest.timestamped(0).len(), 240);
    assert_eq!(pins().validation_budget(), 67_072_524);
    check_capacity(pins().validation_budget(), 1_215, 54_339);
    let log = SigningKey87::from_seed(&[4; 32]).unwrap();
    let body = Body::from_parts(
        Identity::from(log.verifying_key()),
        u64::MAX,
        *largest.log_root(),
        largest.directory_root(),
        largest.population().clone(),
    )
    .unwrap();
    let signature = mldsa_sign_with_rnd(&log, Body::LOG_CONTEXT, &body.encode(), &[11; 32]);
    let witnesses: Vec<_> = (0..=255u8)
        .map(|i| {
            let mut seed = [33; 32];
            seed[0] = i;
            SigningKey87::from_seed(&seed).unwrap()
        })
        .collect();
    let keys: Vec<_> = witnesses.iter().map(SigningKey87::verifying_key).collect();
    assert!(
        Pins::new(
            log.verifying_key(),
            keys.iter().copied().chain([&KEYS[0]]),
            256,
            0
        )
        .is_err()
    );
    for (n, width) in [(8, 1), (9, 2), (256, 32)] {
        let p = Pins::new(log.verifying_key(), keys[..n].iter().copied(), n, 0).unwrap();
        assert_eq!(p.bitmap_len(), width);
    }
    let pins = Pins::new(log.verifying_key(), keys, 256, 0).unwrap();
    assert_eq!(pins.validation_budget(), 65_904_473);
    assert_eq!(pins.max_catchup_len(), 1_199_523);
    check_capacity(pins.validation_budget(), 1_194, 44_627);
    let message = body.timestamped(300);
    let signed: Vec<_> = witnesses
        .iter()
        .map(|sk| {
            let mut reply = 300u64.to_be_bytes().to_vec();
            reply.extend_from_slice(
                mldsa_sign_with_rnd(sk, Body::WITNESS_CONTEXT, &message, &[7; 32]).as_slice(),
            );
            (Identity::from(sk.verifying_key()), reply)
        })
        .collect();
    let replies = signed
        .iter()
        .map(|(id, raw)| (*id, CosignResponse::parse(raw).unwrap()))
        .collect();
    let bytes = pins.assemble(&body, &signature, &replies).unwrap();
    assert_eq!(bytes.len(), 1_191_451);
    assert_eq!(pins.max_certificate_len(), bytes.len());
    let cert = pins.verify(&bytes).unwrap();
    assert_eq!(cert.observed_at(600), Some(300));
    assert_eq!(cert.replies().len(), 256);
}

fn lookup(tree: &Directory, body: &Body) -> BTreeMap<Identity, Leaf> {
    let group = Prefix::new(body.log_id(), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let buckets = verify_group(
        body.tree_size(),
        body.directory_root(),
        body.population(),
        group,
        &proof,
    )
    .unwrap();
    let mut found = BTreeMap::new();
    for bucket in buckets {
        let mut server = bucket.openings();
        let mut client = bucket.openings();
        while let Some((leaf, wire)) = tree.next_opening(&mut server).unwrap() {
            let mut input = wire.as_slice();
            client.verify(&leaf, &mut input).unwrap();
            assert!(input.is_empty());
            assert!(found.insert(leaf.id, leaf).is_none());
        }
        assert_eq!(client.newest_remaining(), 0);
    }
    found
}

#[test]
fn every_batch_boundary_matches_independent_bodies_and_lookups() {
    let events = history();
    let owner = Event::parse(&events[0]).unwrap().identity();
    let peer = Event::parse(events.last().unwrap()).unwrap().identity();
    let missing = Identity::from_bytes([17; 64]);
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    let mut states = vec![(tree.clone(), frontier.clone())];
    for raw in &events {
        frontier.append(leaf_hash(raw)).unwrap();
        tree.append(&Event::parse(raw).unwrap().verify().unwrap())
            .unwrap();
        states.push((tree.clone(), frontier.clone()));
    }
    for (start, (tree, base)) in states.iter().enumerate() {
        let body = expected(start);
        assert_eq!(Body::from_replay(body.log_id(), base, tree).unwrap(), body);
        let entries = lookup(tree, &body);
        for id in [owner, peer, missing] {
            let actual = entries.get(&id).copied().unwrap_or_else(|| Leaf::empty(id));
            assert_eq!(actual, tree.leaf(id).unwrap());
        }
        if start == 1 {
            assert_eq!(entries[&owner].value, Value::Absent);
            assert_eq!(entries[&owner].modified, 1);
        } else if start == events.len() {
            assert!(matches!(entries[&owner].value, Value::Revoked { .. }));
            assert!(matches!(entries[&peer].value, Value::Active { .. }));
        }
        // Every partition consists of these consecutive subintervals.
        for end in start + 1..=events.len() {
            let wire = validation_data(tree, &events[start..end]);
            let next = validate_batch(&body, base, &expected(end), &wire).unwrap();
            assert_eq!(next, states[end].1);
        }
    }
}

#[test]
fn reject_bad_batches_in_verification_order() {
    let mut events = history();
    let genesis = expected(0);
    let tree = Directory::default();
    let frontier = Frontier::default();
    let validate = |target, data: &[u8]| validate_batch(&genesis, &frontier, target, data);
    let first = expected(1);
    let mut wire = validation_data(&tree, &events[..1]);
    let n = events[0].len();
    // The genesis witness is an absent prior followed by EMPTY. An
    // unknown tag is malformed, while MATCH contradicts the prior.
    assert_eq!(wire[n..], [0; 9]);
    wire[n + 8] = 0xff;
    assert_eq!(validate(&first, &wire), Err(Error::Malformed));
    wire[n + 8] = 3;
    assert_eq!(validate(&first, &wire), Err(Error::InvalidProof));
    wire[n + 8] = 0;
    for len in [0, n - 1, n, n + 7, wire.len() - 1] {
        assert_eq!(validate(&first, &wire[..len]), Err(Error::Malformed));
    }
    wire.push(0);
    assert_eq!(validate(&first, &wire), Err(Error::Malformed));
    wire.pop();
    wire[n - 1] ^= 1;
    assert_eq!(validate(&first, &wire), Err(Error::InvalidLogRoot));
    let target = Body::from_parts(
        first.log_id(),
        1,
        leaf_hash(&wire[..n]),
        first.directory_root(),
        first.population().clone(),
    )
    .unwrap();
    assert_eq!(validate(&target, &wire), Err(Error::InvalidEvent));
    wire[0] = 0;
    assert_eq!(validate(&target, &wire), Err(Error::Malformed));

    let mut tree = tree;
    let mut frontier = frontier;
    tree.append(&Event::parse(&events[0]).unwrap().verify().unwrap())
        .unwrap();
    frontier.append(leaf_hash(&events[0])).unwrap();
    let next = expected(2);
    let mut tail = validation_data(&tree, &events[1..2]);
    let check = |body| validate_batch(&first, &frontier, body, &tail);
    assert!(check(&next).is_ok());
    let substituted = Body::from_parts(
        first.log_id(),
        2,
        *next.log_root(),
        first.directory_root(),
        first.population().clone(),
    )
    .unwrap();
    assert_eq!(check(&substituted), Err(Error::InvalidBody));
    for i in [events[1].len() + 9, tail.len() - 2] {
        tail[i] ^= 1;
        assert_eq!(
            validate_batch(&first, &frontier, &next, &tail),
            Err(Error::InvalidProof)
        );
        tail[i] ^= 1;
    }
    events.swap(1, 2);
    assert_eq!(
        validate_batch(
            &first,
            &frontier,
            &expected(3),
            &validation_data(&tree, &events[1..3])
        ),
        Err(Error::InvalidLogRoot)
    );
    assert_eq!(frontier.size(), 1);
    assert_eq!(tree.root(), first.directory_root());
}

#[test]
fn checkpoint_split_during_direct_validation() {
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    for i in 0..799u64 {
        let mut seed = [55; 32];
        seed[..8].copy_from_slice(&i.to_be_bytes());
        let sk = SigningKey87::from_seed(&seed).unwrap();
        let request = SigningRequest::revoke(sk.verifying_key());
        let signature = mldsa_sign_with_rnd(&sk, request.context(), request.message(), &[18; 32]);
        let raw = request.finish(&signature).unwrap();
        tree.append(&Event::parse(&raw).unwrap().verify().unwrap())
            .unwrap();
        frontier.append(leaf_hash(&raw)).unwrap();
    }
    let base = Body::from_replay(Identity::from(&*LOG), &frontier, &tree).unwrap();
    let events = history();
    let tail = validation_data(&tree, &events);
    let mut next = frontier.clone();
    for raw in &events {
        tree.append(&Event::parse(raw).unwrap().verify().unwrap())
            .unwrap();
        next.append(leaf_hash(raw)).unwrap();
    }
    let target = Body::from_replay(base.log_id(), &next, &tree).unwrap();
    assert_eq!(target.population().depth(), 1);
    assert_eq!(target.population().count(), 801);
    assert_eq!(
        validate_batch(&base, &frontier, &target, &tail).unwrap(),
        next
    );
    let mut bad = target.encode();
    bad[224..].copy_from_slice(&800u64.to_be_bytes());
    let altered = Body::parse(&bad).unwrap();
    assert!(altered.check_successor(&base).is_ok());
    assert_eq!(
        validate_batch(&base, &frontier, &altered, &tail),
        Err(Error::InvalidBody)
    );
    assert_eq!(lookup(&tree, &target).len(), 801);
}
