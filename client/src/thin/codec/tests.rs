use super::*;
use actual_trash_identity::SigningKey87;
use actual_trash_keys::{SigningRequest, certificate::Body, tlog::Frontier};
use std::sync::LazyLock;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());
static OWNER: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[3; 32]).unwrap());

fn deployment() -> Deployment<'static> {
    Deployment {
        log: (LOG.verifying_key(), "https://log.test/"),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec!["https://dir.test/"],
    }
}

fn roundtrip(profile: &Profile) -> Profile {
    let bytes = encode(profile);
    let decoded = decode(&bytes, &deployment()).unwrap();
    assert_eq!(encode(&decoded).as_slice(), bytes.as_slice());
    decoded
}

fn corrupt(profile: &Profile) {
    assert!(matches!(
        decode(&encode(profile), &deployment()),
        Err(Error::Corrupt)
    ));
}

fn signed(request: SigningRequest<'_>) -> Vec<u8> {
    let sig = OWNER.sign(request.message(), request.context()).unwrap();
    request.finish(&sig).unwrap()
}

#[test]
fn counts_order_tags_and_contact_bindings_are_strict() {
    let mut p = Profile::default();
    let id = Identity::from([9; 64]);
    p.names.insert("a".into(), id);
    p.names.insert("b".into(), id);
    p.contacts.insert(id, Coverage::default());
    let mut bytes = encode(&p);
    let d = deployment();
    assert_eq!(roundtrip(&p).names, p.names);
    for i in 0..bytes.len() {
        assert!(matches!(decode(&bytes[..i], &d), Err(Error::Corrupt)));
    }
    bytes.push(0);
    assert!(decode(&bytes, &d).is_err());
    bytes.pop();
    bytes[18] = b'c'; // "c", "b" out of order
    assert!(decode(&bytes, &d).is_err());
    bytes[18] = b'b';
    assert!(decode(&bytes, &d).is_err());
    bytes[18] = b'a';
    bytes[1] = 2;
    assert!(decode(&bytes, &d).is_err());
    bytes[1] = 0;
    bytes[2..10].fill(0xff);
    assert!(decode(&bytes, &d).is_err());
    p.names.insert(" x".into(), id);
    corrupt(&p);
    p.names.clear();
    corrupt(&p);
    p.names.insert("x".into(), Identity::from([8; 64]));
    corrupt(&p);
}

#[test]
fn verified_times_need_a_committed_contact_or_owner_checkpoint() {
    let mut p = Profile::default();
    let id = Identity::from(OWNER.verifying_key());
    let mut empty = Coverage::default();
    empty.freshness.observed = Some(100);
    empty.freshness.local = Some(101);
    p.names.insert("contact".into(), id);
    p.contacts.insert(id, empty.clone());
    corrupt(&p);

    p.names.clear();
    p.contacts.clear();
    let owner = p.owners.entry(id).or_default();
    owner.recovery = true;
    owner.audit = empty;
    corrupt(&p);
}

#[test]
fn owner_certificates_are_shared_verified_and_independent_of_pin_repair() {
    let body = Body::genesis(LOG.verifying_key());
    let mut cert = body.encode();
    cert.extend(LOG.sign(&cert, Body::LOG_CONTEXT).unwrap());
    cert.push(0x80);
    cert.extend(50u64.to_be_bytes());
    cert.extend(
        WITNESS
            .sign(&body.timestamped(50), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let mut p = Profile::default();
    p.pin.highest = Some(3);
    p.pin.reset = true;
    p.pin.certificate = Some(cert.clone().into());
    p.pin.frontier = Some(Frontier::default());
    for n in [4, 5] {
        let id = Identity::from([n; 64]);
        let owner = p.owners.entry(id).or_default();
        owner.audit = Coverage {
            size: Some(0),
            entry: Some(Entry::empty(id)),
            freshness: Freshness {
                status: Some(Status::StaleCheckpoint),
                observed: Some(50),
                local: Some(55),
            },
        };
        owner.pending = 3;
        owner.checkpoint = Some(cert.clone().into());
    }
    let decoded = roundtrip(&p);
    assert!(decoded.pin.certificate.is_none() && decoded.pin.frontier.is_none());
    assert_eq!(decoded.pin.highest, Some(3));
    assert!(decoded.pin.reset);
    let [a, b] = [4, 5].map(|n| {
        decoded.owners[&Identity::from([n; 64])]
            .checkpoint
            .as_ref()
            .unwrap()
    });
    assert!(Arc::ptr_eq(a, b));
    assert!(encode(&p).len() < cert.len() * 2);
    let mut wrong = deployment();
    wrong.witnesses = vec![OWNER.verifying_key()];
    assert!(matches!(decode(&encode(&p), &wrong), Err(Error::Corrupt)));
    let id = Identity::from([4; 64]);
    p.owners.get_mut(&id).unwrap().audit.size = Some(1);
    corrupt(&p);
    p.owners.get_mut(&id).unwrap().audit.size = Some(0);
    p.owners.get_mut(&id).unwrap().pending = 4;
    corrupt(&p);

    // A checkpoint with no audit coverage is only valid during recovery.
    let owner = p.owners.get_mut(&id).unwrap();
    owner.pending = 0;
    owner.audit = Coverage::default();
    corrupt(&p);
    p.owners.get_mut(&id).unwrap().recovery = true;
    roundtrip(&p);
    p.owners.retain(|key, _| *key == id);
    p.pin.highest = None;
    corrupt(&p);
}

#[test]
fn keyring_and_exact_retry_are_bound_to_the_owner_and_authorization() {
    let id = Identity::from(OWNER.verifying_key());
    let dk = DecapsulationKey1024::from_seed(&[7; 64]).unwrap();
    let key = Box::new(dk.encapsulation_key().clone());
    let raw = signed(SigningRequest::publish(OWNER.verifying_key(), None, Some(&dk)).unwrap());
    let hash = leaf_hash(&raw);
    let mut p = Profile::default();
    let owner = p.owners.entry(id).or_default();
    owner.signer = Some(SavedSigner::Software(Zeroizing::new([3; 32])));
    owner.publications.entry(hash).or_default().authorized = true;
    owner.authorized_encryption = true;
    owner.retries.insert(hash, raw.clone());
    owner.receivers.push(Receiver {
        key: key.clone(),
        seed: Zeroizing::new(*dk.seed()),
        retired: None,
    });
    assert_eq!(roundtrip(&p).owners[&id].retries[&hash], raw);

    let mut bad = p.clone();
    bad.owners.get_mut(&id).unwrap().authorized_encryption = false;
    corrupt(&bad);
    let mut bad = p.clone();
    bad.owners.get_mut(&id).unwrap().receivers[0].seed[0] ^= 1;
    corrupt(&bad);
    bad.owners.get_mut(&id).unwrap().receivers.clear();
    corrupt(&bad);
    let mut bad = p.clone();
    bad.owners.get_mut(&id).unwrap().publications.clear();
    corrupt(&bad);

    // A contact can be ahead of the completed owner audit at the same ID.
    let mut leaf = Leaf::empty(id);
    leaf.apply(0, &Event::parse(&raw).unwrap().verify().unwrap())
        .unwrap();
    p.pin.highest = Some(1);
    p.names.insert("self".into(), id);
    p.owners.get_mut(&id).unwrap().pending = 1;
    p.contacts.insert(
        id,
        Coverage {
            size: Some(1),
            entry: Some(Entry {
                leaf,
                key: Some(key),
            }),
            freshness: Freshness {
                status: Some(Status::Verified),
                observed: Some(0),
                local: Some(0),
            },
        },
    );
    assert_eq!(roundtrip(&p).contacts, p.contacts);
    p.contacts.get_mut(&id).unwrap().freshness.local = None;
    corrupt(&p);
    p.contacts.get_mut(&id).unwrap().freshness.local = Some(0);
    let other = DecapsulationKey1024::from_seed(&[8; 64]).unwrap();
    p.contacts.get_mut(&id).unwrap().entry.as_mut().unwrap().key =
        Some(Box::new(other.encapsulation_key().clone()));
    corrupt(&p);
}

#[test]
fn hardware_metadata_and_key_identity_are_checked_without_device_access() {
    let id = Identity::from(OWNER.verifying_key());
    let vk = Box::new(OWNER.verifying_key().clone());
    let mut p = Profile::default();
    p.owners.entry(id).or_default().signer = Some(SavedSigner::Token(vk.clone(), 123, 0x9c));
    roundtrip(&p);
    p.owners.get_mut(&id).unwrap().signer = Some(SavedSigner::Token(vk.clone(), 0, 0x9c));
    corrupt(&p);
    p.owners.get_mut(&id).unwrap().signer =
        Some(SavedSigner::Enclave(vk, Zeroizing::new(vec![1, 2])));
    roundtrip(&p);
    p.owners.get_mut(&id).unwrap().signer = Some(SavedSigner::Software(Zeroizing::new([1; 32])));
    corrupt(&p);
}

#[test]
fn surviving_alerts_and_revocations_do_not_need_a_completed_audit() {
    let id = Identity::from(OWNER.verifying_key());
    let raw = signed(SigningRequest::revoke(OWNER.verifying_key()));
    let mut p = Profile::default();
    p.revocations.insert(id, vec![]);
    corrupt(&p);
    p.revocations.insert(id, vec![raw.clone(), raw.clone()]);
    corrupt(&p);
    p.revocations.insert(id, vec![raw.clone()]);
    assert_eq!(roundtrip(&p).revocations[&id], [raw]);
    p.pin.highest = Some(4);
    let owner = p.owners.entry(id).or_default();
    owner.recovery = true;
    let hash = [42; 64];
    owner.publications.insert(
        hash,
        Flags {
            included: true,
            effective: true,
            authorized: false,
        },
    );
    corrupt(&p);
    p.owners
        .get_mut(&id)
        .unwrap()
        .unresolved
        .extend([(0, hash), (2, hash)]);
    assert!(roundtrip(&p).owners[&id].restricted());
    p.owners
        .get_mut(&id)
        .unwrap()
        .publications
        .get_mut(&hash)
        .unwrap()
        .included = false;
    corrupt(&p);
    p.owners.clear();
    p.revocations.get_mut(&id).unwrap()[0][200] ^= 1;
    corrupt(&p);
}
