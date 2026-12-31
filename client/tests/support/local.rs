//! Offline owner histories for property tests and fuzzing.
use crate::store::{self, Fixture, contact, owner, pins, reopen};
use actual_trash_client::{
    KeyUse,
    thin::{ClientStore, Error, Flags, Publication, StoredSigner},
};
use actual_trash_keys::{
    EncapsulationKey1024 as Key, Event, Identity, VerifyingKey87, leaf_hash, tlog::Hash,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};
use tempfile::tempdir;
use verified_garbage::hashes::sha512::Sha512;

pub fn public(raw: &[u8]) -> Option<Box<Key>> {
    Event::parse(raw)
        .unwrap()
        .verify()
        .unwrap()
        .encapsulation_key()
        .cloned()
        .map(Box::new)
}

/// Compare independently retained proposals with the exact retry, receiver
/// and permanent authorization sets. Deletion and recovery do not undo a
/// previously released signature. Competing proposals can coexist.
pub fn check_lifecycle(ops: &[u8]) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let id = store.generate_identity().unwrap();
    let signer = store.signer(id).unwrap();
    let key = signer.software().unwrap();
    let mut authorized = BTreeSet::new();
    let mut retries = BTreeMap::new();
    let mut receivers = BTreeMap::new();
    let mut retention = 2;
    let mut recovery = false;
    let mut revoked = false;
    for (step, &op) in ops.iter().enumerate() {
        match (op & 127) % 12 {
            0..=4 => {
                let rotate = (op & 127) % 12 <= 2;
                let choice = if rotate {
                    Publication::Rotate
                } else {
                    Publication::SigningOnly
                };
                let result = store.prepare_publish(key, choice);
                if revoked {
                    assert!(matches!(result, Err(Error::Revoked)));
                } else if recovery {
                    assert!(matches!(result, Err(Error::Restricted)));
                } else {
                    let raw = result.unwrap();
                    let event = Event::parse(&raw).unwrap();
                    assert_eq!(event.identity(), id);
                    assert_eq!(event.publication(), Some((0, &[0; 64])));
                    let hash = leaf_hash(&raw);
                    let ek = public(&raw);
                    assert_eq!(ek.is_some(), rotate);
                    if let Some(ek) = ek {
                        receivers.insert(hash, ek);
                    }
                    authorized.insert(hash);
                    retries.insert(hash, raw);
                }
            }
            5 | 6 => {
                let index = usize::from(op >> 4) % receivers.len().max(1);
                if let Some((&hash, ek)) = receivers.iter().nth(index) {
                    store.discard_receiver(id, ek).unwrap();
                    assert!(matches!(
                        store.discard_receiver(id, ek),
                        Err(Error::MissingReceiver)
                    ));
                    retries.remove(&hash);
                    receivers.remove(&hash);
                }
            }
            7 => {
                retention = op >> 4;
                assert_eq!(store.set_retention(id, retention).unwrap(), 0);
                assert_eq!(store.prune_retired(id).unwrap(), 0);
            }
            8 => {
                store.begin_recovery(id).unwrap();
                recovery = true;
            }
            9 => {
                let cert = store.revoke_certificate(key).unwrap();
                if op & 64 != 0 {
                    store.activate_revoke(id, cert.as_bytes()).unwrap();
                    revoked = true;
                }
            }
            10 => assert_eq!(store.import_identity(key.seed()).unwrap(), id),
            _ => {
                let backup = store.export_authorizations(id).unwrap();
                assert_eq!(store.import_authorizations(id, &backup).unwrap(), 0);
            }
        }
        if op & 128 != 0 || step + 1 == ops.len() {
            store = reopen(&path);
        }
        let own = &store.owners()[&id];
        assert_eq!(own.recovery, recovery);
        assert_eq!(store.revocation(id).is_some(), revoked);
        assert_eq!(store.retention(id).unwrap(), retention);
        assert!(own.publications.keys().eq(authorized.iter()));
        assert!(own.publications.values().all(|flags| *flags
            == Flags {
                authorized: true,
                ..Flags::default()
            }));
        assert!(store.retry_hashes(id).unwrap().iter().eq(retries.keys()));
        assert_eq!(own.receiver_keys().count(), receivers.len());
        for (key, role) in own.receiver_keys() {
            assert_eq!(role, KeyUse::Pending);
            assert!(receivers.values().any(|k| k.as_ref() == key));
        }
        if let Some((hash, bytes)) = retries.first_key_value() {
            match store.retry(id, *hash) {
                Err(Error::Revoked) => assert!(revoked),
                Err(Error::Restricted) => assert!(recovery && !revoked),
                Ok(raw) => {
                    assert!(!recovery && !revoked);
                    assert_eq!(&raw, bytes);
                }
                other => panic!("unexpected retry {other:?}"),
            }
        }
    }
}

pub fn backup(hashes: impl IntoIterator<Item = Hash>) -> Vec<u8> {
    let mut out = b"ATKA\x01".to_vec();
    out.extend(Identity::from(pins().log.0).as_bytes());
    out.extend(owner().as_bytes());
    for hash in hashes {
        out.extend(hash);
    }
    out.extend(Sha512::digest(&out));
    out
}

pub fn check_authorizations(mode: u8, data: &[u8]) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("restore");
    let mut store = store::create(&path);
    let hashes: BTreeSet<_> = data.iter().map(|&b| [b; 64]).collect();
    let mut bytes = backup(hashes.iter().copied());
    let action = mode & 7;
    match action {
        1 => {
            bytes.pop();
        }
        2 => bytes.push(mode),
        3..=5 => {
            let at = [0, 5, 69][usize::from(action - 3)];
            bytes[at] ^= 1;
            let len = bytes.len() - 64;
            let digest = Sha512::digest(&bytes[..len]);
            bytes[len..].copy_from_slice(&digest);
        }
        6 => {
            let index = bytes.len() - 1 - usize::from(mode >> 3);
            bytes[index] ^= 1;
        }
        7 => reopen(&path).pin_contact("peer", contact()).unwrap(),
        _ => {}
    }
    let result = store.import_authorizations(owner(), &bytes);
    let mut restored = reopen(&path);
    if action != 0 {
        if action == 7 {
            assert!(matches!(result, Err(Error::Stale)));
            assert_eq!(restored.contacts()["peer"], contact());
        } else {
            assert!(matches!(result, Err(Error::InvalidBackup)));
        }
        assert!(restored.owners()[&owner()].publications.is_empty());
    } else {
        assert_eq!(result.unwrap(), hashes.len());
        assert!(
            restored.owners()[&owner()]
                .publications
                .keys()
                .eq(hashes.iter())
        );
        assert_eq!(restored.export_authorizations(owner()).unwrap(), bytes);
        assert_eq!(restored.import_authorizations(owner(), &bytes).unwrap(), 0);
    }
    assert!(restored.owners()[&owner()].recovery);
}

static TEMPLATE: LazyLock<(Fixture, Identity, Box<VerifyingKey87>)> = LazyLock::new(|| {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local");
    let mut store = ClientStore::create(&path, pins()).unwrap();
    let id = store.generate_identity().unwrap();
    store.pin_contact("peer", contact()).unwrap();
    let signer = store.signer(id).unwrap();
    let key = signer.software().unwrap();
    store.prepare_publish(key, Publication::Rotate).unwrap();
    (
        Fixture::read(&path),
        id,
        Box::new(key.verifying_key().clone()),
    )
});

/// Probe private key and device record validation with a correct envelope.
pub fn check_records(input: &[u8]) {
    let (&op, data) = input.split_first().unwrap_or((&0, &[]));
    let (template, id, vk) = &*TEMPLATE;
    let mut f = template.clone();
    let payload = &mut f.payload;
    let mode = op % 20;
    let pos = usize::from(data.first().copied().unwrap_or(0)) % 32;
    let mask = data.last().copied().unwrap_or(1).max(1);
    // One pending key, one software signer. The receiver is the last field.
    let seed = payload.len() - 65;
    let key = seed - Key::SIZE;
    let signer = key - 8 - 1 - 33;
    let retry = signer - Event::MAX_SIZE;
    assert_eq!(payload[signer], 1);
    assert_eq!(
        &payload[retry + 1..retry + 1 + VerifyingKey87::SIZE],
        vk.as_bytes()
    );
    let mut name = "peer".to_owned();
    match mode {
        0 => payload[signer + 1 + pos] ^= mask,
        1 => payload[seed + pos] ^= mask,
        2 => payload.truncate(seed + pos),
        3 => payload[key + pos] ^= mask,
        4 => *payload.last_mut().unwrap() = 2,
        5 => payload[signer] = 0xff,
        6 => payload[key - 8..key].fill(255),
        7 => payload[18 + pos % 4] = 0,
        8 => payload[10..18].fill(255),
        9 => payload[retry + 1 + pos] ^= mask,
        10 => {
            name = format!("name-{data:x?}");
            payload.splice(
                10..22,
                (name.len() as u64)
                    .to_be_bytes()
                    .into_iter()
                    .chain(name.bytes()),
            );
        }
        11 => (),
        12 => payload[retry - 64 + pos] ^= mask,
        _ => {
            let enclave = matches!(mode, 13 | 14 | 18);
            let mut replacement = vec![if enclave { 3 } else { 2 }];
            replacement.extend(vk.as_bytes());
            if enclave {
                if mode == 13 {
                    replacement[pos + 1] ^= 1;
                }
                let body = match mode {
                    13 => &[1][..],
                    14 => &[],
                    _ => data,
                };
                replacement.extend((body.len() as u64).to_be_bytes());
                replacement.extend(body);
            } else {
                if mode != 15 {
                    replacement.extend(u32::from(mode != 17).to_be_bytes());
                }
                replacement.push(match mode {
                    16 => 0,
                    19 => mask,
                    _ => 0x9c,
                });
            }
            payload.splice(signer..signer + 33, replacement);
        }
    }
    let dir = tempdir().unwrap();
    f.save(dir.path());
    let result = ClientStore::open(dir.path(), pins());
    let valid = match mode {
        10 | 11 => true,
        18 => (1..=65536).contains(&data.len()),
        19 => matches!(mask, 0x82..=0x95 | 0x9a | 0x9c..=0x9e),
        _ => false,
    };
    if valid {
        let store = result.unwrap();
        assert_eq!(store.contacts()[&name], contact());
        assert_eq!(store.owners()[id].receiver_keys().count(), 1);
        match store.signer(*id).unwrap() {
            StoredSigner::Software(k) => {
                assert!(matches!(mode, 10 | 11));
                assert_eq!(k.verifying_key(), vk.as_ref());
            }
            StoredSigner::YubiKey {
                vk: key,
                serial,
                slot,
            } => {
                assert_eq!((mode, serial, slot), (19, 1, mask));
                assert_eq!(key, *vk);
            }
            StoredSigner::SecureEnclave(k) => {
                assert_eq!((mode, k.data_representation()), (18, data));
                assert_eq!(k.verifying_key(), vk.as_ref());
            }
        }
    } else {
        assert!(
            matches!(result, Err(Error::Corrupt)),
            "mode {mode} {:?}",
            result.err()
        );
    }
}
