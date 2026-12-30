//! Shared offline key histories for recovery tests, properties and fuzzing.
use crate::store::files::{Block, Fixture};
use crate::{
    key_events::{HISTORY, KEYS, client::stream, log::Log, vector::Vector},
    store::pins,
};
use actual_trash_client::store::{ClientStore, Deployment, Error, Result, StoredSigner};
use actual_trash_messages::{DecapsulationKey1024 as Receiver, Identity};
use std::{assert_matches, path::Path, sync::LazyLock};
use tempfile::tempdir;

pub const LOCAL: Vector = Vector(include_str!("../../../vectors/client-local.txt"));

pub static KEYS_LOCAL: LazyLock<[Receiver; 2]> = LazyLock::new(|| {
    [0, 1].map(|i| Receiver::from_seed(&KEYS.bytes(&format!("kem_seed_{i}"))).unwrap())
});

pub fn owner() -> Identity {
    Identity::from_bytes(LOCAL.bytes("owner"))
}

pub fn contact() -> Identity {
    Identity::from_bytes(LOCAL.bytes("contact"))
}

pub fn config() -> Deployment<'static> {
    Deployment {
        threshold: 0,
        ..pins()
    }
}

pub fn create(path: &Path) -> ClientStore<'static> {
    let mut store = ClientStore::create(path, config()).unwrap();
    assert_eq!(
        store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap(),
        owner()
    );
    store
}

pub fn reopen(path: &Path) -> ClientStore<'static> {
    ClientStore::open(path, config()).unwrap()
}

pub fn event(index: usize) -> &'static [u8] {
    &HISTORY[[1, 4, 5][index]]
}

pub fn prepare(store: &mut ClientStore<'_>, index: usize) -> Result<()> {
    if index == 2 {
        store.authorize_publish(event(index))
    } else {
        store.authorize_with_key(event(index), &KEYS_LOCAL[index])
    }
}

pub fn confirm(store: &mut ClientStore<'_>, index: usize) -> Result<()> {
    let mut log = Log::default();
    for i in 0..=index {
        log.append(event(i));
    }
    let cp = LOCAL.bytes_vec(&format!("checkpoint_{}", index + 1));
    let report = store.ingest(&cp, 10, |round| {
        stream(round.checks(None)?.verify(|_| None)?, &log, 669)
    })?;
    assert!(report.confirmed.contains(&owner()));
    assert!(report.own_alerts.is_empty());
    Ok(())
}

pub fn roles(store: &ClientStore<'_>) -> [u8; 2] {
    let own = &store.client().unwrap().snapshot().own[&owner()];
    let mut roles = [0; 2];
    for (id, ek) in store.local().unwrap().receiver_keys() {
        assert_eq!(id, owner());
        let i = KEYS_LOCAL
            .iter()
            .position(|k| k.encapsulation_key() == ek)
            .unwrap();
        assert_eq!(roles[i], 0);
        roles[i] = if own.active.as_deref() == Some(ek) {
            2
        } else if own.pending.as_ref().and_then(|p| p.ek.as_deref()) == Some(ek) {
            1
        } else {
            3
        };
    }
    roles
}

/// Compare the exact live and retired key sets, pending wire bytes and
/// contact pins with an independent three-event model after every step.
pub fn check_lifecycle(ops: &[u8]) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let mut next = 0;
    let mut active = None;
    let mut pending = None;
    let mut retired = Vec::new();
    let mut limit = 2;
    let mut pinned = false;
    for (step, op) in ops.iter().copied().enumerate() {
        let action = op % 16;
        match action {
            0..=3 | 13 if next < 3 => {
                prepare(&mut store, next).unwrap();
                pending = Some(event(next));
                retired.retain(|&i| i != next);
                if action == 2 || action == 3 {
                    confirm(&mut store, next).unwrap();
                    if let Some(i) = active {
                        retired.push(i);
                    }
                    active = (next < 2).then_some(next);
                    next += 1;
                    pending = None;
                } else if action == 13 {
                    let _block = Block::new(&path);
                    assert_matches!(confirm(&mut store, next), Err(Error::Io(_)));
                }
            }
            4..=6 => {
                limit = action - 4;
                store.set_retention(owner(), limit).unwrap();
            }
            7 => {
                assert_eq!(store.prune_retired(owner()).unwrap(), retired.len());
                retired.clear();
            }
            8 => {
                store.pin_contact("peer", contact()).unwrap();
                pinned = true;
            }
            9 => {
                assert_eq!(store.remove_contact("peer", contact()).is_ok(), pinned);
                pinned = false;
            }
            10 if pinned => assert_matches!(
                store.pin_contact("peer", owner()),
                Err(Error::ContactConflict)
            ),
            11 if next < 2 => {
                assert_matches!(
                    store.authorize_with_key(event(next), &KEYS_LOCAL[1 - next]),
                    Err(Error::KeyMismatch)
                );
            }
            12 => assert_eq!(
                store.import_identity(&KEYS.bytes("mldsa_seed")).unwrap(),
                owner()
            ),
            14 if next < 2 => {
                // Signing-only alternative to an initial or rotated key.
                let raw = HISTORY[[0, 3][next]].as_slice();
                store.authorize_publish(raw).unwrap();
                if pending == Some(event(next)) {
                    retired.push(next);
                }
                pending = Some(raw);
            }
            15 => {
                let i = usize::from((op >> 4) & 1);
                let result = store.discard_receiver(owner(), KEYS_LOCAL[i].encapsulation_key());
                if active == Some(i) {
                    active = None;
                } else if pending == Some(event(i)) {
                    pending = None;
                } else if retired.contains(&i) {
                    retired.retain(|&n| n != i);
                } else {
                    assert_matches!(result, Err(Error::MissingReceiver));
                }
            }
            _ => {}
        }
        if retired.len() > limit as usize {
            retired.drain(..retired.len() - limit as usize);
        }
        if op & 128 != 0 || step + 1 == ops.len() {
            drop(store);
            store = reopen(&path);
        }
        let mut expected = [0; 2];
        for &i in &retired {
            expected[i] = 3;
        }
        if let Some(i) = active {
            expected[i] = 2;
        }
        if next < 2 && pending == Some(event(next)) {
            expected[next] = 1;
        }
        assert_eq!(store.retention(owner()).unwrap(), limit);
        assert_eq!(store.pending_publish(owner()).unwrap().as_deref(), pending);
        assert_eq!(
            store.client().unwrap().snapshot().frontier.size(),
            next as u64
        );
        assert_eq!(roles(&store), expected);
        let local = store.local().unwrap();
        assert_eq!(local.contacts().get("peer").copied(), pinned.then(contact));
        assert_eq!(
            Identity::from(
                local
                    .signer(owner())
                    .unwrap()
                    .software()
                    .unwrap()
                    .verifying_key()
            ),
            owner()
        );
    }
}

static TEMPLATE: LazyLock<Fixture> = LazyLock::new(|| {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    store.pin_contact("peer", contact()).unwrap();
    prepare(&mut store, 0).unwrap();
    confirm(&mut store, 0).unwrap();
    prepare(&mut store, 1).unwrap();
    drop(store);
    Fixture::read(&path)
});

/// Edit private records independently of the production codec.
pub fn check_records(input: &[u8]) {
    let (&op, data) = input.split_first().unwrap_or((&0, &[]));
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut f = TEMPLATE.clone();
    let pos = usize::from(data.first().copied().unwrap_or(0)) % 32;
    let mask = data.last().copied().unwrap_or(1).max(1);
    let mode = op % 20;
    const SEED: usize = 64 + 1568 + 8;
    let replace = |bytes: &mut Vec<u8>, prefix: usize, value: &[u8]| {
        bytes.truncate(prefix);
        bytes.extend_from_slice(value);
    };
    match mode {
        0 => f.field(9)[65 + pos] ^= mask,
        1 => f.field(10)[SEED + pos] ^= mask,
        2 => replace(f.field(10), SEED, data),
        3 => replace(f.field(9), 65, &data[..data.len().min(31)]),
        4 => f.field(10)[SEED - 1] = 1,
        5 => f.field(10)[..64].fill(0),
        6 => f.field(5).push(0),
        7 => {
            replace(f.field(11), 64, data);
            f.field(11).push(0);
        }
        8 => f.field(11).truncate(data.len().min(63)),
        9 => {
            let r = f.field(10);
            r.splice(64..64 + 1568, data.iter().copied());
        }
        10 => replace(f.field(11), 64, format!("name-{data:x?}").as_bytes()),
        11 => (),
        12 => {
            let record = f.field(9).clone();
            f.fields.push((9, record));
        }
        _ => {
            let r = f.field(9);
            r.truncate(64);
            let enclave = matches!(mode, 13 | 14 | 18);
            r.push(if enclave { 2 } else { 1 });
            let vk = KEYS.bytes::<2592>("vk");
            r.extend_from_slice(if mode == 13 { &[0; 2592] } else { &vk });
            if enclave {
                if mode == 13 {
                    r.push(1);
                }
                if mode == 18 {
                    r.extend_from_slice(data);
                }
            } else {
                if mode != 15 {
                    r.extend_from_slice(&u32::from(mode != 17).to_be_bytes());
                }
                r.push(match mode {
                    16 => 0,
                    19 => mask,
                    _ => 0x9c,
                });
            }
        }
    }
    f.save(&path);
    let result = ClientStore::open(&path, config());
    let valid = match mode {
        10 | 11 => true,
        18 => (1..=65536).contains(&data.len()),
        19 => matches!(mask, 0x82..=0x95 | 0x9a | 0x9c..=0x9e),
        _ => false,
    };
    if !valid {
        assert!(
            matches!(result, Err(Error::Corrupt)),
            "record mode {mode} {:?}",
            result.err()
        );
    } else {
        let store = result.unwrap();
        assert_eq!(roles(&store), [2, 1]);
        if mode >= 18 {
            let local = store.local().unwrap();
            assert!(local.signer(owner()).unwrap().software().is_err());
            let vk = match local.signer(owner()).unwrap() {
                StoredSigner::YubiKey { vk, serial, slot } => {
                    assert_eq!((mode, *serial, *slot), (19, 1, mask));
                    vk.as_ref()
                }
                StoredSigner::SecureEnclave(key) => {
                    assert_eq!((mode, key.data_representation()), (18, data));
                    key.verifying_key()
                }
                StoredSigner::Software(_) => panic!(),
            };
            assert_eq!(Identity::from(vk), owner());
        }
        let name = if mode == 10 {
            format!("name-{data:x?}")
        } else {
            "peer".into()
        };
        assert_eq!(store.local().unwrap().contacts()[&name], contact());
    }
}
