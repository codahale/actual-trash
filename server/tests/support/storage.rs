//! Disk-backed schedules shared with the storage fuzzers.
use crate::key_events::{
    HISTORY,
    checkpoints::DATA,
    client::{HISTORY as CLIENT, witness},
    server::{SavedPublication, Store, policy},
    vector::Vector,
};
use actual_trash_keys::{
    checkpoint::{self, Signature},
    log,
};
use actual_trash_server::{Error, LogStore, WitnessStore};
use std::sync::LazyLock;

pub static ROUNDS: LazyLock<[Vec<u8>; 2]> = LazyLock::new(|| {
    let v = Vector(include_str!("../../../vectors/log-server.txt"));
    [v.bytes_vec("checkpoint_2"), v.bytes_vec("checkpoint_5")]
});

fn protocol(error: Error) -> log::Error {
    match error {
        Error::Log(e) => e,
        e => panic!("unexpected storage error: {e}"),
    }
}

/// Low nibble selects an event, checkpoint operation or historical read.
/// Bit 4 damages a signature. Bit 7 closes and reopens the log journal.
pub fn check_log_storage(ops: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut disk = LogStore::create(&path, &DATA.log, policy()).unwrap();
    let mut model = Store::default();
    let mut saved = SavedPublication::default();
    let mut publisher = saved.recover();
    for &op in ops {
        let action = usize::from(op & 15);
        let damage = |bytes: &mut [u8]| {
            if op & 16 != 0 {
                *bytes.last_mut().unwrap() ^= 1;
            }
        };
        match action {
            0..=11 => {
                let mut raw = if action < CLIENT.entries.len() {
                    CLIENT.entries[action].clone()
                } else {
                    HISTORY[[0, 2, 3][action - 9]].clone()
                };
                damage(&mut raw);
                assert_eq!(disk.submit(&raw).map_err(protocol), model.submit(&raw));
            }
            12 => {
                let cp = &ROUNDS[usize::from(model.frontier.size() == 5)];
                let mut sig: Signature = cp[136..4763].try_into().unwrap();
                damage(&mut sig);
                let expected = publisher
                    .begin(&model.frontier)
                    .and_then(|r| r.commit(&sig, |a, b| saved.replace(a, b)));
                assert_eq!(disk.begin(|_, _| Some(sig)).map_err(protocol), expected);
            }
            13 | 14 => {
                let id = witness(if action == 13 { 2 } else { 0 });
                let cp =
                    &ROUNDS[usize::from(publisher.pending().is_some_and(|p| p.tree_size() == 5))];
                let start = 4765 + 4699 * (action - 13) + 64;
                let mut sig = cp[start..start + 4635].to_vec();
                damage(&mut sig);
                let old = u64::from((op >> 5) & 3).to_be_bytes();
                assert_eq!(
                    disk.request(id, Some(&old)).map_err(protocol),
                    publisher.request(id, Some(&old), |t| model.hash_tile(t))
                );
                assert_eq!(
                    disk.accept(id, &sig).map_err(protocol),
                    publisher.accept(id, &sig, |a, b| saved.replace(a, b))
                );
            }
            _ => {
                let width = 1 + ((op >> 4) & 7);
                for level in ["entries", "0"] {
                    let path = format!("/tile/{level}/0.p/{width}");
                    assert_eq!(
                        disk.get(&path).map_err(protocol).as_deref(),
                        model.get(&publisher, &path).as_deref()
                    );
                }
            }
        }
        if op & 128 != 0 {
            drop(disk);
            disk = LogStore::open(&path, &DATA.log, policy()).unwrap();
            publisher = saved.recover();
        }
        assert_eq!(disk.frontier().unwrap(), model.frontier);
        for id in [CLIENT.owner, CLIENT.peer] {
            assert_eq!(
                disk.identity(id).unwrap().as_ref(),
                model.identities.get(&id)
            );
        }
        assert_eq!(disk.publisher().unwrap().snapshot(), saved.snapshot());
        assert_eq!(
            disk.get("/checkpoint").map_err(protocol).as_deref(),
            saved.published.as_deref().ok_or(&log::Error::NotFound)
        );
        let size = model.frontier.size();
        if size != 0 {
            for level in ["entries", "0"] {
                let path = format!("/tile/{level}/0.p/{size}");
                assert_eq!(
                    disk.get(&path).unwrap(),
                    model.get(&publisher, &path).unwrap()
                );
            }
        }
    }
}

/// Model the two durable records independently. Faults can interrupt signing
/// after advancement, invalidate the signature, or alter a proof or request.
pub fn check_witness_recovery(ops: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("witness");
    let record = dir.path().join("record");
    let mut disk = WitnessStore::create(&path, &record, &DATA.log, &DATA.keys[0]).unwrap();
    let mut durable = 0;
    let mut signed = None;
    let mut generation = 0;
    for &op in ops {
        let n = usize::from(op & 3);
        let old = if op & 4 != 0 { 0 } else { n.min(durable) };
        let mut wire = DATA.request(old, n).to_vec();
        let bad_proof = op & 8 != 0 && old != 0 && old < n;
        if bad_proof {
            wire[9] ^= 1;
        }
        if op & 16 != 0 {
            *wire.last_mut().unwrap() ^= 1;
        }
        let mut called = false;
        let result = disk.cosign(
            &wire,
            || Some(100),
            |message, context| {
                called = true;
                assert_eq!(&message[8..], DATA.bodies[n].as_bytes());
                assert_eq!(context, b"actual-trash-v1 sig:log:witness");
                let mut sig: Signature = DATA.replies[n][8..].try_into().unwrap();
                if op & 64 != 0 {
                    sig[0] ^= 1;
                }
                (op & 32 == 0).then_some(sig)
            },
        );
        let rejection = if op & 16 != 0 {
            Some(checkpoint::Error::InvalidLogSignature)
        } else if n < durable {
            Some(checkpoint::Error::Rollback)
        } else if old != durable {
            Some(checkpoint::Error::Stale(durable as u64))
        } else if bad_proof {
            Some(checkpoint::Error::InvalidProof)
        } else {
            None
        };
        assert_eq!(called, rejection.is_none() && signed != Some(n));
        if let Some(expected) = rejection {
            assert!(matches!(result, Err(Error::Witness(e)) if e == expected));
        } else {
            generation += usize::from(durable != n);
            durable = n;
            if called && op & 32 != 0 {
                assert!(matches!(result, Err(Error::Signing)));
            } else if called && op & 64 != 0 {
                assert!(matches!(
                    result,
                    Err(Error::Witness(checkpoint::Error::InvalidWitnessSignature))
                ));
            } else {
                assert_eq!(result.unwrap().as_slice(), DATA.replies[n]);
                generation += usize::from(called);
                signed = Some(n);
            }
        }
        if op & 128 != 0 {
            drop(disk);
            if generation != 0 && op & 4 != 0 {
                // Lose the final independent write. Recovery must finish it
                // using the intact primary and its exact predecessor.
                let mut bytes = std::fs::read(&record).unwrap();
                let start = (generation % 2) * (bytes.len() / 2);
                bytes[start + usize::from(op)] ^= 1;
                std::fs::write(&record, bytes).unwrap();
            }
            disk = WitnessStore::open(&path, &record, &DATA.log, &DATA.keys[0]).unwrap();
        }
        let (body, response) = disk.state().unwrap();
        assert_eq!(body, DATA.bodies[durable]);
        let expected = signed.map(|i| [&DATA.request(i, i)[9..], &DATA.replies[i]].concat());
        assert_eq!(response.as_deref(), expected.as_deref());
    }
}
