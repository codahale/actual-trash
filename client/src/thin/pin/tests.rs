use super::*;
use crate::thin::{Deployment, Entry, Identity};
use actual_trash_keys::{
    certificate::CosignResponse,
    directory::{Population, Summary},
    tlog::leaf_hash,
};
use std::sync::LazyLock;
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static WITNESSES: LazyLock<[SigningKey87; 4]> =
    LazyLock::new(|| [2, 3, 4, 5].map(|b| SigningKey87::from_seed(&[b; 32]).unwrap()));

fn deployment(directory: &str) -> Deployment<'_> {
    Deployment {
        log: (LOG.verifying_key(), "http://log.test"),
        witnesses: WITNESSES.iter().map(SigningKey87::verifying_key).collect(),
        threshold: 3,
        faults: 1,
        directories: vec![directory],
    }
}

fn replay(start: u64, end: u64) -> Frontier {
    let mut frontier = Frontier::default();
    for index in start..end {
        frontier.append(leaf_hash(&index.to_be_bytes())).unwrap();
    }
    frontier
}

fn signed(size: u64, times: [u64; 4]) -> Vec<u8> {
    let body = if size == 0 {
        Body::genesis(LOG.verifying_key())
    } else {
        Body::from_parts(
            Identity::from(LOG.verifying_key()),
            size,
            replay(0, size).root(),
            Summary {
                modified: size,
                pair: [0; 2],
                digest: [1; 64],
            },
            Population::new(1, size).unwrap(),
        )
        .unwrap()
    };
    let log = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let signatures = WITNESSES
        .iter()
        .zip(times)
        .map(|(key, time)| {
            let mut bytes = time.to_be_bytes().to_vec();
            bytes.extend(
                key.sign(&body.timestamped(time), Body::WITNESS_CONTEXT)
                    .unwrap(),
            );
            (Identity::from(key.verifying_key()), bytes)
        })
        .collect::<Vec<_>>();
    let replies = signatures
        .iter()
        .map(|(id, raw)| (*id, CosignResponse::parse(raw).unwrap()))
        .collect();
    deployment("http://dir.test")
        .pins()
        .unwrap()
        .assemble(&body, &log, &replies)
        .unwrap()
}

#[test]
fn quorum_age_and_future_timestamps_at_commit() {
    let pins = deployment("http://dir.test").pins().unwrap();
    let mixed = signed(0, [1001, 1000, 900, 700]);
    let equal = signed(0, [u64::MAX; 4]);
    for (raw, now, expected) in [
        (&mixed, 1000, Some(700)),
        (&mixed, 1001, Some(900)),
        (&mixed, 1200, Some(900)),
        (&mixed, 1201, None),
        (&equal, u64::MAX - 1, None),
        (&equal, u64::MAX, Some(u64::MAX)),
    ] {
        let mut record = Freshness::default();
        let cert = pins.verify(raw).unwrap();
        let status = record.commit(&cert, Some(now), Some(now));
        assert_eq!(
            status,
            if expected.is_some() {
                Status::Verified
            } else {
                Status::StaleCheckpoint
            }
        );
        assert_eq!(record.observed, expected);
        assert_eq!(record.local, expected.map(|_| now));
    }
}

#[test]
fn record_clocks_are_independent_and_signed_age_survives_replay() -> Result<()> {
    let deployment = deployment("http://dir.test");
    let pins = deployment.pins()?;
    let raw = signed(0, [880; 4]);
    let cert = pins.verify(&raw).unwrap();
    let mut prior = Freshness {
        observed: Some(900),
        local: Some(1000),
        status: Some(Status::Verified),
    };
    let mut other = Freshness {
        local: Some(1011),
        ..prior
    };
    assert_eq!(
        prior.commit(&cert, Some(1010), Some(1020)),
        Status::Verified
    );
    assert_eq!(
        other.commit(&cert, Some(1010), Some(1020)),
        Status::ClockError
    );
    assert_eq!((prior.observed, prior.local), (Some(900), Some(1020)));
    assert_eq!(other.local, Some(1011));
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, deployment.clone())?;
    let id = Identity::from([7; 64]);
    store.pin_contact("friend", id)?;
    store.restore_pin(&raw, Some(Frontier::default()))?;
    store.update(|p| {
        let contact = p.contacts.get_mut(&id).unwrap();
        contact.size = Some(0);
        contact.entry = Some(Entry::empty(id));
        contact.freshness = prior;
        Ok(())
    })?;
    let store = ClientStore::open(&path, deployment)?;
    let mut prior = store.contact(id).unwrap().freshness;
    assert!(prior.stale(None, u64::MAX));
    assert!(prior.stale(Some(1019), u64::MAX));
    assert!(!prior.stale(Some(1020), 120));
    assert!(prior.stale(Some(1021), 120));
    for (start, end, reason) in [
        (None, Some(1181), Status::ClockError),
        (Some(1020), None, Status::ClockError),
        (Some(1019), Some(1181), Status::ClockError),
        (Some(1020), Some(1019), Status::ClockError),
        (Some(1100), Some(1099), Status::ClockError),
        (Some(1180), Some(1181), Status::StaleCheckpoint),
    ] {
        assert_eq!(prior.commit(&cert, start, end), reason);
        assert_eq!(prior.status, Some(reason));
        assert_eq!((prior.observed, prior.local), (Some(900), Some(1020)));
    }
    Ok(())
}

#[test]
fn every_surviving_size_bounds_the_replacement() {
    let mut profile = Profile::default();
    let pins = deployment("http://dir.test").pins().unwrap();
    assert_eq!(profile.pinned_body(&pins).unwrap().tree_size(), 0);
    profile.pin.highest = Some(0);
    assert!(matches!(profile.pinned_body(&pins), Err(Error::PinLost)));
    let id = Identity::from([7; 64]);
    profile.pin.reset = true;
    for n in 1..=4 {
        match n {
            1 => profile.contacts.entry(id).or_default().size = Some(n),
            2 => profile.owners.entry(id).or_default().audit.size = Some(n),
            3 => profile.owners.get_mut(&id).unwrap().pending = n,
            _ => profile.pin.highest = Some(n),
        }
        assert!(matches!(
            profile.check_size(n - 1),
            Err(Error::InvalidProof)
        ));
        profile.check_size(n).unwrap();
    }
}

#[test]
fn lost_pin_requires_latest_trusted_copy_or_explicit_reset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client");
    let dep = deployment("http://dir.test");
    let pins = dep.pins().unwrap();
    let mut store = ClientStore::create(&path, dep.clone()).unwrap();
    assert!(store.authorize_pin_reset().is_err());
    let id = Identity::from([7; 64]);
    store.pin_contact("friend", id).unwrap();
    let latest = signed(100, [1; 4]);
    store.restore_pin(&latest, None).unwrap();
    let profile = path.join("profile");
    let mut bytes = std::fs::read(&profile).unwrap();
    assert!(bytes.ends_with(&latest));
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(profile, bytes).unwrap();
    let mut store = ClientStore::open(&path, dep.clone()).unwrap();
    assert!(store.checkpoint().is_none());
    assert_eq!(store.profile.pin.highest, Some(100));
    assert!(matches!(
        store.profile.pinned_body(&pins),
        Err(Error::PinLost)
    ));
    assert!(matches!(
        store.restore_pin(&signed(99, [1; 4]), None),
        Err(Error::InvalidBackup)
    ));
    let mut damaged = latest.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(store.restore_pin(&damaged, None).is_err());
    store.restore_pin(&latest, Some(replay(1, 101))).unwrap();
    let mut store = ClientStore::open(&path, dep.clone()).unwrap();
    assert_eq!(store.checkpoint(), Some(latest.as_slice()));
    assert!(store.profile.pin.frontier.is_none());
    assert!(store.authorize_pin_reset().is_err());
    assert_eq!(store.contact(id).unwrap().freshness, Freshness::default());
    let mut stale = ClientStore::open(&path, dep).unwrap();
    store.restore_pin(&latest, Some(replay(0, 100))).unwrap();
    assert!(matches!(
        stale.restore_pin(&latest, None),
        Err(Error::Stale)
    ));
}

#[cfg(feature = "sync")]
mod online;
