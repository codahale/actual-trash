use super::*;
use actual_trash_keys::tlog::Frontier;
use std::{assert_matches, fs, io, process::Command};
use verified_garbage::mldsa87::SigningKey87;

fn overwrite(slots: &mut Slots, generation: u64, payload: &[u8]) -> Hash {
    let file = slots.check(&mut Vec::new(), true).unwrap();
    slots.write(file, generation, payload).unwrap()
}

fn request(log: &SigningKey87, old: u64) -> Vec<u8> {
    let mut frontier = Frontier::default();
    frontier.append([7; 64]).unwrap();
    let body = CheckpointBody::from_frontier(log.verifying_key(), &frontier);
    let signing = body.signing_request(log.verifying_key()).unwrap();
    let sig = log.sign(signing.message(), signing.context()).unwrap();
    CosignRequest::new(old, &[], signing.finish(&sig).unwrap())
        .unwrap()
        .encode()
}

fn open(dir: &Path, create: bool) -> WitnessStore {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    WitnessStore::load(
        &dir.join("primary"),
        &dir.join("record"),
        log.verifying_key(),
        key.verifying_key(),
        create,
    )
    .unwrap()
}

// Simulate a full write with an uncertain synchronization result. Tests also
// exit immediately after each successful sync, without running destructors.
fn inject(store: &WitnessStore, step: u8, exit: bool) {
    let mut storage = store.lock().unwrap();
    let slots = if step % 2 == 1 {
        &mut storage.primary
    } else {
        &mut storage.record
    };
    fn fail(_: &fs::File) -> io::Result<()> {
        Err(io::Error::other("injected sync failure"))
    }
    fn stop(file: &fs::File) -> io::Result<()> {
        file.sync_all()?;
        std::process::exit(71)
    }
    slots.sync = match (step <= 2, exit) {
        (true, false) => |file, _| fail(file),
        (true, true) => |file, _| stop(file),
        (false, false) => |file, n| if n == 2 { fail(file) } else { file.sync_all() },
        (false, true) => |file, n| if n == 2 { stop(file) } else { file.sync_all() },
    };
}

fn verify_recovery(dir: &Path, step: u8) {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let store = open(dir, false);
    assert_eq!(store.state().unwrap().0.tree_size(), 1);
    assert_eq!(store.last_signed().unwrap().is_some(), step > 2);
    let retry = request(&log, 1);
    let sig = store
        .cosign(
            &retry,
            || Some(100),
            |m, c| {
                assert!(step <= 2, "re-signed a surviving response");
                key.sign(m, c).ok()
            },
        )
        .unwrap();
    drop(store);
    let store = open(dir, false);
    assert_eq!(
        store
            .cosign(&retry, || Some(100), |_, _| panic!("signed twice"))
            .unwrap(),
        sig
    );
    assert_eq!(&store.last_signed().unwrap().unwrap()[SIGNED_SIZE..], &sig);
}

#[test]
fn failed_sync_stops_the_owner_at_each_of_four_writes() {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let request = request(&log, 0);
    for step in 1..=4 {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path(), true);
        inject(&store, step, false);
        let mut called = false;
        let result = store.cosign(
            &request,
            || Some(100),
            |m, c| {
                called = true;
                key.sign(m, c).ok()
            },
        );
        assert_matches!(result, Err(Error::Io(_)));
        assert_eq!(called, step > 2);
        assert_matches!(store.last_signed(), Err(Error::WitnessStopped));
        assert_matches!(
            store.cosign(&request, || Some(100), |_, _| panic!()),
            Err(Error::WitnessStopped)
        );
        drop(store);
        verify_recovery(dir.path(), step);
    }
}

#[test]
fn exit_after_each_successful_sync() {
    if let Some(dir) = std::env::var_os("ACTUAL_TRASH_SLOT_DIR") {
        let step = std::env::var("ACTUAL_TRASH_SLOT_STEP")
            .unwrap()
            .parse()
            .unwrap();
        let store = open(Path::new(&dir), true);
        inject(&store, step, true);
        let log = SigningKey87::from_seed(&[1; 32]).unwrap();
        let key = SigningKey87::from_seed(&[2; 32]).unwrap();
        store
            .cosign(&request(&log, 0), || Some(100), |m, c| key.sign(m, c).ok())
            .unwrap();
        panic!("did not exit");
    }
    for step in 1..=4 {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "witness_store::tests::exit_after_each_successful_sync",
            ])
            .env("ACTUAL_TRASH_SLOT_DIR", dir.path())
            .env("ACTUAL_TRASH_SLOT_STEP", step.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(71));
        verify_recovery(dir.path(), step);
    }
}

#[test]
fn repair_rejects_a_contradictory_independent_predecessor() {
    let dir = tempfile::tempdir().unwrap();
    let primary = dir.path().join("primary");
    let independent = dir.path().join("record");
    let store = open(dir.path(), true);
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let genesis = store.state().unwrap().0;
    // Primary generations 1 and 2 survive, but only records 0 and 1.
    inject(&store, 3, false);
    assert_matches!(
        store.cosign(&request(&log, 0), || Some(100), |m, c| key.sign(m, c).ok()),
        Err(Error::Io(_))
    );
    // Record 0 has a valid checksum but contradicts primary 1's link.
    let bad = Record {
        generation: 0,
        body: genesis,
        digest: [7; 64],
    };
    overwrite(&mut store.lock().unwrap().record, 0, &bad.encode());
    drop(store);
    let before = fs::read(&independent).unwrap();
    assert!(matches!(
        WitnessStore::open(
            &primary,
            &independent,
            log.verifying_key(),
            key.verifying_key()
        ),
        Err(Error::Rollback)
    ));
    assert_eq!(fs::read(&independent).unwrap(), before);
}

#[test]
fn generation_exhaustion_never_wraps_or_reaches_signer() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path(), true);
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let wire = request(&log, 0);
    let before = fs::read(dir.path().join("primary")).unwrap();
    for generation in [u64::MAX - 1, u64::MAX] {
        store.lock().unwrap().current.generation = generation;
        assert_matches!(
            store.cosign(&wire, || Some(100), |_, _| panic!("generation exhausted")),
            Err(Error::Corrupt)
        );
        assert_eq!(fs::read(dir.path().join("primary")).unwrap(), before);
    }

    // Retrying an unsigned advance needs one generation. A cache hit needs none.
    store.lock().unwrap().current.generation = 0;
    assert_matches!(
        store.cosign(&wire, || Some(100), |_, _| None),
        Err(Error::Signing)
    );
    let retry = request(&log, 1);
    store.lock().unwrap().current.generation = u64::MAX;
    assert_matches!(
        store.cosign(&retry, || Some(100), |_, _| panic!("generation exhausted")),
        Err(Error::Corrupt)
    );
    store.lock().unwrap().current.generation = u64::MAX - 1;
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let signature = store
        .cosign(&retry, || Some(100), |m, c| key.sign(m, c).ok())
        .unwrap();
    assert_eq!(store.lock().unwrap().current.generation, u64::MAX);
    assert_eq!(
        store
            .cosign(&retry, || Some(100), |_, _| panic!("signed twice"))
            .unwrap(),
        signature
    );
}

#[test]
fn even_matching_digests_require_valid_signatures_and_a_linked_predecessor() {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let body_start = size_of::<Hash>();
    for field in [
        0,
        body_start + CheckpointBody::SIZE,
        body_start + SIGNED_SIZE * 2,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path(), true);
        store
            .cosign(&request(&log, 0), || Some(100), |m, c| key.sign(m, c).ok())
            .unwrap();
        let mut storage = store.lock().unwrap();
        let body = storage.current.body;
        let mut bad = storage.primary.candidates().unwrap().1.payload.to_vec();
        bad[field] ^= 1;
        let digest = overwrite(&mut storage.primary, 2, &bad);
        let record = Record {
            generation: 2,
            body,
            digest,
        };
        overwrite(&mut storage.record, 2, &record.encode());
        drop(storage);
        drop(store);
        assert!(matches!(
            WitnessStore::open(
                dir.path().join("primary"),
                dir.path().join("record"),
                log.verifying_key(),
                key.verifying_key()
            ),
            Err(Error::Corrupt | Error::Rollback)
        ));
    }
}

#[test]
fn renewal_survives_restart_and_interrupted_flushes() {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let retry = request(&log, 1);
    for step in 0..=2 {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path(), true);
        let sign = |m: &[u8], c: &[u8]| key.sign(m, c).ok();
        let first = store.cosign(&request(&log, 0), || Some(100), sign).unwrap();
        assert_eq!(
            store.cosign(&retry, || Some(159), |_, _| panic!()).unwrap(),
            first
        );
        if step != 0 {
            inject(&store, step, false);
        }
        let renewed = store.cosign(&retry, || Some(160), sign);
        if step != 0 {
            assert_matches!(renewed, Err(Error::Io(_)));
        }
        drop(store);
        let store = open(dir.path(), false);
        assert_matches!(
            store.cosign(&retry, || Some(159), |_, _| panic!()),
            Err(Error::Witness(
                actual_trash_keys::checkpoint::Error::ClockError
            ))
        );
        let cached = store.cosign(&retry, || Some(160), |_, _| panic!()).unwrap();
        assert_eq!(CosignResponse::parse(&cached).unwrap().timestamp(), 160);
        if step == 0 {
            assert_eq!(renewed.unwrap(), cached);
        }
    }
}

#[test]
fn failed_clock_preserves_advance_and_previous_signing_time() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path(), true);
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let key = SigningKey87::from_seed(&[2; 32]).unwrap();
    let genesis = store.state().unwrap().0;
    let signed = genesis.signing_request(log.verifying_key()).unwrap();
    let sig = log.sign(signed.message(), signed.context()).unwrap();
    let wire = CosignRequest::new(0, &[], signed.finish(&sig).unwrap())
        .unwrap()
        .encode();
    let sign = |m: &[u8], c: &[u8]| key.sign(m, c).ok();
    store.cosign(&wire, || Some(200), sign).unwrap();
    store.cosign(&wire, || Some(260), sign).unwrap();
    assert_matches!(
        store.cosign(&request(&log, 0), || None, |_, _| panic!()),
        Err(Error::Witness(
            actual_trash_keys::checkpoint::Error::ClockError
        ))
    );
    drop(store);
    let store = open(dir.path(), false);
    assert_eq!(store.state().unwrap().0.tree_size(), 1);
    assert_matches!(
        store.cosign(&wire, || Some(320), |_, _| panic!()),
        Err(Error::Witness(
            actual_trash_keys::checkpoint::Error::Rollback
        ))
    );
    assert_matches!(
        store.cosign(&request(&log, 1), || Some(259), |_, _| panic!()),
        Err(Error::Witness(
            actual_trash_keys::checkpoint::Error::ClockError
        ))
    );
    store.cosign(&request(&log, 1), || Some(260), sign).unwrap();
}
