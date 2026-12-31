use super::*;
use actual_trash_keys::directory::{Population, Summary};
use std::{fs, io, process::Command, sync::LazyLock};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static KEY: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());

fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), [KEY.verifying_key()], 1, 0).unwrap()
}

fn open(dir: &Path, create: bool) -> Result<Store> {
    let primary = dir.join("primary");
    let independent = dir.join("record");
    if create {
        Store::create(&primary, &independent, &pins(), KEY.verifying_key())
    } else {
        Store::open(&primary, &independent, &pins(), KEY.verifying_key())
    }
}

fn advance(prior: &Record, size: u64) -> Record {
    let frontier = Frontier::restore(size, &vec![[7; 64]; size.count_ones() as usize]).unwrap();
    let splits = (0..Population::depth_for(size))
        .map(|d| 800u64 << d)
        .collect();
    let body = Body::from_parts(
        Identity::from(LOG.verifying_key()),
        size,
        frontier.root(),
        Summary {
            modified: size,
            digest: [13; 64],
        },
        Population::new(size, splits, size).unwrap(),
    )
    .unwrap();
    let sig = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    prior.advance(body, Box::new(sig), frontier)
}

fn sign(record: &Record, time: u64) -> Record {
    let mut next = record.clone();
    next.log_sig.get_or_insert_with(|| {
        Box::new(LOG.sign(&record.body.encode(), Body::LOG_CONTEXT).unwrap())
    });
    next.last_signed = Some(time);
    let mut reply = Box::new([0u8; CosignResponse::SIZE]);
    reply[..8].copy_from_slice(&time.to_be_bytes());
    let signature = KEY
        .sign(&record.body.timestamped(time), Body::WITNESS_CONTEXT)
        .unwrap();
    reply[8..].copy_from_slice(&signature);
    next.reply = Some(reply);
    next
}

fn intent(prior: &Record) -> Record {
    let ahead = sign(&advance(prior, prior.body.tree_size() + 1), 500);
    let mut next = prior.clone();
    next.intent = Some((ahead.body, ahead.reply.unwrap()));
    next
}

#[test]
fn binding_is_canonical_and_mandatory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary");
    let independent = dir.path().join("record");
    let keys = [2, 3, 4, 5].map(|i| SigningKey87::from_seed(&[i; 32]).unwrap());
    let witnesses = keys.each_ref().map(SigningKey87::verifying_key);
    let policy = Pins::new(LOG.verifying_key(), witnesses, 3, 1).unwrap();
    let own = KEY.verifying_key();
    let missing = Pins::new(LOG.verifying_key(), [witnesses[1]], 1, 0).unwrap();
    assert!(matches!(
        Store::create(&path, &independent, &missing, own),
        Err(Error::Configuration)
    ));
    assert!(!path.exists());
    let store = Store::create(&path, &independent, &policy, own).unwrap();
    assert_eq!(store.generation(), 0);
    assert_eq!(store.record(), &Record::genesis(LOG.verifying_key()));
    assert!(Store::open(&path, &independent, &policy, own).is_err());
    drop(store);
    let reversed = Pins::new(LOG.verifying_key(), witnesses.into_iter().rev(), 3, 1).unwrap();
    Store::open(&path, &independent, &reversed, own).unwrap();
    for (k, f) in [(3, 0), (4, 1)] {
        let changed = Pins::new(LOG.verifying_key(), witnesses, k, f).unwrap();
        assert!(matches!(
            Store::open(&path, &independent, &changed, own),
            Err(Error::Configuration)
        ));
    }
    assert!(matches!(
        Store::open(&path, &independent, &policy, witnesses[1]),
        Err(Error::Configuration)
    ));
    fs::remove_file(&path).unwrap();
    assert!(Store::create(&path, &independent, &policy, own).is_err());
    assert!(!path.exists());
}

#[test]
fn complete_state_and_offline_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), true).unwrap();
    let genesis = sign(store.record(), 100);
    let advanced = advance(&genesis, u64::MAX - 1);
    assert!(advanced.reply.is_none());
    assert_eq!(advanced.last_signed, Some(100));
    let signed = sign(&advanced, 100);
    let restored = sign(&advance(&signed, u64::MAX), 500);
    let unresolved = Record {
        intent: Some((restored.body.clone(), restored.reply.clone().unwrap())),
        ..signed.clone()
    };
    for record in [genesis, advanced, signed.clone(), unresolved.clone()] {
        store.commit(record.clone()).unwrap();
        drop(store);
        store = open(dir.path(), false).unwrap();
        assert_eq!(store.record(), &record);
        let mut bytes = encode_record(&record);
        assert_eq!(decode_record(&bytes).unwrap(), record);
        for cut in [0, 1, 5, 6, 219, bytes.len() - 1] {
            assert!(decode_record(&bytes[..cut]).is_err());
        }
        bytes.push(0);
        assert!(decode_record(&bytes).is_err());
        bytes.pop();
        bytes[MAGIC.len()] |= 128;
        assert!(decode_record(&bytes).is_err());
    }
    assert!(store.restore(signed.clone()).is_err());
    let halted = Record {
        halted: true,
        ..unresolved.clone()
    };
    store.commit(halted.clone()).unwrap();
    drop(store);
    let mut store = open(dir.path(), false).unwrap();
    assert_eq!(store.record(), &halted);
    assert!(store.commit(signed.clone()).is_err());
    assert!(store.restore(signed.clone()).is_err());
    assert!(store.restore(Record::genesis(LOG.verifying_key())).is_err());
    store.restore(restored.clone()).unwrap();
    drop(store);
    assert_eq!(open(dir.path(), false).unwrap().record(), &restored);
}

#[test]
fn stale_generation_and_truncated_files_stop_the_owner() {
    for name in ["primary", "record"] {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(dir.path(), true).unwrap();
        let path = dir.path().join(name);
        let old = fs::read(&path).unwrap();
        store.commit(sign(store.record(), 100)).unwrap();
        store.commit(sign(store.record(), 160)).unwrap();
        let current = fs::read(&path).unwrap();
        fs::write(&path, &old).unwrap();
        assert!(matches!(store.check(), Err(Error::Stale)));
        fs::write(&path, &current).unwrap();
        assert!(matches!(store.check(), Err(Error::WitnessStopped)));
        drop(store);
        fs::write(&path, &old).unwrap();
        assert!(matches!(open(dir.path(), false), Err(Error::Rollback)));
        fs::write(&path, &current[..current.len() - 1]).unwrap();
        assert!(matches!(open(dir.path(), false), Err(Error::Schema)));
    }
}

fn fail(_: &File, _: u64) -> io::Result<()> {
    Err(io::Error::other("uncertain sync"))
}

#[test]
fn uncertain_halt_preserves_the_replayable_intent() {
    for failure in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let mut store = open(dir.path(), true).unwrap();
        let pending = intent(store.record());
        store.commit(pending.clone()).unwrap();
        let path = dir.path().join("primary");
        let prior = fs::read(&path).unwrap();
        let halted = Record {
            halted: true,
            ..pending.clone()
        };
        if failure < 2 {
            store.primary.sync = fail;
        } else {
            store.independent.sync = fail;
        }
        assert!(matches!(store.commit(halted.clone()), Err(Error::Io(_))));
        assert!(matches!(store.check(), Err(Error::WitnessStopped)));
        drop(store);
        if failure == 0 {
            // The inactive primary slot did not reach storage intact.
            let mut data = fs::read(&path).unwrap();
            data[17..].copy_from_slice(&prior[17..]);
            fs::write(&path, &data).unwrap();
        }
        let mut store = open(dir.path(), false).unwrap();
        if failure == 0 {
            assert_eq!(store.record(), &pending);
            store.commit(halted.clone()).unwrap();
        }
        assert_eq!(store.record(), &halted);
        drop(store);
        assert_eq!(open(dir.path(), false).unwrap().record(), &halted);
    }
}

#[test]
fn interrupted_invalid_self_check_preserves_the_cached_reply() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), true).unwrap();
    let signed = sign(store.record(), 100);
    store.commit(signed.clone()).unwrap();
    let mut pending = intent(&signed);
    pending.intent.as_mut().unwrap().1[8] ^= 1;
    store.commit(pending).unwrap();
    drop(store);
    let mut store = open(dir.path(), false).unwrap();
    super::super::resolve_intent(&mut store, KEY.verifying_key()).unwrap();
    assert_eq!(store.record(), &signed);
    drop(store);
    assert_eq!(open(dir.path(), false).unwrap().record(), &signed);
}

#[test]
fn matching_slot_digests_cannot_authorize_an_invalid_signature() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), true).unwrap();
    let mut bad = sign(store.record(), 100);
    bad.reply.as_mut().unwrap()[9] ^= 1;
    let primary = store.primary.check(&mut Vec::new(), true).unwrap();
    let data = payload(&store.digest, &bad, false);
    let digest = store.primary.write(primary, 1, &data).unwrap();
    let independent = store.independent.check(&mut Vec::new(), true).unwrap();
    store.independent.write(independent, 1, &digest).unwrap();
    drop(store);
    assert!(open(dir.path(), false).is_err());
}

#[test]
fn interrupted_commit_checks_the_entire_chain_before_repair() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = open(dir.path(), true).unwrap();
    store.commit(sign(store.record(), 100)).unwrap();
    store.independent.sync = fail;
    let path = dir.path().join("record");
    let previous = fs::read(&path).unwrap();
    assert!(store.commit(sign(store.record(), 160)).is_err());
    fs::write(&path, &previous).unwrap();
    let file = store.independent.check(&mut Vec::new(), true).unwrap();
    store.independent.sync = |f, _| f.sync_all();
    store.independent.write(file, 0, &[99; 64]).unwrap();
    drop(store);
    let prior = fs::read(&path).unwrap();
    assert!(matches!(open(dir.path(), false), Err(Error::Rollback)));
    assert_eq!(fs::read(path).unwrap(), prior);
}

#[test]
fn process_exit_between_advances_and_signing() {
    const DIR: &str = "ACTUAL_TRASH_VALIDATOR_EXIT_DIR";
    const STEP: &str = "ACTUAL_TRASH_VALIDATOR_EXIT_STEP";
    if let Some(dir) = std::env::var_os(DIR) {
        let step: usize = std::env::var(STEP).unwrap().parse().unwrap();
        let mut store = open(Path::new(&dir), true).unwrap();
        store.commit(sign(store.record(), 10)).unwrap();
        let caught = advance(store.record(), 100);
        let target = advance(&caught, 120);
        let signed = sign(&target, 11);
        for (i, state) in [caught, target, signed].into_iter().enumerate() {
            if i == step / 2 {
                let slots = if step % 2 == 0 {
                    &mut store.primary
                } else {
                    &mut store.independent
                };
                slots.sync = |file, _| {
                    file.sync_all()?;
                    std::process::exit(72);
                };
            }
            store.commit(state).unwrap();
        }
        panic!("child should have exited");
    }
    let test = "validating::store::tests::process_exit_between_advances_and_signing";
    for step in 0..6 {
        let dir = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test])
            .env(DIR, dir.path())
            .env(STEP, step.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(72));
        let store = open(dir.path(), false).unwrap();
        assert_eq!(store.generation(), 2 + step / 2);
        assert_eq!(
            store.record().body.tree_size(),
            if step < 2 { 100 } else { 120 }
        );
        assert_eq!(store.record().reply.is_some(), step >= 4);
        assert_eq!(
            store.record().last_signed,
            Some(if step >= 4 { 11 } else { 10 })
        );
    }
}
