//! Interrupt admissions and publication without running shutdown code.
use super::*;
use std::{
    fs,
    num::NonZeroU32,
    process::Command,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

const ROOT: &str = "AT_GROUP_ROOT";
static CUT: OnceLock<String> = OnceLock::new();
// The second commit in prepare persists the signature.
static SKIP_RESERVATION: AtomicBool = AtomicBool::new(false);

pub(in crate::storage::log) fn interrupt(point: &str) {
    if CUT.get().is_some_and(|cut| cut == point) && !SKIP_RESERVATION.swap(false, Ordering::Relaxed)
    {
        std::process::exit(73);
    }
}

fn group(log: &Log, requests: &[Admission]) -> Result<()> {
    let results = log.admit_group(requests)?;
    assert!(matches!(
        results.as_slice(),
        [Ok(0), Ok(0), Ok(1), Err(Error::RateLimited(9))]
    ));
    Ok(())
}

#[test]
fn recover_admission_group() -> Result<()> {
    let limits = Limits {
        publications: NonZeroU32::new(2),
        window_seconds: NonZeroU32::new(10).unwrap(),
        ..Limits::default()
    };
    // Both processes must submit identical bytes, including the signatures.
    let events = [1, 2, 3].map(|seed| {
        let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
        let req = SigningRequest::publish(key.verifying_key(), None, None).unwrap();
        let sig = key
            .sign_deterministic(req.message(), req.context())
            .unwrap();
        req.finish(&sig).unwrap()
    });
    let requests = [0, 0, 1, 2].map(|i| {
        let event = Event::parse(&events[i]).unwrap().verify().unwrap();
        Admission::new(&event, limits, 1)
    });
    if let Some(root) = std::env::var_os(ROOT) {
        let (config, _, _) = fixture(root.as_ref());
        let log = Log::open(config)?;
        CUT.set(std::env::var("AT_GROUP_CUT").unwrap()).unwrap();
        group(&log, &requests)?;
        interrupt("unacknowledged");
        panic!("missed crash point");
    }

    for cut in ["before", "after", "unacknowledged"] {
        let dir = tempfile::tempdir()?;
        let (config, _, _) = fixture(dir.path());
        config.initialize()?;
        let stale = fs::read(&config.db)?;
        let exit = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::log::tests::group_crash::recover_admission_group",
            ])
            .env(ROOT, dir.path())
            .env("AT_GROUP_CUT", cut)
            .status()?;
        assert_eq!(exit.code(), Some(73), "{cut}");

        // Offline audit never repairs the missing independent update.
        let source = || {
            (
                fs::read(&config.db).unwrap(),
                fs::read(crate::storage::sidecar(&config.db, "-wal")).ok(),
                fs::read(&config.independent).unwrap(),
            )
        };
        let evidence = source();
        let report = config.audit(None);
        if cut == "after" {
            assert!(matches!(report, Err(Error::Rollback)));
        } else {
            assert_eq!(report?.admitted, if cut == "before" { 0 } else { 2 });
        }
        assert!(source() == evidence);
        let log = Log::open(config.clone())?;
        assert_eq!(
            log.lock()?.head.admitted.size(),
            if cut == "before" { 0 } else { 2 }
        );
        group(&log, &requests)?;
        drop(log);
        assert_eq!(config.audit(None)?.admitted, 2);
        let log = Log::open(config.clone())?;
        let next = Event::parse(&events[2]).unwrap().verify().unwrap();
        assert_eq!(log.admit(&next, limits, 10)?, 2);
        drop(log);
        fs::write(&config.db, stale)?;
        assert!(matches!(Log::open(config), Err(Error::Rollback)));
    }
    Ok(())
}

#[test]
fn failed_second_insert_rolls_back_the_group_and_quotas() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config.clone())?;
    let previous = fs::read(&config.independent)?;
    let limits = Limits {
        publications: NonZeroU32::new(2),
        per_identity: NonZeroU32::new(1),
        ..Limits::default()
    };
    let entries = [9, 10].map(|seed| {
        let event = published(&SigningKey87::from_seed(&[seed; 32]).unwrap());
        Admission::new(&Event::parse(&event).unwrap().verify().unwrap(), limits, 1)
    });
    let tx = log.owned.write()?;
    tx.execute_batch(
        "CREATE TEMP TRIGGER fail_second BEFORE INSERT ON events
        WHEN EXISTS (SELECT 1 FROM events)
        BEGIN SELECT RAISE(ABORT, 'second insert'); END;",
    )?;
    tx.commit()?;
    assert!(log.admit_group(&entries).is_err());
    assert_eq!(log.lock()?.head.admitted.size(), 0);
    assert_eq!(fs::read(&config.independent)?, previous);
    let tx = log.owned.write()?;
    for table in ["events", "quotas", "admission_windows"] {
        let count: i64 =
            tx.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(count, 0);
    }
    tx.execute_batch("DROP TRIGGER fail_second")?;
    tx.commit()?;
    assert!(matches!(
        log.admit_group(&entries)?.as_slice(),
        [Ok(0), Ok(1)]
    ));
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 2);
    Ok(())
}

#[test]
fn recover_publication_across_commit_and_sync() -> Result<()> {
    // Exit without destructors. For the reservation and signature cuts
    // the two commits happen in a single prepare call. At quorum, hold
    // an additional admitted event outside the reserved prefix.
    const STEP: &str = "AT_PUBLICATION_STEP";
    if let Some(root) = std::env::var_os(ROOT) {
        let (config, key, witness) = fixture(root.as_ref());
        let log = Log::open(config)?;
        let step = std::env::var(STEP).unwrap();
        let cut = std::env::var("AT_GROUP_CUT").unwrap();
        if step == "publish" {
            let round = log.prepare(&key, false)?.unwrap();
            CUT.set(cut).unwrap();
            confirm(&log, &round, &witness, 2);
        } else {
            SKIP_RESERVATION.store(step == "sign", Ordering::Relaxed);
            CUT.set(cut).unwrap();
            log.prepare(&key, false)?.unwrap();
        }
        interrupt("done");
        panic!("missed publication crash point");
    }

    for (step, cut) in [
        ("prepare", "before"),
        ("prepare", "after"),
        ("sign", "before"),
        ("sign", "after"),
        ("prepare", "done"),
        ("publish", "before"),
        ("publish", "after"),
        ("publish", "done"),
    ] {
        let dir = tempfile::tempdir()?;
        let (config, key, witness) = fixture(dir.path());
        config.initialize()?;
        let log = Log::open(config.clone())?;
        confirm(&log, &log.prepare(&key, false)?.unwrap(), &witness, 1);
        let first = published(&witness);
        admit(&log, &first);
        let reserved = if step == "publish" {
            let round = log.prepare(&key, false)?.unwrap();
            let request = log.request(&round, None, false)?.unwrap();
            admit(&log, &published(&key));
            Some(request)
        } else {
            None
        };
        drop(log);
        let exit = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "storage::log::tests::group_crash::recover_publication_across_commit_and_sync",
            ])
            .env(ROOT, dir.path())
            .env(STEP, step)
            .env("AT_GROUP_CUT", cut)
            .status()?;
        assert_eq!(exit.code(), Some(73), "{step} {cut}");
        let report = config.audit(None);
        if cut == "after" {
            assert!(matches!(report, Err(Error::Rollback)));
        } else {
            report?;
        }
        let log = Log::open(config.clone())?;
        let installed = step == "publish" && cut != "before";
        assert_eq!(
            log.snapshot()?.unwrap().body().tree_size(),
            u64::from(installed)
        );
        {
            let writer = log.lock()?;
            let expected_pending = !installed && (step != "prepare" || cut != "before");
            assert_eq!(writer.head.pending.is_some(), expected_pending);
            if let Some(pending) = &writer.head.pending {
                assert_eq!(
                    pending.signature.is_some(),
                    step == "publish" || cut == "done" || (step == "sign" && cut == "after")
                );
            }
        }
        if !installed {
            let round = log.prepare(&key, false)?.unwrap();
            assert_eq!(round.body.tree_size(), 1);
            if let Some(wire) = &reserved {
                assert_eq!(&log.request(&round, None, false)?.unwrap(), wire);
            }
            confirm(&log, &round, &witness, 2);
        }
        let view = log.snapshot()?.unwrap();
        assert_eq!(view.event(0)?, first);
        assert!(view.event(1).is_err());
        drop(view);
        if step == "publish" {
            let suffix = log.prepare(&key, false)?.unwrap();
            assert_eq!(suffix.base, 1);
            assert_eq!(suffix.body.tree_size(), 2);
            confirm(&log, &suffix, &witness, 3);
        }
        drop(log);
        let size = if step == "publish" { 2 } else { 1 };
        assert_eq!(
            config.audit(None)?,
            Report {
                admitted: size,
                published: Some(size),
                pending: None
            }
        );
    }
    Ok(())
}
