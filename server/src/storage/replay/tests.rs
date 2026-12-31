use super::*;
use crate::storage::{
    PROGRESS,
    tests::{certificate, pins, publication, replay, suffix},
};

fn interrupt(
    store: &Store<'_>,
    cert: &[u8],
    start: u64,
    raw: &[u8],
    remaining: &[Hash],
) -> Result<()> {
    let tx = store.owned.write()?;
    tx.open_table(INPUT)?
        .insert(0, (cert, start, raw, remaining.as_flattened()))?;
    tx.commit()?;
    Ok(())
}

#[test]
fn lost_halt_write_preserves_previous_progress_and_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins())?;
    let genesis = certificate(&Body::genesis(pins().log()), 1);
    store.replay(&genesis, 0, &[], &[], 1)?;
    let raw = publication(7, None);
    let mut damaged = raw.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let prefix = [raw.as_slice(); 256];
    let (_, body) = replay(&prefix);
    let mut frontier = Frontier::default();
    for event in prefix {
        frontier.append(leaf_hash(event))?;
    }
    frontier.append(leaf_hash(&damaged))?;
    let target = Body::from_parts(
        body.log_id(),
        257,
        frontier.root(),
        body.directory_root(),
        body.population().clone(),
    )?;
    let cert = certificate(&target, 10);
    store.replay(&cert, 0, &prefix, &[leaf_hash(&damaged)], 2)?;
    interrupt(&store, &cert, 256, &damaged, &[])?;
    assert!(matches!(
        store.replay(&cert, 256, &[&damaged], &[], 3),
        Err(Error::ReplayHalted)
    ));
    drop(store);

    for _ in 0..2 {
        let mut store = Store::open(&path, Role::Directory, pins())?;
        assert_eq!(store.reader().current()?.unwrap().certificate(), genesis);
        assert_eq!(store.pending()?.unwrap().0, body);
        assert_eq!(
            store.failure()?.unwrap(),
            (target.clone(), 256, cert.clone())
        );
        assert!(matches!(store.discard_progress(), Err(Error::ReplayHalted)));
        let db = store.owned.db.begin_read()?;
        let evidence = db.open_table(INPUT)?.get_owned(0)?.unwrap();
        assert_eq!(evidence.value().2, damaged);
        let wrong = Batch {
            certificate: &genesis,
            start: 0,
            raw: &[],
            remaining: &[],
        };
        assert!(matches!(
            store.apply(wrong, 4, Mode::Recover),
            Err(Error::ReplayHalted)
        ));
        let exact = Batch {
            certificate: &cert,
            start: 256,
            raw: &[&damaged],
            remaining: &[],
        };
        assert!(matches!(
            store.apply(exact, 4, Mode::Recover),
            Err(Error::Verification(Verification::InvalidEvent))
        ));
    }
    Ok(())
}

#[test]
fn operator_must_finish_same_target_to_clear_halt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let store = Store::create(&path, Role::Directory, pins())?;
    let raw = publication(8, None);
    let all = [raw.as_slice(); 257];
    let (_, body) = replay(&all);
    let cert = certificate(&body, 1);
    let roots = suffix(&all, 256);
    // Simulate recovery after correcting a faulty local reducer.
    interrupt(&store, &cert, 0, &all[..256].concat(), &roots)?;
    store.halt(Mode::Poll, WRONG_MAP)?;
    drop(store);
    for _ in 0..2 {
        let mut store = Store::open(&path, Role::Directory, pins())?;
        assert_eq!(store.failure()?.unwrap().0, body);
        store.reset_private()?;
        let batch = Batch {
            certificate: &cert,
            start: 0,
            raw: &all[..256],
            remaining: &roots,
        };
        store.apply(batch, 2, Mode::Recover)?;
        assert!(store.reader().current()?.is_none());
        assert_eq!(store.pending()?.unwrap().0.tree_size(), 256);
    }
    let mut store = Store::open(&path, Role::Directory, pins())?;
    let last = Batch {
        certificate: &cert,
        start: 256,
        raw: &all[256..],
        remaining: &[],
    };
    store.apply(last, 3, Mode::Recover)?;
    drop(store);
    let store = Store::open(&path, Role::Directory, pins())?;
    assert!(store.failure()?.is_none());
    assert!(store.pending()?.is_none());
    assert_eq!(store.reader().current()?.unwrap().certificate(), cert);
    Ok(())
}

#[test]
fn interrupted_valid_check_is_completed_offline_and_bad_cursor_discarded() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let store = Store::create(&path, Role::Directory, pins())?;
    let raw = publication(9, None);
    let all = [raw.as_slice(); 257];
    let (_, first) = replay(&all[..1]);
    let cert = certificate(&first, 1);
    interrupt(&store, &cert, 0, &raw, &[])?;
    drop(store);
    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert_eq!(store.reader().current()?.unwrap().certificate(), cert);
    let (_, target) = replay(&all);
    store.replay(
        &certificate(&target, 2),
        1,
        &all[1..256],
        &suffix(&all, 256),
        2,
    )?;
    let tx = store.owned.write()?;
    {
        let mut table = tx.open_table(PROGRESS)?;
        let entry = store
            .owned
            .db
            .begin_read()?
            .open_table(PROGRESS)?
            .get_owned(0)?
            .unwrap();
        table.insert(0, (entry.value().0, 0))?;
    }
    tx.commit()?;
    drop(store);
    let store = Store::open(&path, Role::Directory, pins())?;
    assert!(store.pending()?.is_none());
    assert_eq!(store.reader().current()?.unwrap().certificate(), cert);
    Ok(())
}
