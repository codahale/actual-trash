use super::*;
use crate::storage::{
    PROGRESS,
    tests::{certificate, pins, publication, replay, suffix},
};
use std::path::Path;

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

fn stage(path: &Path, all: &[&[u8]]) -> Result<Store<'static>> {
    stage_from(path, all, 1)
}

fn stage_from(path: &Path, all: &[&[u8]], size: usize) -> Result<Store<'static>> {
    let mut store = Store::create(path, Role::Directory, pins())?;
    let serving = &all[..size];
    store.replay(&certificate(&replay(serving).1, 1), 0, serving, &[], 1)?;
    store.replay(
        &certificate(&replay(all).1, 2),
        size as u64,
        &all[size..256],
        &suffix(all, 256),
        2,
    )?;
    Ok(store)
}

fn lose_cursor(store: &Store<'_>, missing: bool) -> Result<()> {
    let tx = store.owned.write()?;
    if missing {
        tx.open_table(PROGRESS)?.remove(0)?.unwrap();
    } else {
        // A canonical leaf pointer to a nonexistent key.
        let mut wrong = [0; 66];
        wrong[..2].copy_from_slice(&512u16.to_be_bytes());
        let db = store.owned.db.begin_read()?;
        let row = db.open_table(PROGRESS)?.get_owned(0)?.unwrap();
        let ((body, roots, _, cert), origin) = row.value();
        tx.open_table(PROGRESS)?
            .insert(0, ((body, roots, Some(&wrong), cert), origin))?;
    }
    tx.commit()?;
    Ok(())
}

fn restart_bad_cursor(missing: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let raw = publication(11, None);
    let all = [raw.as_slice(); 258];
    let store = stage(&path, &all)?;
    let serving = store.reader().current()?.unwrap().certificate().to_vec();
    let cert = store.pending()?.unwrap().2;
    lose_cursor(&store, missing)?;
    drop(store);
    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert_eq!(store.reader().current()?.unwrap().certificate(), serving);
    assert!(store.pending()?.is_none());
    let db = store.owned.db.begin_read()?;
    assert_eq!(db.open_table(events::EVENTS)?.last()?.unwrap().0.value(), 0);
    store.replay(&cert, 1, &all[1..256], &suffix(&all, 256), 3)?;
    store.replay(&cert, 256, &all[256..], &[], 4)?;
    assert_eq!(store.reader().current()?.unwrap().certificate(), cert);
    Ok(())
}

#[test]
fn missing_cursor_discards_only_the_private_suffix() -> Result<()> {
    restart_bad_cursor(true)
}

#[test]
fn wrong_first_pointer_discards_only_the_private_suffix() -> Result<()> {
    restart_bad_cursor(false)
}

#[test]
fn inconsistent_private_indexes_are_discarded_before_installation() -> Result<()> {
    use actual_trash_keys::SigningRequest;
    use verified_garbage::mldsa87::SigningKey87;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let raw = publication(14, None);
    let id = Event::parse(&raw).unwrap().identity();
    let key = SigningKey87::from_seed(&[13; 32]).unwrap();
    let revoke = SigningRequest::revoke(key.verifying_key());
    let signature = key.sign(revoke.message(), revoke.context()).unwrap();
    let revoke = revoke.finish(&signature).unwrap();
    let mut all = [raw.as_slice(); 258];
    all[15] = &revoke;
    all[16] = &revoke; // Repeated revocations have no history row.
    let mut store = stage(&path, &all)?;
    let serving = store.reader().current()?.unwrap().certificate().to_vec();
    let cert = store.pending()?.unwrap().2;
    #[derive(Debug)]
    enum Damage {
        MissingEvent(u64),
        MissingSubtree,
        MissingOwner,
        MissingHistory,
        MissingHead,
        ExtraHistory,
        ExtraHead,
        BeyondCursor,
    }
    for damage in [
        Damage::MissingEvent(3),
        Damage::MissingEvent(255),
        Damage::MissingSubtree,
        Damage::MissingOwner,
        Damage::MissingHistory,
        Damage::MissingHead,
        Damage::ExtraHistory,
        Damage::ExtraHead,
        Damage::BeyondCursor,
    ] {
        let tx = store.owned.write()?;
        match damage {
            Damage::MissingEvent(index) => {
                tx.open_table(events::EVENTS)?.remove(index)?.unwrap();
            }
            Damage::MissingSubtree => {
                tx.open_table(events::SUBTREES)?.remove((3, 1))?.unwrap();
            }
            Damage::MissingOwner => {
                tx.open_table(events::OWNERS)?.remove(3)?.unwrap();
            }
            Damage::MissingHistory => {
                tx.open_table(events::HISTORY)?
                    .remove((id.as_bytes(), 3))?
                    .unwrap();
            }
            Damage::MissingHead => {
                let head = *tx
                    .open_table(events::HISTORY)?
                    .get((id.as_bytes(), 3))?
                    .unwrap()
                    .value();
                tx.open_table(events::HEADS)?
                    .remove((id.as_bytes(), &head))?
                    .unwrap();
            }
            // Event 15 belongs to a different identity. Keep all of its
            // legitimate rows intact while adding a spurious reference.
            Damage::ExtraHistory => {
                assert!(
                    tx.open_table(events::HISTORY)?
                        .insert((id.as_bytes(), 15), &[7; 64])?
                        .is_none()
                );
            }
            Damage::ExtraHead => {
                assert!(
                    tx.open_table(events::HEADS)?
                        .insert((id.as_bytes(), &[7; 64]), 15)?
                        .is_none()
                );
            }
            Damage::BeyondCursor => {
                tx.open_table(events::OWNERS)?.insert(256, id.as_bytes())?;
                tx.open_table(events::HISTORY)?
                    .insert((id.as_bytes(), 256), &[7; 64])?;
                tx.open_table(events::HEADS)?
                    .insert((id.as_bytes(), &[7; 64]), 256)?;
            }
        }
        tx.commit()?;
        drop(store);
        store = Store::open(&path, Role::Directory, pins())?;
        assert_eq!(store.reader().current()?.unwrap().certificate(), serving);
        assert!(store.pending()?.is_none(), "{damage:?}");
        let db = store.owned.db.begin_read()?;
        assert_eq!(db.open_table(events::EVENT_HASHES)?.len()?, 1);
        assert_eq!(events::find(&db, 1, &raw)?, Some(0));
        store.replay(&cert, 1, &all[1..256], &suffix(&all, 256), 3)?;
    }
    drop(store);
    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert!(store.pending()?.is_some());
    store.replay(&cert, 256, &all[256..], &[], 4)?;
    let snapshot = store.reader().current()?.unwrap();
    assert_eq!(snapshot.certificate(), cert);
    assert_eq!(snapshot.roots(2, 4)?, suffix(&all[..4], 2));
    let initial = actual_trash_keys::directory::Leaf::empty(id).head;
    let mut positions = vec![];
    assert!(
        snapshot.history(id, &initial, &snapshot.leaf(id)?.head, |i, bytes| {
            assert_eq!(bytes, raw);
            positions.push(i);
            Ok(())
        })?
    );
    assert_eq!(
        positions,
        (0..258).filter(|&i| i != 15 && i != 16).collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn wrong_private_subtree_cannot_promote_an_interrupted_final_batch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let raw = publication(14, None);
    let all = [raw.as_slice(); 258];
    let store = stage(&path, &all)?;
    let cert = store.pending()?.unwrap().2;
    let last = all[256..].concat();
    interrupt(&store, &cert, 256, &last, &[])?;
    let tx = store.owned.write()?;
    tx.open_table(events::SUBTREES)?
        .insert((3, 1), &[0; 64])?
        .unwrap();
    tx.commit()?;
    drop(store);
    assert!(matches!(
        Store::open(&path, Role::Directory, pins()),
        Err(Error::Corrupt)
    ));
    let db = redb::Database::open(&path)?;
    let read = db.begin_read()?;
    assert_eq!(
        read.open_table(INPUT)?.get(0)?.unwrap().value(),
        (cert.as_slice(), 256, last.as_slice(), &[][..])
    );
    assert!(read.open_table(PROGRESS)?.get(0)?.is_some());
    Ok(())
}

#[test]
fn damaged_serving_prefix_cannot_trigger_a_private_reset() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let raw = publication(12, None);
    // At size two the frontier uses the stored subtree, so removing
    // event zero leaves the serving root intact.
    let store = stage_from(&path, &[raw.as_slice(); 258], 2)?;
    lose_cursor(&store, false)?;
    let tx = store.owned.write()?;
    tx.open_table(events::EVENTS)?.remove(0)?.unwrap();
    tx.commit()?;
    drop(store);
    assert!(matches!(
        Store::open(&path, Role::Directory, pins()),
        Err(Error::Corrupt)
    ));
    let db = redb::Database::open(path)?;
    assert!(db.begin_read()?.open_table(PROGRESS)?.get(0)?.is_some());
    Ok(())
}

#[test]
fn inconsistent_progress_cannot_erase_an_interrupted_check_or_halt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let raw = publication(13, None);
    let all = [raw.as_slice(); 258];
    let store = stage(&path, &all)?;
    let cert = store.pending()?.unwrap().2;
    let last = all[256..].concat();
    interrupt(&store, &cert, 256, &last, &[])?;
    lose_cursor(&store, true)?;
    drop(store);
    assert!(matches!(
        Store::open(&path, Role::Directory, pins()),
        Err(Error::Corrupt)
    ));
    {
        let db = redb::Database::open(&path)?;
        let read = db.begin_read()?;
        assert_eq!(
            read.open_table(INPUT)?.get(0)?.unwrap().value(),
            (cert.as_slice(), 256, last.as_slice(), &[][..])
        );
        assert!(read.open_table(events::EVENTS)?.get(255)?.is_some());
        let tx = db.begin_write()?;
        tx.open_table(HALT)?.insert(0, WRONG_MAP)?;
        tx.commit()?;
    }
    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert!(matches!(store.discard_progress(), Err(Error::ReplayHalted)));
    assert_eq!(store.failure()?.unwrap().2, cert);
    let db = store.owned.db.begin_read()?;
    assert_eq!(db.open_table(INPUT)?.get(0)?.unwrap().value().2, last);
    assert!(db.open_table(events::EVENTS)?.get(255)?.is_some());
    drop(db);
    let tx = store.owned.write()?;
    tx.open_table(INPUT)?.remove(0)?.unwrap();
    tx.commit()?;
    drop(store);
    assert!(matches!(
        Store::open(&path, Role::Directory, pins()),
        Err(Error::Corrupt)
    ));
    Ok(())
}

#[test]
fn wrong_target_population_preserves_cursor_and_halts_at_completion() -> Result<()> {
    use actual_trash_keys::directory::Population;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins())?;
    let genesis = certificate(&Body::genesis(pins().log()), 1);
    store.replay(&genesis, 0, &[], &[], 1)?;

    // Keep the correct event and directory roots. The target's count is
    // plausible from genesis but contradicted by the first private batch.
    let a = publication(1, None);
    let b = publication(2, None);
    let mut all = [a.as_slice(); 257];
    all[255] = &b;
    let (_, actual) = replay(&all);
    let target = Body::from_parts(
        actual.log_id(),
        257,
        *actual.log_root(),
        actual.directory_root(),
        Population::new(1, vec![], actual.directory_root().modified)?,
    )?;
    let cert = certificate(&target, 2);
    store.replay(&cert, 0, &all[..256], &suffix(&all, 256), 2)?;
    drop(store);

    let mut store = Store::open(&path, Role::Directory, pins())?;
    let cursor = store
        .pending()?
        .expect("private batch must survive restart");
    assert_eq!(cursor.0.tree_size(), 256);
    assert_eq!(cursor.0.population().count(), 2);
    assert_eq!(cursor.2, cert);
    assert!(matches!(
        store.replay(&cert, 256, &all[256..], &[], 3),
        Err(Error::Verification(Verification::InvalidBody))
    ));
    drop(store);

    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert_eq!(store.failure()?, Some((target.clone(), 256, cert.clone())));
    assert_eq!(store.pending()?, Some(cursor));
    let db = store.owned.db.begin_read()?;
    assert_eq!(db.open_table(HALT)?.get(0)?.unwrap().value(), WRONG_MAP);
    assert_eq!(
        db.open_table(INPUT)?.get(0)?.unwrap().value(),
        (cert.as_slice(), 256, all[256], &[][..])
    );
    drop(db);
    let mut later = all.to_vec();
    later.push(&b);
    let replacement = certificate(&replay(&later).1, 4);
    assert!(matches!(
        store.replay(&replacement, 256, &later[256..], &[], 4),
        Err(Error::ReplayHalted)
    ));
    assert_eq!(store.reader().current()?.unwrap().certificate(), genesis);
    assert_eq!(store.failure()?, Some((target, 256, cert)));
    Ok(())
}

#[test]
fn wrong_split_position_halts_only_at_final_replay() -> Result<()> {
    use actual_trash_keys::directory::Population;

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins())?;
    let genesis = certificate(&Body::genesis(pins().log()), 1);
    store.replay(&genesis, 0, &[], &[], 1)?;

    // A repeat at position 800 delays the first split by one event.
    let events: Vec<_> = (0..800).map(|i| publication(i, None)).collect();
    let mut all: Vec<_> = events.iter().map(Vec::as_slice).collect();
    all.insert(799, all[0]);
    let (_, actual) = replay(&all);
    assert_eq!(actual.population().count(), 800);
    assert_eq!(actual.population().splits(), &[801]);
    let target = Body::from_parts(
        actual.log_id(),
        actual.tree_size(),
        *actual.log_root(),
        actual.directory_root(),
        Population::new(800, vec![800], actual.directory_root().modified)?,
    )?;
    let cert = certificate(&target, 2);
    for start in [0, 256, 512] {
        let end = start + 256;
        store.replay(
            &cert,
            start as u64,
            &all[start..end],
            &suffix(&all, end as u64),
            2,
        )?;
    }
    let cursor = store.pending()?.unwrap();
    assert_eq!(cursor.0.tree_size(), 768);
    assert!(matches!(
        store.replay(&cert, 768, &all[768..], &[], 3),
        Err(Error::Verification(Verification::InvalidBody))
    ));
    drop(store);

    let mut store = Store::open(&path, Role::Directory, pins())?;
    assert_eq!(store.failure()?, Some((target, 768, cert.clone())));
    assert_eq!(store.pending()?, Some(cursor));
    assert_eq!(store.reader().current()?.unwrap().certificate(), genesis);
    let db = store.owned.db.begin_read()?;
    assert_eq!(db.open_table(HALT)?.get(0)?.unwrap().value(), WRONG_MAP);
    assert_eq!(
        db.open_table(INPUT)?.get(0)?.unwrap().value(),
        (
            cert.as_slice(),
            768,
            all[768..].concat().as_slice(),
            &[][..]
        )
    );
    assert!(matches!(
        store.replay(&certificate(&actual, 4), 768, &all[768..], &[], 4),
        Err(Error::ReplayHalted)
    ));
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
