use super::*;
use std::{io, sync::mpsc, time::Duration};

#[test]
fn stalled_history_pins_the_map_but_allows_wal_reset() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins())?;
    let raw = publication(1, None);
    let owner = Event::parse(&raw).unwrap().identity();
    // The last record in the original history needs a second read chunk.
    let events = [raw.as_slice(); 18];
    let cert = certificate(&replay(&events[..17]).1, 1);
    store.replay(&cert, 0, &events[..17], &[], 1)?;
    let old = store.reader().current()?.unwrap();
    let leaf = old.leaf(owner)?;
    let next = certificate(&replay(&events).1, 2);

    std::thread::scope(|scope| -> Result<()> {
        let (blocked, ready) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        let reader = scope.spawn(move || -> Result<()> {
            let first = Leaf::empty(owner).head;
            let mut seen = 0;
            assert!(old.history(owner, &first, &leaf.head, |index, bytes| {
                if index == 0 {
                    blocked.send(()).unwrap();
                    wait.recv().unwrap();
                }
                assert_eq!(index, seen);
                assert_eq!(bytes, events[index as usize]);
                seen += 1;
                Ok(())
            })?);
            assert_eq!(seen, 17);
            assert_eq!(old.leaf(owner)?, leaf);
            let cancelled = old.history(owner, &first, &leaf.head, |_, _| {
                Err(io::Error::from(io::ErrorKind::BrokenPipe).into())
            });
            assert!(
                matches!(cancelled, Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe)
            );
            Ok(())
        });
        ready.recv().unwrap();
        store.replay(&next, 17, &events[17..], &[], 2)?;
        store.prune(2 + RETENTION)?;
        assert!(store.reader().at(17)?.is_none());
        assert_eq!(store.reader().current()?.unwrap().leaf(owner)?.modified, 18);

        let db = rusqlite::Connection::open(&path)?;
        db.busy_timeout(Duration::from_millis(100))?;
        let retained_nodes = || {
            db.query_row(
                "SELECT count(*) FROM map_nodes WHERE version = ?",
                [sql::key(17)],
                |r| r.get::<_, i64>(0),
            )
        };
        assert_eq!(retained_nodes()?, 1);
        // A concurrent background PASSIVE checkpoint can briefly own the
        // checkpoint lock. A read held by the callback would block every try.
        let started = Instant::now();
        loop {
            let (busy, frames, copied): (i32, i32, i32) =
                db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            if busy == 0 {
                assert_eq!((frames, copied), (0, 0));
                break;
            }
            // A competing checkpoint returns BUSY without frame counts.
            // A reader blocking the reset returns actual counts.
            assert_eq!((busy, frames, copied), (1, -1, -1));
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(10));
        }
        resume.send(()).unwrap();
        reader.join().unwrap()?;
        store.prune(2 + RETENTION)?;
        assert_eq!(retained_nodes()?, 0);
        Ok(())
    })
}
