//! Occurrences, complete subtrees and owner histories. All indices are
//! zero-based, including the rightmost leaf of each complete subtree.
//! Deleting an abandoned suffix also drops each subtree that crosses it.

use super::sql::{key, number};
use crate::{Error, Result};
use actual_trash_keys::{
    Event, Identity,
    directory::Leaf,
    tlog::{Frontier, Hash, cover, event_end, leaf_hash},
};
use rusqlite::{Connection, OptionalExtension, Row, params};
use std::ops::Deref;

pub(super) fn init(db: &Connection) -> Result<()> {
    let [revoke, publish, with_key] = Event::SIZES;
    db.execute_batch(&format!(
        "CREATE TABLE events (
            idx INTEGER PRIMARY KEY,
            hash BLOB NOT NULL CHECK (length(hash) = 64),
            raw BLOB NOT NULL CHECK (length(raw) IN ({revoke}, {publish}, {with_key}))
        ) STRICT;
        CREATE INDEX event_hashes ON events(hash);
        CREATE TABLE subtrees (
            idx INTEGER NOT NULL,
            height INTEGER NOT NULL CHECK (height BETWEEN 1 AND 63),
            hash BLOB NOT NULL CHECK (length(hash) = 64),
            PRIMARY KEY (idx, height)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE history (
            idx INTEGER PRIMARY KEY,
            owner BLOB NOT NULL CHECK (length(owner) = 64),
            head BLOB NOT NULL CHECK (length(head) = 64)
        ) STRICT;
        CREATE INDEX history_by_owner ON history(owner, idx);
        CREATE UNIQUE INDEX history_heads ON history(owner, head);"
    ))?;
    Ok(())
}

/// Remove private occurrences at or above size and just their index entries.
pub(super) fn discard_after(db: &Connection, size: u64) -> Result<()> {
    let from = [key(size)];
    db.execute("DELETE FROM history WHERE idx >= ?1", from)?;
    db.execute("DELETE FROM subtrees WHERE idx >= ?1", from)?;
    db.execute("DELETE FROM events WHERE idx >= ?1", from)?;
    Ok(())
}

/// Stage the exact bytes of one verified occurrence and every new root in
/// the writer's transaction. Replay can encounter identical bytes twice.
pub(super) fn append(db: &Connection, frontier: &mut Frontier, raw: &[u8]) -> Result<()> {
    let idx = key(frontier.size());
    frontier.append_indexed(leaf_hash(raw), |_, height, hash| {
        if height == 0 {
            db.prepare_cached("INSERT INTO events (idx, hash, raw) VALUES (?1, ?2, ?3)")?
                .execute(params![idx, hash, raw])?;
        } else {
            db.prepare_cached("INSERT INTO subtrees (idx, height, hash) VALUES (?1, ?2, ?3)")?
                .execute(params![idx, height, hash])?;
        }
        Ok(())
    })
}

/// Check exact bytes for log admission against the entire admitted prefix.
pub(super) fn find(db: &Connection, size: u64, raw: &[u8]) -> Result<Option<u64>> {
    let mut stmt = db.prepare_cached(
        "SELECT idx FROM events WHERE hash = ?1 AND idx < ?2 AND raw = ?3 ORDER BY idx LIMIT 1",
    )?;
    Ok(stmt
        .query_row(params![leaf_hash(raw), key(size), raw], |row| row.get(0))
        .optional()?
        .map(number))
}

// SELECTs with payloads start with the stored hash and event bytes.
fn occurrence<'a>(row: &'a Row<'_>) -> Result<&'a [u8]> {
    let raw = row.get_ref(1)?.as_blob().map_err(|_| Error::Corrupt)?;
    if !Event::SIZES.contains(&raw.len()) || leaf_hash(raw) != row.get::<_, Hash>(0)? {
        return Err(Error::Corrupt);
    }
    Ok(raw)
}

pub(super) fn event(db: &Connection, size: u64, index: u64) -> Result<Vec<u8>> {
    if index >= size {
        return Err(Error::Corrupt);
    }
    let mut stmt = db.prepare_cached("SELECT hash, raw FROM events WHERE idx = ?1")?;
    let mut rows = stmt.query([key(index)])?;
    Ok(occurrence(rows.next()?.ok_or(Error::Corrupt)?)?.to_vec())
}

/// Cover exactly [old, new) at the requested snapshot, including an
/// empty proof after the final event of a replication response.
pub(super) fn roots(db: &Connection, size: u64, old: u64, new: u64) -> Result<Vec<Hash>> {
    if new > size {
        return Err(Error::Corrupt);
    }
    let mut leaves = db.prepare_cached("SELECT hash FROM events WHERE idx = ?1")?;
    let mut nodes =
        db.prepare_cached("SELECT hash FROM subtrees WHERE idx = ?1 AND height = ?2")?;
    let mut result = Vec::new();
    for (start, height) in cover(old, new)? {
        let hash = if height == 0 {
            leaves.query_row([key(start)], |row| row.get(0))
        } else {
            let last = start + (1u64 << height) - 1;
            nodes.query_row(params![key(last), height], |row| row.get(0))
        };
        result.push(hash.optional()?.ok_or(Error::Corrupt)?);
    }
    Ok(result)
}

/// Raw events followed by the compact cover of the remaining interval (§7.2).
pub(super) fn interval(db: &Connection, size: u64, start: u64, end: u64) -> Result<Vec<u8>> {
    if end > size {
        return Err(Error::Corrupt);
    }
    let stop = event_end(start, end)?;
    let mut bytes = Vec::with_capacity((stop - start) as usize * Event::MAX_SIZE);
    scan(db, start, stop, |raw| {
        bytes.extend_from_slice(raw);
        Ok(true)
    })?;
    bytes.extend_from_slice(roots(db, size, stop, end)?.as_flattened());
    Ok(bytes)
}

/// Visit a dense range in order and check every stored hash. The visitor
/// returns false to stop at the first event outside the batch budget.
pub(super) fn scan(
    db: &Connection,
    start: u64,
    end: u64,
    mut visit: impl FnMut(&[u8]) -> Result<bool>,
) -> Result<()> {
    let mut stmt = db.prepare_cached(
        "SELECT hash, raw, idx FROM events WHERE idx >= ?1 AND idx < ?2 ORDER BY idx",
    )?;
    let mut rows = stmt.query([key(start), key(end)])?;
    for index in start..end {
        let row = rows.next()?.ok_or(Error::Corrupt)?;
        if key(index) != row.get::<_, i64>(2)? {
            return Err(Error::Corrupt);
        }
        if !visit(occurrence(row)?)? {
            break;
        }
    }
    Ok(())
}

/// Called after every history append, including ineffective publications.
pub(super) fn record(db: &Connection, leaf: &Leaf) -> Result<()> {
    let index = leaf.modified.checked_sub(1).ok_or(Error::Corrupt)?;
    db.prepare_cached("INSERT INTO history (idx, owner, head) VALUES (?1, ?2, ?3)")?
        .execute(params![key(index), leaf.id.as_bytes(), leaf.head])?;
    Ok(())
}

/// Resolve a one-based maximum selected by progressive opening.
pub(super) fn owner(db: &Connection, size: u64, position: u64) -> Result<Identity> {
    if position > size {
        return Err(Error::Corrupt);
    }
    let index = position.checked_sub(1).ok_or(Error::Corrupt)?;
    let id = db
        .prepare_cached("SELECT owner FROM history WHERE idx = ?1")?
        .query_row([key(index)], |row| row.get(0))
        .optional()?
        .ok_or(Error::Corrupt)?;
    Ok(Identity::from_bytes(id))
}

/// Emit the nonempty audit interval (old, new] in order. Missing or
/// reversed endpoints produce no output. The serving prefix is immutable.
/// Finish each read transaction before waiting for the consumer.
pub(super) fn history<R: Deref<Target = Connection>>(
    mut read: impl FnMut() -> Result<R>,
    size: u64,
    id: Identity,
    old: &Hash,
    new: &Hash,
    mut emit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<bool> {
    if old == new {
        return Ok(false);
    }
    let (mut first, last) = {
        let db = read()?;
        let mut heads = db.prepare_cached(
            "SELECT idx FROM history WHERE owner = ?1 AND head = ?2 AND idx < ?3",
        )?;
        let mut locate = |hash: &Hash| {
            heads
                .query_row(params![id.as_bytes(), hash, key(size)], |row| row.get(0))
                .optional()
                .map(|idx| idx.map(number))
        };
        let Some(last) = locate(new)? else {
            return Ok(false);
        };
        let first = if *old == Leaf::empty(id).head {
            0
        } else {
            let Some(previous) = locate(old)? else {
                return Ok(false);
            };
            if previous >= last {
                return Ok(false);
            }
            previous + 1
        };
        (first, last)
    };
    while first <= last {
        let mut chunk = Vec::new();
        {
            let db = read()?;
            let mut stmt = db.prepare_cached(
                "SELECT e.hash, e.raw, h.idx, h.head
                 FROM history h LEFT JOIN events e ON e.idx = h.idx
                 WHERE h.owner = ?1 AND h.idx BETWEEN ?2 AND ?3
                 ORDER BY h.idx LIMIT 16",
            )?;
            let mut rows = stmt.query(params![id.as_bytes(), key(first), key(last)])?;
            while let Some(row) = rows.next()? {
                let index = number(row.get(2)?);
                if index == last && row.get::<_, Hash>(3)? != *new {
                    return Err(Error::Corrupt);
                }
                chunk.push((index, occurrence(row)?.to_vec()));
            }
        }
        first = chunk.last().ok_or(Error::Corrupt)?.0 + 1;
        for (index, bytes) in chunk {
            emit(index, &bytes)?;
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash_keys::{SigningRequest, directory::Effect};
    use verified_garbage::mldsa87::SigningKey87;

    use super::super::sql::Database;

    fn database() -> Result<(Database, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("events.sqlite");
        std::fs::File::create_new(&path)?;
        let db = Database::open(&path)?;
        let tx = db.begin_write()?;
        init(&tx)?;
        tx.commit()?;
        Ok((db, dir))
    }

    fn signed(seed: u8, revoke: bool) -> Vec<u8> {
        let sk = SigningKey87::from_seed(&[seed; 32]).unwrap();
        let request = if revoke {
            SigningRequest::revoke(sk.verifying_key())
        } else {
            SigningRequest::publish(sk.verifying_key(), None, None).unwrap()
        };
        let signature = sk.sign(request.message(), request.context()).unwrap();
        request.finish(&signature).unwrap()
    }

    #[test]
    fn intervals_and_arbitrary_extensions() -> Result<()> {
        let (database, _dir) = database()?;
        let tx = database.begin_write()?;
        let raw = [signed(1, false), signed(2, false), signed(1, true)];
        let mut expected = vec![Frontier::default()];
        let mut actual = Frontier::default();
        for i in 0..513 {
            let bytes = &raw[i % 3];
            append(&tx, &mut actual, bytes)?;
            let mut next = expected.last().unwrap().clone();
            next.append(leaf_hash(bytes))?;
            assert_eq!(actual, next);
            expected.push(next);
        }
        tx.commit()?;
        let db = database.begin_read()?;
        for i in [0, 1, 2, 3, 13, 255, 256, 257, 511, 512, 513] {
            for j in [i, i + 1, i + 2, i + 99, 256, 511, 512, 513] {
                if j < i || j > 513 {
                    continue;
                }
                let proof = roots(&db, 513, i, j)?;
                let base = &expected[i as usize];
                let target = &expected[j as usize];
                assert_eq!(
                    &base.extend(&base.root(), j, &target.root(), &proof)?,
                    target
                );
            }
        }
        for (end, first, count) in [(257, 257, 0), (511, 511, 0), (513, 256, 2)] {
            let response = interval(&db, 513, 255, end)?;
            let mut rest = response.as_slice();
            for i in 255..first {
                let (event, tail) = Event::decode(rest).unwrap().unwrap();
                assert_eq!(event.as_bytes(), raw[i % 3]);
                rest = tail;
            }
            assert_eq!(rest.len(), 64 * count);
            assert_eq!(rest, roots(&db, 513, first as u64, end)?.as_flattened());
        }
        assert!(interval(&db, 512, 255, 513).is_err());
        assert!(interval(&db, 513, 256, 256).is_err());
        assert!(event(&db, 512, 512).is_err());
        assert!(roots(&db, 512, 511, 513).is_err());
        assert!(roots(&db, 513, 513, 512).is_err());
        // Discarding private progress also invalidates roots which start
        // before the cutoff and end after it.
        let tx = database.begin_write()?;
        discard_after(&tx, 255)?;
        tx.commit()?;
        assert!(roots(&*database.begin_read()?, 513, 0, 256).is_err());
        actual = expected[255].clone();
        let tx = database.begin_write()?;
        append(&tx, &mut actual, &raw[2])?;
        tx.commit()?;
        assert_ne!(actual.root(), expected[256].root());
        assert_eq!(
            roots(&*database.begin_read()?, 256, 0, 256)?,
            [actual.root()]
        );
        assert_eq!(roots(&db, 256, 0, 256)?, [expected[256].root()]);
        Ok(())
    }

    #[test]
    fn histories_and_exact_deduplication() -> Result<()> {
        let (database, _dir) = database()?;
        let tx = database.begin_write()?;
        let publish = signed(1, false);
        let revoke = signed(1, true);
        let peer = signed(2, false);
        let raw = [&publish, &peer, &publish, &revoke, &revoke, &publish];
        let id = Event::parse(&publish).unwrap().identity();
        let mut leaf = Leaf::empty(id);
        let mut heads = vec![leaf.head];
        let mut frontier = Frontier::default();
        for (i, bytes) in raw.iter().enumerate() {
            let ev = Event::parse(bytes).unwrap().verify().unwrap();
            append(&tx, &mut frontier, bytes)?;
            if ev.event().identity() == id && leaf.apply(i as u64, &ev)? != Effect::RepeatedRevoke {
                record(&tx, &leaf)?;
                heads.push(leaf.head);
            }
        }
        tx.commit()?;
        let db = database.begin_read()?;
        assert_eq!(heads.len(), 5);
        assert_eq!(find(&db, 0, &publish)?, None);
        assert_eq!(find(&db, 6, &publish)?, Some(0));
        assert_eq!(find(&db, 3, &revoke)?, None);
        assert_eq!(find(&db, 6, &revoke)?, Some(3));
        assert_eq!(event(&db, 3, 2)?, publish);
        assert_eq!(owner(&db, 6, 3)?, id);
        assert!(owner(&db, 2, 3).is_err());
        assert!(owner(&db, 6, 5).is_err());
        assert!(owner(&db, 6, 0).is_err());
        let read = |size, old, new| -> Result<Vec<u64>> {
            let mut delivered = Vec::new();
            let found = history(
                || Ok(&*db),
                size,
                id,
                &old,
                &new,
                |index, bytes| {
                    assert_eq!(bytes, raw[index as usize]);
                    delivered.push(index);
                    Ok(())
                },
            )?;
            assert_eq!(found, !delivered.is_empty());
            Ok(delivered)
        };
        assert_eq!(read(6, heads[0], heads[4])?, [0, 2, 3, 5]);
        assert_eq!(read(6, heads[1], heads[3])?, [2, 3]);
        assert!(read(5, heads[0], heads[4])?.is_empty());
        assert!(read(6, heads[2], heads[2])?.is_empty());
        assert!(read(6, heads[2], heads[1])?.is_empty());
        assert!(read(6, [7; 64], heads[3])?.is_empty());
        assert!(read(6, heads[0], [7; 64])?.is_empty());
        let mut calls = 0;
        let failed = history(
            || Ok(&*db),
            6,
            id,
            &heads[0],
            &heads[4],
            |_, _| {
                calls += 1;
                Err(Error::Stale)
            },
        );
        assert!(matches!(failed, Err(Error::Stale)));
        assert_eq!(calls, 1);
        let tx = database.begin_write()?;
        discard_after(&tx, 3)?;
        tx.commit()?;
        let current = database.begin_read()?;
        assert_eq!(find(&current, 6, &publish)?, Some(0));
        assert_eq!(find(&current, 6, &revoke)?, None);
        assert_eq!(owner(&current, 3, 3)?, id);
        assert!(owner(&current, 6, 4).is_err());
        assert!(!history(
            || database.begin_read(),
            6,
            id,
            &heads[0],
            &heads[4],
            |_, _| unreachable!()
        )?);
        assert_eq!(read(6, heads[0], heads[4])?, [0, 2, 3, 5]);
        // A matching index hash alone cannot deduplicate different bytes.
        let tx = database.begin_write()?;
        tx.execute(
            "UPDATE events SET hash = ?1 WHERE idx = ?2",
            params![leaf_hash(&peer), key(0)],
        )?;
        tx.commit()?;
        let db = database.begin_read()?;
        assert_eq!(find(&db, 1, &peer)?, None);
        assert!(matches!(event(&db, 6, 0), Err(Error::Corrupt)));
        Ok(())
    }

    #[test]
    fn failed_subtree_write_preserves_frontier() -> Result<()> {
        let (database, _dir) = database()?;
        let raw = signed(1, false);
        let mut frontier = Frontier::default();
        let tx = database.begin_write()?;
        append(&tx, &mut frontier, &raw)?;
        tx.commit()?;
        let old = frontier.clone();
        let tx = database.begin_write()?;
        // A conflicting parent triggers failure after staging the leaf.
        tx.execute(
            "INSERT INTO subtrees (idx, height, hash) VALUES (?1, 1, zeroblob(64))",
            [key(1)],
        )?;
        assert!(append(&tx, &mut frontier, &raw).is_err());
        assert_eq!(frontier, old);
        tx.abort()?;
        assert!(event(&*database.begin_read()?, 2, 1).is_err());
        let tx = database.begin_write()?;
        append(&tx, &mut frontier, &raw)?;
        tx.commit()?;
        assert_eq!(roots(&*database.begin_read()?, 2, 0, 2)?, [frontier.root()]);
        Ok(())
    }

    #[test]
    fn largest_representable_index() -> Result<()> {
        let (database, _dir) = database()?;
        let raw = signed(1, false);
        let last = u64::MAX - 1;
        let mut frontier = Frontier::restore(last, &[[1; 64]; 63])?;
        let tx = database.begin_write()?;
        append(&tx, &mut frontier, &raw)?;
        assert_eq!(frontier.size(), u64::MAX);
        assert!(append(&tx, &mut frontier, &raw).is_err());
        tx.commit()?;
        let db = database.begin_read()?;
        assert_eq!(find(&db, u64::MAX, &raw)?, Some(last));
        assert_eq!(interval(&db, u64::MAX, last, u64::MAX)?, raw);
        Ok(())
    }
}
