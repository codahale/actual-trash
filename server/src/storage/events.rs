//! Occurrences, complete subtrees and owner histories. All indices are
//! zero-based, including the rightmost leaf of each complete subtree.
//! Deleting an abandoned suffix also drops each subtree that crosses it.

use crate::{Error, Result};
use actual_trash_keys::{
    Event, Identity,
    directory::Leaf,
    tlog::{Frontier, Hash, cover, event_end, leaf_hash},
};
use redb::{
    ReadTransaction, ReadableTable, ReadableTableMetadata, TableDefinition, WriteTransaction,
};
use std::borrow::Cow;

// A single 8,861-byte value would use four 4 KiB pages. Leave room for
// the hash and table overhead in two pages and pack the tails separately.
const INLINE: usize = 8000;
pub(super) const EVENTS: TableDefinition<u64, (&Hash, &[u8])> = TableDefinition::new("events");
pub(super) const TAILS: TableDefinition<u64, &[u8]> = TableDefinition::new("event_tails");
pub(super) const EVENT_HASHES: TableDefinition<(&Hash, u64), ()> =
    TableDefinition::new("event_hashes");
pub(super) const SUBTREES: TableDefinition<(u64, u32), &Hash> = TableDefinition::new("subtrees");
pub(super) const HISTORY: TableDefinition<(&Hash, u64), &Hash> = TableDefinition::new("history");
pub(super) const HEADS: TableDefinition<(&Hash, &Hash), u64> =
    TableDefinition::new("history_heads");
pub(super) const OWNERS: TableDefinition<u64, &Hash> = TableDefinition::new("history_owners");

pub(super) fn init(db: &WriteTransaction) -> Result<()> {
    db.open_table(EVENTS)?;
    db.open_table(TAILS)?;
    db.open_table(EVENT_HASHES)?;
    db.open_table(SUBTREES)?;
    db.open_table(HISTORY)?;
    db.open_table(HEADS)?;
    db.open_table(OWNERS)?;
    Ok(())
}

/// Remove private occurrences at or above size and just their index entries.
/// The transaction's readers continue to observe their original versions.
pub(super) fn discard_after(db: &WriteTransaction, size: u64) -> Result<()> {
    let mut events = db.open_table(EVENTS)?;
    db.open_table(TAILS)?.retain_in(size.., |_, _| false)?;
    let mut hashes = db.open_table(EVENT_HASHES)?;
    for row in events.extract_if(size.., |_, _| true)? {
        let (index, event) = row?;
        let (hash, _) = event.value();
        hashes.remove((hash, index.value()))?;
    }
    // A lost private occurrence leaves no hash to look up. Scan by
    // position only if the suffix walk left an inconsistent index.
    if hashes.len()? != size {
        hashes.retain(|(_, index), _| index < size)?;
        if hashes.len()? != size {
            return Err(Error::Corrupt);
        }
    }
    db.open_table(SUBTREES)?
        .retain_in((size, 0).., |_, _| false)?;
    let mut owners = db.open_table(OWNERS)?;
    let mut history = db.open_table(HISTORY)?;
    let mut heads = db.open_table(HEADS)?;
    // Missing cross-references make the usual suffix walk incomplete.
    // Only in this case scan both owner-keyed tables by event position.
    if owners.len()? != history.len()? || owners.len()? != heads.len()? {
        owners.retain_in(size.., |_, _| false)?;
        history.retain(|(_, index), _| index < size)?;
        heads.retain(|_, index| index < size)?;
        if owners.len()? != history.len()? || owners.len()? != heads.len()? {
            return Err(Error::Corrupt);
        }
        return Ok(());
    }
    for row in owners.extract_if(size.., |_, _| true)? {
        let (index, owner) = row?;
        let head = history
            .remove((owner.value(), index.value()))?
            .ok_or(Error::Corrupt)?;
        let at = heads
            .remove((owner.value(), head.value()))?
            .ok_or(Error::Corrupt)?;
        if at.value() != index.value() {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Stage the exact bytes of one verified occurrence and every new root in
/// the writer's transaction. Replay can encounter identical bytes twice.
pub(super) fn append(db: &WriteTransaction, frontier: &mut Frontier, raw: &[u8]) -> Result<()> {
    let index = frontier.size();
    let (inline, tail) = raw.split_at(raw.len().min(INLINE));
    frontier.append_indexed(leaf_hash(raw), |_, height, hash| {
        if height == 0 {
            if db
                .open_table(EVENTS)?
                .insert(index, (&hash, inline))?
                .is_some()
                || (!tail.is_empty() && db.open_table(TAILS)?.insert(index, tail)?.is_some())
                || db
                    .open_table(EVENT_HASHES)?
                    .insert((&hash, index), ())?
                    .is_some()
            {
                return Err(Error::Corrupt);
            }
        } else if db
            .open_table(SUBTREES)?
            .insert((index, height), &hash)?
            .is_some()
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    })
}

/// Check exact bytes for log admission against the entire admitted prefix.
pub(super) fn find(db: &ReadTransaction, size: u64, raw: &[u8]) -> Result<Option<u64>> {
    let hash = leaf_hash(raw);
    let events = db.open_table(EVENTS)?;
    let hashes = db.open_table(EVENT_HASHES)?;
    for row in hashes.range((&hash, 0)..(&hash, size))? {
        let index = row?.0.value().1;
        let hit = events.get(index)?.ok_or(Error::Corrupt)?;
        if payload(db, index, hit.value().1)? == raw {
            return Ok(Some(index));
        }
    }
    Ok(None)
}

fn payload<'a>(db: &ReadTransaction, index: u64, inline: &'a [u8]) -> Result<Cow<'a, [u8]>> {
    if inline.len() != INLINE {
        return Ok(Cow::Borrowed(inline));
    }
    let tails = db.open_table(TAILS)?;
    let tail = tails.get(index)?.ok_or(Error::Corrupt)?;
    if tail.value().len() != Event::MAX_SIZE - INLINE {
        return Err(Error::Corrupt);
    }
    Ok(Cow::Owned([inline, tail.value()].concat()))
}

fn occurrence<'a>(
    db: &ReadTransaction,
    index: u64,
    (hash, inline): (&Hash, &'a [u8]),
) -> Result<Cow<'a, [u8]>> {
    let raw = payload(db, index, inline)?;
    if !Event::SIZES.contains(&raw.len()) || leaf_hash(&raw) != *hash {
        return Err(Error::Corrupt);
    }
    Ok(raw)
}

pub(super) fn event(db: &ReadTransaction, size: u64, index: u64) -> Result<Vec<u8>> {
    if index >= size {
        return Err(Error::Corrupt);
    }
    let events = db.open_table(EVENTS)?;
    let value = events.get(index)?.ok_or(Error::Corrupt)?;
    Ok(occurrence(db, index, value.value())?.into_owned())
}

/// Cover exactly [old, new) at the requested snapshot, including an
/// empty proof after the final event of a replication response.
pub(super) fn roots(db: &ReadTransaction, size: u64, old: u64, new: u64) -> Result<Vec<Hash>> {
    if new > size {
        return Err(Error::Corrupt);
    }
    let events = db.open_table(EVENTS)?;
    let nodes = db.open_table(SUBTREES)?;
    let mut result = Vec::new();
    for (start, height) in cover(old, new)? {
        let hash = if height == 0 {
            *events.get(start)?.ok_or(Error::Corrupt)?.value().0
        } else {
            let last = start + (1u64 << height) - 1;
            *nodes.get((last, height))?.ok_or(Error::Corrupt)?.value()
        };
        result.push(hash);
    }
    Ok(result)
}

/// Raw events followed by the compact cover of the remaining interval (§7.2).
pub(super) fn interval(db: &ReadTransaction, size: u64, start: u64, end: u64) -> Result<Vec<u8>> {
    if end > size {
        return Err(Error::Corrupt);
    }
    let stop = event_end(start, end)?;
    let events = db.open_table(EVENTS)?;
    let mut rows = events.range(start..stop)?;
    let mut bytes = Vec::with_capacity((stop - start) as usize * Event::MAX_SIZE);
    for index in start..stop {
        let (at, value) = rows.next().ok_or(Error::Corrupt)??;
        if index != at.value() {
            return Err(Error::Corrupt);
        }
        bytes.extend_from_slice(&occurrence(db, index, value.value())?);
    }
    bytes.extend_from_slice(roots(db, size, stop, end)?.as_flattened());
    Ok(bytes)
}

/// Called after every history append, including ineffective publications.
pub(super) fn record(db: &WriteTransaction, leaf: &Leaf) -> Result<()> {
    let index = leaf.modified.checked_sub(1).ok_or(Error::Corrupt)?;
    let id = leaf.id.as_bytes();
    if db.open_table(OWNERS)?.insert(index, id)?.is_some()
        || db
            .open_table(HISTORY)?
            .insert((id, index), &leaf.head)?
            .is_some()
        || db
            .open_table(HEADS)?
            .insert((id, &leaf.head), index)?
            .is_some()
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}

/// Resolve a one-based maximum selected by progressive opening.
pub(super) fn owner(db: &ReadTransaction, size: u64, position: u64) -> Result<Identity> {
    if position > size {
        return Err(Error::Corrupt);
    }
    let index = position.checked_sub(1).ok_or(Error::Corrupt)?;
    let table = db.open_table(OWNERS)?;
    let id = table.get(index)?.ok_or(Error::Corrupt)?;
    Ok(Identity::from_bytes(*id.value()))
}

/// Emit the nonempty audit interval (old, new] in order, one borrowed
/// event at a time. Missing or reversed endpoints produce no output.
pub(super) fn history(
    db: &ReadTransaction,
    size: u64,
    id: Identity,
    old: &Hash,
    new: &Hash,
    mut emit: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<bool> {
    if old == new {
        return Ok(false);
    }
    let heads = db.open_table(HEADS)?;
    let Some(end) = heads.get((id.as_bytes(), new))? else {
        return Ok(false);
    };
    let last = end.value();
    if last >= size {
        return Ok(false);
    }
    let first = if *old == Leaf::empty(id).head {
        0
    } else {
        let Some(previous) = heads.get((id.as_bytes(), old))? else {
            return Ok(false);
        };
        if previous.value() >= last {
            return Ok(false);
        }
        previous.value() + 1
    };

    let events = db.open_table(EVENTS)?;
    let history = db.open_table(HISTORY)?;
    let mut seen = None;
    for row in history.range((id.as_bytes(), first)..=(id.as_bytes(), last))? {
        let (key, head) = row?;
        let index = key.value().1;
        if index == last && head.value() != new {
            return Err(Error::Corrupt);
        }
        let value = events.get(index)?.ok_or(Error::Corrupt)?;
        emit(index, &occurrence(db, index, value.value())?)?;
        seen = Some(index);
    }
    if seen != Some(last) {
        return Err(Error::Corrupt);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash_keys::{SigningRequest, directory::Effect};
    use verified_garbage::mldsa87::SigningKey87;

    use redb::{Database, ReadableDatabase};

    fn database() -> Result<(Database, tempfile::TempDir)> {
        let dir = tempfile::tempdir()?;
        let db = Database::create(dir.path().join("events.redb"))?;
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
        assert!(roots(&database.begin_read()?, 513, 0, 256).is_err());
        actual = expected[255].clone();
        let tx = database.begin_write()?;
        append(&tx, &mut actual, &raw[2])?;
        tx.commit()?;
        assert_ne!(actual.root(), expected[256].root());
        assert_eq!(
            roots(&database.begin_read()?, 256, 0, 256)?,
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
            let found = history(&db, size, id, &old, &new, |index, bytes| {
                assert_eq!(bytes, raw[index as usize]);
                delivered.push(index);
                Ok(())
            })?;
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
        let failed = history(&db, 6, id, &heads[0], &heads[4], |_, _| {
            calls += 1;
            Err(Error::Stale)
        });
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
            &current,
            6,
            id,
            &heads[0],
            &heads[4],
            |_, _| unreachable!()
        )?);
        assert_eq!(read(6, heads[0], heads[4])?, [0, 2, 3, 5]);
        // A matching index hash alone cannot deduplicate different bytes.
        let tx = database.begin_write()?;
        tx.open_table(EVENT_HASHES)?
            .insert((&leaf_hash(&peer), 0), ())?;
        tx.open_table(EVENTS)?
            .insert(0, (&leaf_hash(&peer), publish.as_slice()))?;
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
        tx.open_table(SUBTREES)?.insert((1, 1), &[0; 64])?;
        assert!(append(&tx, &mut frontier, &raw).is_err());
        assert_eq!(frontier, old);
        tx.abort()?;
        assert!(event(&database.begin_read()?, 2, 1).is_err());
        let tx = database.begin_write()?;
        append(&tx, &mut frontier, &raw)?;
        tx.commit()?;
        assert_eq!(roots(&database.begin_read()?, 2, 0, 2)?, [frontier.root()]);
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
