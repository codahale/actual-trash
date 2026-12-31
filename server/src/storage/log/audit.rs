//! Replay under the pinned log and policy without modifying the source.
//! The scratch database holds only derived state for the published prefix.

use crate::{
    Error, Result,
    storage::{State, events, map, reduce},
};
use actual_trash_keys::{
    Event,
    certificate::Pins,
    tlog::{Frontier, REPLAY_WIDTH, leaf_hash},
};
use redb::{Database, ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata};

pub(super) fn replay(
    db: &ReadTransaction,
    pins: &Pins<'_>,
    admitted: &Frontier,
    published: Option<&State>,
    retained: Option<&[u8]>,
) -> Result<()> {
    let size = admitted.size();
    let end = published.map_or(0, |s| s.body.tree_size());
    if end > size
        || db.open_table(events::EVENTS)?.len()? != size
        || db.open_table(events::EVENT_HASHES)?.len()? != size
    {
        return Err(Error::Audit("admission count".into()));
    }
    let retained = retained.map(|cert| pins.verify(cert)).transpose()?;
    if let Some(cert) = &retained {
        let current = published.ok_or_else(|| Error::Audit("no published checkpoint".into()))?;
        current.body.check_successor(cert.body())?;
    }

    let dir = tempfile::tempdir()?;
    let scratch = Database::builder()
        .set_cache_size(8 * 1024 * 1024)
        .create(dir.path().join("replay"))?;
    let tx = scratch.begin_write()?;
    map::init(&tx)?;
    events::init(&tx)?;
    tx.commit()?;

    let mut state = State::genesis(pins);
    let mut frontier = Frontier::default();
    let mut tails = 0;
    let subtrees = db.open_table(events::SUBTREES)?;
    let mut roots = subtrees.iter()?;
    while frontier.size() < size {
        let start = frontier.size();
        let mut stop = start.saturating_add(REPLAY_WIDTH).min(size);
        if start < end {
            stop = stop.min(end);
            if let Some(cert) = &retained {
                let check = cert.body().tree_size();
                if start < check {
                    stop = stop.min(check);
                }
            }
        }
        let mut raw = Vec::with_capacity((stop - start) as usize);
        for i in start..stop {
            let bytes =
                events::event(db, size, i).map_err(|e| Error::Audit(format!("event {i}: {e}")))?;
            if events::find(db, size, &bytes)? != Some(i) {
                return Err(Error::Audit(format!("deduplication index at event {i}")));
            }
            tails += u64::from(bytes.len() == Event::MAX_SIZE);
            frontier.append_indexed(leaf_hash(&bytes), |_, height, hash| -> Result<()> {
                if height != 0 {
                    let (key, value) = roots.next().ok_or(Error::Corrupt)??;
                    if key.value() != (i, height) || *value.value() != hash {
                        return Err(Error::Audit(format!(
                            "subtree ending at event {i}, height {height}"
                        )));
                    }
                }
                Ok(())
            })?;
            raw.push(bytes);
        }
        let events = raw
            .iter()
            .zip(start..)
            .map(|(bytes, index)| {
                Event::parse(bytes).map_err(|e| Error::Audit(format!("event {index}: {e}")))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(current) = published.filter(|_| start < end) {
            // Open every live path against the certified root. Rank rows
            // and node versions can differ with publication boundaries.
            let mut ids = events.iter().map(Event::identity).collect::<Vec<_>>();
            ids.sort_unstable();
            ids.dedup();
            current
                .paths(db, &ids)
                .map_err(|e| Error::Audit(format!("published paths for [{start}, {stop}): {e}")))?;
            let tx = scratch.begin_write()?;
            state = reduce(
                &scratch.begin_read()?,
                &tx,
                &state,
                frontier.clone(),
                events,
            )
            .map_err(|e| Error::Audit(format!("replaying [{start}, {stop}): {e}")))?;
            map::prune(&tx, stop)?;
            tx.commit()?;
            if let Some(cert) = &retained
                && cert.body().tree_size() == stop
                && *cert.body() != state.body
            {
                return Err(Error::Audit(format!("retained checkpoint at size {stop}")));
            }
        } else {
            // Standalone validity applies even beyond a pending target.
            for (event, i) in events.into_iter().zip(start..) {
                event
                    .verify()
                    .map_err(|e| Error::Audit(format!("event {i}: {e}")))?;
            }
        }
    }
    if roots.next().transpose()?.is_some()
        || db.open_table(events::TAILS)?.len()? != tails
        || frontier != *admitted
    {
        return Err(Error::Audit("admitted frontier or event indexes".into()));
    }
    if let Some(current) = published
        && (current.body != state.body
            || current.frontier != state.frontier
            || current.first != state.first)
    {
        return Err(Error::Audit(format!("published checkpoint at size {end}")));
    }
    check_map(db, &state)?;
    check_histories(db, &scratch.begin_read()?)
}

fn check_map(db: &ReadTransaction, state: &State) -> Result<()> {
    let size = state.body.tree_size();
    let changes = db.open_table(map::CHANGES)?;
    let mut count = 0u128;
    let mut links = 0;
    let mut last = None;
    for row in db.open_table(map::NODES)?.iter()? {
        let (key, _) = row?;
        let (path, version) = key.value();
        let previous = match last {
            Some((p, v)) if p == *path => v,
            _ => {
                count += 1;
                0
            }
        };
        if version == 0 || version > size {
            return Err(Error::Audit("map node version".into()));
        }
        // A pruned first version has no predecessor entry.
        match changes.get((version, path))? {
            Some(record) if record.value() == previous => links += 1,
            None if previous == 0 => (),
            _ => return Err(Error::Audit("map node predecessor".into())),
        }
        last = Some((*path, version));
    }
    // A compressed binary tree has one fewer fork than leaves.
    let leaves = u128::from(state.body.population().count());
    if count != (2 * leaves).saturating_sub(1)
        || changes.len()? != links
        || db
            .open_table(map::RANKS)?
            .last()?
            .is_some_and(|(k, _)| k.value() > size)
    {
        return Err(Error::Audit("published map indexes".into()));
    }
    Ok(())
}

fn check_histories(db: &ReadTransaction, scratch: &ReadTransaction) -> Result<()> {
    let expected = scratch.open_table(events::HISTORY)?;
    let history = db.open_table(events::HISTORY)?;
    let heads = db.open_table(events::HEADS)?;
    let owners = db.open_table(events::OWNERS)?;
    let count = expected.len()?;
    if history.len()? != count || heads.len()? != count || owners.len()? != count {
        return Err(Error::Audit("owner history count".into()));
    }
    for row in expected.iter()? {
        let (key, head) = row?;
        let (owner, i) = key.value();
        if history
            .get((owner, i))?
            .is_none_or(|h| h.value() != head.value())
            || heads
                .get((owner, head.value()))?
                .is_none_or(|k| k.value() != i)
            || owners.get(i)?.is_none_or(|id| id.value() != owner)
        {
            return Err(Error::Audit(format!("owner history at event {i}")));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
