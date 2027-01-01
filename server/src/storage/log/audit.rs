//! Replay under the pinned log and policy without modifying the source.
//! The scratch database holds only derived state for the published prefix.

use crate::{
    Error, Result,
    storage::{
        State, events, map, reduce,
        sql::{key, number},
    },
};
use actual_trash_keys::{
    Event,
    certificate::Pins,
    tlog::{Frontier, REPLAY_WIDTH, leaf_hash},
};
use rusqlite::Connection;

pub(super) fn replay(
    db: &Connection,
    pins: &Pins<'_>,
    admitted: &Frontier,
    published: Option<&State>,
    retained: Option<&[u8]>,
) -> Result<()> {
    let size = admitted.size();
    let end = published.map_or(0, |s| s.body.tree_size());
    if end > size
        || db.query_row("SELECT count(*) FROM events", [], |r| r.get::<_, u64>(0))? != size
    {
        return Err(Error::Audit("admission count".into()));
    }
    let retained = retained.map(|cert| pins.verify(cert)).transpose()?;
    if let Some(cert) = &retained {
        let current = published.ok_or_else(|| Error::Audit("no published checkpoint".into()))?;
        current.body.check_successor(cert.body())?;
    }

    let dir = tempfile::tempdir()?;
    let mut scratch = Connection::open(dir.path().join("replay"))?;
    let tx = scratch.transaction()?;
    map::init(&tx)?;
    events::init(&tx)?;
    tx.commit()?;

    let mut state = State::genesis(pins);
    let mut frontier = Frontier::default();
    let mut source = db.prepare("SELECT idx, raw, hash FROM events ORDER BY idx")?;
    let mut occurrences = source.query([])?;
    let mut subtrees = db.prepare("SELECT idx, height, hash FROM subtrees ORDER BY idx, height")?;
    let mut roots = subtrees.query([])?;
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
            let row = occurrences.next()?.ok_or(Error::Corrupt)?;
            let bytes = row.get_ref(1)?.as_blob().map_err(|_| Error::Corrupt)?;
            if row.get::<_, i64>(0)? != key(i) || !Event::SIZES.contains(&bytes.len()) {
                return Err(Error::Audit(format!("event {i}")));
            }
            // A lookup by the recomputed hash must find these bytes first at i.
            let digest = leaf_hash(bytes);
            if row.get::<_, [u8; 64]>(2)? != digest || events::find(db, size, bytes)? != Some(i) {
                return Err(Error::Audit(format!("deduplication index at event {i}")));
            }
            frontier.append_indexed(digest, |_, height, hash| -> Result<()> {
                if height != 0 {
                    let root = roots.next()?.ok_or(Error::Corrupt)?;
                    if root.get::<_, i64>(0)? != key(i)
                        || root.get::<_, u32>(1)? != height
                        || root.get::<_, [u8; 64]>(2)? != hash
                    {
                        return Err(Error::Audit(format!(
                            "subtree ending at event {i}, height {height}"
                        )));
                    }
                }
                Ok(())
            })?;
            raw.push(bytes.to_vec());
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
            let tx = scratch.transaction()?;
            state = reduce(&tx, &tx, &state, frontier.clone(), events)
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
    if roots.next()?.is_some() || frontier != *admitted {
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
    check_histories(db, &scratch)
}

fn check_map(db: &Connection, state: &State) -> Result<()> {
    let size = state.body.tree_size();
    let mut rows = db.prepare(
        "SELECT n.path, n.version, c.previous
         FROM map_nodes AS n LEFT JOIN map_changes AS c USING(path, version)
         ORDER BY n.path, n.version",
    )?;
    let mut nodes = rows.query([])?;
    let mut count = 0u128;
    let mut links = 0u64;
    let mut last = None;
    while let Some(row) = nodes.next()? {
        let path: [u8; 66] = row.get(0)?;
        let version = number(row.get(1)?);
        let previous = match last {
            Some((p, v)) if p == path => v,
            _ => {
                count += 1;
                0
            }
        };
        if version == 0 || version > size {
            return Err(Error::Audit("map node version".into()));
        }
        // A pruned first version has no predecessor entry.
        match row.get::<_, Option<i64>>(2)? {
            Some(record) if record == key(previous) => links += 1,
            None if previous == 0 => (),
            _ => return Err(Error::Audit("map node predecessor".into())),
        }
        last = Some((path, version));
    }
    // A compressed binary tree has one fewer fork than leaves.
    let leaves = u128::from(state.body.population().count());
    if count != (2 * leaves).saturating_sub(1)
        || db.query_row("SELECT count(*) FROM map_changes", [], |r| {
            r.get::<_, u64>(0)
        })? != links
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM map_ranks WHERE modified > ?)",
            [key(size)],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::Audit("published map indexes".into()));
    }
    Ok(())
}

fn check_histories(db: &Connection, scratch: &Connection) -> Result<()> {
    // The owner, reverse lookup head and position now share a single row.
    const ROWS: &str = "SELECT idx, owner, head FROM history ORDER BY idx";
    let mut source = db.prepare(ROWS)?;
    let mut replay = scratch.prepare(ROWS)?;
    let mut actual = source.query([])?;
    let mut expected = replay.query([])?;
    while let Some(row) = expected.next()? {
        let Some(stored) = actual.next()? else {
            return Err(Error::Audit("owner history count".into()));
        };
        let index = number(row.get(0)?);
        if stored.get::<_, i64>(0)? != key(index)
            || stored.get_ref(1)? != row.get_ref(1)?
            || stored.get_ref(2)? != row.get_ref(2)?
        {
            return Err(Error::Audit(format!("owner history at event {index}")));
        }
    }
    if actual.next()?.is_some() {
        return Err(Error::Audit("owner history count".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
