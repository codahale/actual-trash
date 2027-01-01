//! Persist authenticated input before the checks whose failure must halt
//! replay. Resolve interrupted checks locally before starting the poller.

use super::{
    Role, State, Store, events, recover_progress, reduce,
    sql::{key, number},
};
use crate::{Error, Result};
use actual_trash_keys::{
    Event,
    certificate::{Body, Error as Verification},
    directory::Value,
    tlog::{Frontier, Hash, REPLAY_WIDTH, leaf_hash},
};
use rusqlite::{Connection, OptionalExtension, params};

const BAD_EVENT: u8 = 1;
const WRONG_MAP: u8 = 2;

pub(super) fn init(tx: &Connection) -> Result<()> {
    tx.execute_batch(
        "CREATE TABLE authenticated_batch(
            id INTEGER PRIMARY KEY CHECK(id = 0),
            certificate BLOB NOT NULL,
            start INTEGER NOT NULL,
            events BLOB NOT NULL,
            roots BLOB NOT NULL
        ) STRICT;
        CREATE TABLE replay_halt(
            id INTEGER PRIMARY KEY CHECK(id = 0),
            reason INTEGER NOT NULL CHECK(reason IN (1, 2))
        ) STRICT;",
    )?;
    Ok(())
}

pub(super) fn outstanding(db: &Connection) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM authenticated_batch) OR EXISTS(SELECT 1 FROM replay_halt)",
        [],
        |row| row.get(0),
    )?)
}

fn halt_reason(db: &Connection) -> Result<Option<u8>> {
    Ok(db
        .query_row("SELECT reason FROM replay_halt", [], |row| row.get(0))
        .optional()?)
}

struct Evidence {
    certificate: Vec<u8>,
    start: u64,
    events: Vec<u8>,
    roots: Vec<u8>,
}

fn evidence(db: &Connection) -> Result<Option<Evidence>> {
    Ok(db
        .query_row(
            "SELECT certificate, start, events, roots FROM authenticated_batch",
            [],
            |row| {
                Ok(Evidence {
                    certificate: row.get(0)?,
                    start: number(row.get(1)?),
                    events: row.get(2)?,
                    roots: row.get(3)?,
                })
            },
        )
        .optional()?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Poll,
    Resolve,
    Recover,
}

pub(super) struct Batch<'a> {
    pub certificate: &'a [u8],
    pub start: u64,
    pub raw: &'a [&'a [u8]],
    pub remaining: &'a [Hash],
}

impl Store<'_> {
    pub(super) fn failure(&self) -> Result<Option<(Body, u64, Vec<u8>)>> {
        let db = self.owned.db.begin_read()?;
        self.failure_at(&db)
    }

    fn failure_at(&self, db: &Connection) -> Result<Option<(Body, u64, Vec<u8>)>> {
        let Some(reason) = halt_reason(db)? else {
            return Ok(None);
        };
        if !matches!(reason, BAD_EVENT | WRONG_MAP) {
            return Err(Error::Corrupt);
        }
        let (cert, start) = db
            .query_row(
                "SELECT certificate, start FROM authenticated_batch",
                [],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, number(row.get(1)?))),
            )
            .optional()?
            .ok_or(Error::Corrupt)?;
        let body = self.pins.verify(&cert)?.body().clone();
        let base = self.base(db)?;
        body.check_successor(&base.body)?;
        if start < base.body.tree_size() || start >= body.tree_size() {
            return Err(Error::Corrupt);
        }
        Ok(Some((body, start, cert)))
    }

    pub(super) fn resolve(&mut self, now: u64) -> Result<()> {
        let db = self.owned.db.begin_read()?;
        if self.failure_at(&db)?.is_some() {
            return Ok(());
        }
        let Some(saved) = evidence(&db)? else {
            return Ok(());
        };
        drop(db);
        let mut events = saved.events.as_slice();
        let mut raw = Vec::new();
        while !events.is_empty() {
            if raw.len() >= REPLAY_WIDTH as usize {
                return Err(Error::Corrupt);
            }
            let (event, rest) = Event::decode(events)
                .map_err(|_| Error::Corrupt)?
                .ok_or(Error::Corrupt)?;
            raw.push(event.as_bytes());
            events = rest;
        }
        let (remaining, extra) = saved.roots.as_chunks::<64>();
        if !extra.is_empty() || raw.is_empty() {
            return Err(Error::Corrupt);
        }
        let input = Batch {
            certificate: &saved.certificate,
            start: saved.start,
            raw: &raw,
            remaining,
        };
        match self.apply(input, now, Mode::Resolve) {
            Err(Error::Verification(Verification::InvalidEvent | Verification::InvalidBody))
                if self.failure()?.is_some() =>
            {
                Ok(())
            }
            result => result.map(drop),
        }
    }

    /// Install the exact upstream certificate or one proved event interval.
    /// A bad proof remains retryable. A bad authenticated event or reduction
    /// disables automatic replay, even after a crash.
    pub fn replay(
        &mut self,
        certificate: &[u8],
        start: u64,
        raw: &[&[u8]],
        remaining: &[Hash],
        now: u64,
    ) -> Result<()> {
        self.apply(
            Batch {
                certificate,
                start,
                raw,
                remaining,
            },
            now,
            Mode::Poll,
        )
        .map(drop)
    }

    fn halt(&self, mode: Mode, reason: u8) -> Result<()> {
        if mode != Mode::Recover {
            let tx = self.owned.write()?;
            tx.execute("INSERT INTO replay_halt(id, reason) VALUES(0, ?)", [reason])?;
            tx.commit()?;
        }
        Ok(())
    }

    pub(super) fn apply(
        &mut self,
        input: Batch<'_>,
        now: u64,
        mode: Mode,
    ) -> Result<Option<Frontier>> {
        if self.owned.role != Role::Directory {
            return Err(Error::Configuration);
        }
        let Batch {
            certificate,
            start,
            raw,
            remaining,
        } = input;
        // Select the serving and private cursors under the writer lock. The
        // saved input prevents another poll from advancing between commits.
        let mut tx = self.owned.write()?;
        match mode {
            Mode::Poll if outstanding(&tx)? => return Err(Error::ReplayHalted),
            Mode::Recover
                if !self
                    .failure_at(&tx)?
                    .is_some_and(|(_, _, cert)| cert == certificate) =>
            {
                return Err(Error::ReplayHalted);
            }
            _ => (),
        }
        let base = self.base(&tx)?;
        let verified = self.pins.verify(certificate)?;
        let target = verified.body();
        target.check_successor(&base.body)?;
        let prior = recover_progress(&tx, &self.pins, &base.body)?;
        let base_size = base.body.tree_size();
        let state = match prior {
            Some(p) if p.target == certificate => p.state,
            Some(_) => return Err(Error::Stale),
            None => base,
        };
        if start != state.body.tree_size() {
            return Err(Error::Stale);
        }
        if start == target.tree_size() {
            if !raw.is_empty() || !remaining.is_empty() || mode != Mode::Poll {
                return Err(Verification::Malformed.into());
            }
            state.install(&tx, certificate, now)?;
            tx.commit()?;
            return Ok(None);
        }

        let end = start
            .checked_add(raw.len() as u64)
            .ok_or(Verification::Malformed)?;
        if raw.is_empty()
            || raw.len() as u64 > REPLAY_WIDTH
            || end > target.tree_size()
            || (end < target.tree_size() && !end.is_multiple_of(REPLAY_WIDTH))
        {
            return Err(Verification::Malformed.into());
        }
        let mut frontier = state.frontier.clone();
        let mut parsed = Vec::with_capacity(raw.len());
        for &bytes in raw {
            parsed.push(Event::parse(bytes).map_err(|_| Verification::Malformed)?);
            frontier.append(leaf_hash(bytes))?;
        }
        frontier
            .extend(
                &frontier.root(),
                target.tree_size(),
                target.log_root(),
                remaining,
            )
            .map_err(|_| Verification::InvalidProof)?;
        if mode == Mode::Poll {
            tx.execute(
                "INSERT INTO authenticated_batch(id, certificate, start, events, roots)
                 VALUES(0, ?, ?, ?, ?)",
                params![
                    certificate,
                    key(start),
                    raw.concat(),
                    remaining.as_flattened()
                ],
            )?;
            tx.commit()?;
            tx = self.owned.write()?;
        }

        let mut indexed = state.frontier.clone();
        for &bytes in raw {
            events::append(&tx, &mut indexed, bytes)?;
        }
        let next = match reduce(&tx, &state, indexed, parsed) {
            Err(Error::Verification(Verification::InvalidEvent)) => {
                tx.abort()?;
                self.halt(mode, BAD_EVENT)?;
                return Err(Verification::InvalidEvent.into());
            }
            other => other?,
        };
        let complete = end == target.tree_size();
        if complete {
            if next.body != *target {
                tx.abort()?;
                self.halt(mode, WRONG_MAP)?;
                return Err(Verification::InvalidBody.into());
            }
            next.install(&tx, certificate, now)?;
        } else {
            next.stage(&tx, certificate, base_size)?;
        }
        if mode != Mode::Recover || complete {
            if tx.execute("DELETE FROM authenticated_batch", [])? != 1 {
                return Err(Error::Corrupt);
            }
            tx.execute("DELETE FROM replay_halt", [])?;
        }
        tx.commit_replay()?;
        Ok((!complete).then_some(next.frontier))
    }

    // A reset can only repair a private suffix. Check the serving roots
    // and that the serving event keys form a dense prefix.
    pub(super) fn check_private(&mut self, db: &Connection, base: &State) -> Result<()> {
        let start = base.body.tree_size();
        base.paths(db, &[])?;
        let count: u64 = db.query_row("SELECT count(*) FROM events", [], |row| row.get(0))?;
        if count < start || events::roots(db, start, 0, start)? != base.frontier.roots() {
            return Err(Error::Corrupt);
        }
        // Only a gap requires counting the private rows separately.
        let last: Option<i64> =
            db.query_row("SELECT max(idx) FROM events", [], |row| row.get(0))?;
        if last.map(number) != count.checked_sub(1) {
            let private: u64 = db.query_row(
                "SELECT count(*) FROM events WHERE idx >= ?",
                [key(start)],
                |row| row.get(0),
            )?;
            if count - private != start {
                return Err(Error::Corrupt);
            }
        }
        // Only operator recovery can change a halted replay.
        if halt_reason(db)?.is_some() {
            return Ok(());
        }
        let result = (|| {
            let Some(progress) = recover_progress(db, &self.pins, &base.body)? else {
                if count != start {
                    return Err(Error::Corrupt);
                }
                return Ok(());
            };
            let end = progress.state.body.tree_size();
            if count != end {
                return Err(Error::Corrupt);
            }
            check_indexes(db, base.frontier.clone(), &progress.state)
        })();
        match result {
            // Retain the exact prefix needed to resolve authenticated input.
            Err(Error::Corrupt | Error::Verification(_)) if !outstanding(db)? => {
                self.reset_private()
            }
            other => other,
        }
    }
}

// The frontier and root alone do not establish that the suffix can serve
// arbitrary extensions, owner audits and progressive openings after promotion.
fn check_indexes(db: &Connection, mut frontier: Frontier, state: &State) -> Result<()> {
    let end = state.body.tree_size();
    // The history primary key enforces one owner per event. Its unique
    // (owner, head) index supplies the reverse lookup from the same row.
    let extra: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM history WHERE idx >= ?)",
        [key(end)],
        |row| row.get(0),
    )?;
    if extra {
        return Err(Error::Corrupt);
    }
    let mut subtrees = db.prepare("SELECT hash FROM subtrees WHERE idx = ? AND height = ?")?;
    let mut history = db.prepare("SELECT owner, head FROM history WHERE idx = ?")?;
    let mut batch = Vec::with_capacity(REPLAY_WIDTH as usize);
    while frontier.size() < end {
        let start = frontier.size();
        for index in start..start.saturating_add(REPLAY_WIDTH).min(end) {
            let raw = events::event(db, end, index)?;
            let event = Event::parse(&raw).map_err(|_| Error::Corrupt)?;
            batch.push((event.identity(), event.is_revoke()));
            frontier.append_indexed(leaf_hash(&raw), |_, height, hash| -> Result<()> {
                if height != 0
                    && subtrees
                        .query_row(params![key(index), height], |row| row.get::<_, Hash>(0))
                        .optional()?
                        != Some(hash)
                {
                    return Err(Error::Corrupt);
                }
                Ok(())
            })?;
        }
        let mut ids = batch.iter().map(|&(id, _)| id).collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        let view = state.paths(db, &ids)?;
        for (index, (id, revoke)) in (start..).zip(batch.drain(..)) {
            let leaf = view.leaf(id)?;
            let row = history
                .query_row([key(index)], |row| {
                    Ok((row.get::<_, Hash>(0)?, row.get::<_, Hash>(1)?))
                })
                .optional()?;
            // The first revocation is terminal, so its index in the final
            // leaf distinguishes repeated revokes from history appends.
            if revoke && matches!(leaf.value, Value::Revoked { index: first, .. } if first < index)
            {
                if row.is_some() {
                    return Err(Error::Corrupt);
                }
                continue;
            }
            let (owner, head) = row.ok_or(Error::Corrupt)?;
            if leaf.modified <= index
                || (leaf.modified == index + 1 && head != leaf.head)
                || &owner != id.as_bytes()
            {
                return Err(Error::Corrupt);
            }
        }
    }
    if frontier != state.frontier {
        return Err(Error::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
