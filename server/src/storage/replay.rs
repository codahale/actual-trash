//! Persist authenticated input before the checks whose failure must halt
//! replay. Resolve interrupted checks locally before starting the poller.

use super::{Role, State, Store, events, recover_progress, reduce};
use crate::{Error, Result};
use actual_trash_keys::{
    Event,
    certificate::{Body, Error as Verification},
    directory::Value,
    tlog::{Frontier, Hash, REPLAY_WIDTH, leaf_hash},
};
use redb::{
    ReadTransaction, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
    WriteTransaction,
};

type Evidence<'a> = (&'a [u8], u64, &'a [u8], &'a [u8]);
const INPUT: TableDefinition<u8, Evidence<'_>> = TableDefinition::new("authenticated_batch");
const HALT: TableDefinition<u8, u8> = TableDefinition::new("replay_halt");
const BAD_EVENT: u8 = 1;
const WRONG_MAP: u8 = 2;

pub(super) fn init(tx: &WriteTransaction) -> Result<()> {
    tx.open_table(INPUT)?;
    tx.open_table(HALT)?;
    Ok(())
}

pub(super) fn outstanding(db: &ReadTransaction) -> Result<bool> {
    Ok(db.open_table(INPUT)?.get(0)?.is_some() || db.open_table(HALT)?.get(0)?.is_some())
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
        let Some(row) = db.open_table(HALT)?.get_owned(0)? else {
            return Ok(None);
        };
        if !matches!(row.value(), BAD_EVENT | WRONG_MAP) {
            return Err(Error::Corrupt);
        }
        let row = db.open_table(INPUT)?.get_owned(0)?.ok_or(Error::Corrupt)?;
        let (cert, start, _, _) = row.value();
        let body = self.pins.verify(cert)?.body().clone();
        let base = self.base(&db)?;
        body.check_successor(&base.body)?;
        if start < base.body.tree_size() || start >= body.tree_size() {
            return Err(Error::Corrupt);
        }
        Ok(Some((body, start, cert.to_vec())))
    }

    pub(super) fn resolve(&mut self, now: u64) -> Result<()> {
        let db = self.owned.db.begin_read()?;
        if self.failure()?.is_some() {
            return Ok(());
        }
        let Some(row) = db.open_table(INPUT)?.get_owned(0)? else {
            return Ok(());
        };
        let (certificate, start, mut events, roots) = row.value();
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
        let (remaining, extra) = roots.as_chunks::<64>();
        if !extra.is_empty() || raw.is_empty() {
            return Err(Error::Corrupt);
        }
        let input = Batch {
            certificate,
            start,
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
            tx.open_table(HALT)?.insert(0, reason)?;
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
        if self.role != Role::Directory {
            return Err(Error::Configuration);
        }
        let Batch {
            certificate,
            start,
            raw,
            remaining,
        } = input;
        let db = self.owned.db.begin_read()?;
        match mode {
            Mode::Poll if outstanding(&db)? => return Err(Error::ReplayHalted),
            Mode::Recover
                if !self
                    .failure()?
                    .is_some_and(|(_, _, cert)| cert == certificate) =>
            {
                return Err(Error::ReplayHalted);
            }
            _ => (),
        }
        let base = self.base(&db)?;
        let verified = self.pins.verify(certificate)?;
        let target = verified.body();
        target.check_successor(&base.body)?;
        let prior = recover_progress(&db, &self.pins, &base.body)?;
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
            let tx = self.owned.write()?;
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
            let tx = self.owned.write()?;
            tx.open_table(INPUT)?.insert(
                0,
                (
                    certificate,
                    start,
                    raw.concat().as_slice(),
                    remaining.as_flattened(),
                ),
            )?;
            tx.commit()?;
        }

        let tx = self.owned.write()?;
        let mut indexed = state.frontier.clone();
        for &bytes in raw {
            events::append(&tx, &mut indexed, bytes)?;
        }
        let next = match reduce(&db, &tx, &state, indexed, parsed) {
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
            tx.open_table(INPUT)?.remove(0)?.ok_or(Error::Corrupt)?;
            tx.open_table(HALT)?.remove(0)?;
        }
        tx.commit()?;
        Ok((!complete).then_some(next.frontier))
    }

    // A reset can only repair a private suffix. Check the serving roots
    // and that the serving event keys form a dense prefix.
    pub(super) fn check_private(&mut self, db: &ReadTransaction, base: &State) -> Result<()> {
        let start = base.body.tree_size();
        base.paths(db, &[])?;
        let events = db.open_table(events::EVENTS)?;
        let count = events.len()?;
        if count < start || events::roots(db, start, 0, start)? != base.frontier.roots() {
            return Err(Error::Corrupt);
        }
        // Only a gap requires counting the private rows separately.
        if events.last()?.map(|(key, _)| key.value()) != count.checked_sub(1) {
            let mut serving = count;
            for row in events.range(start..)? {
                row?;
                serving -= 1;
            }
            if serving != start {
                return Err(Error::Corrupt);
            }
        }
        // Only operator recovery can change a halted replay.
        if db.open_table(HALT)?.get(0)?.is_some() {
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
fn check_indexes(db: &ReadTransaction, mut frontier: Frontier, state: &State) -> Result<()> {
    let subtrees = db.open_table(events::SUBTREES)?;
    let owners = db.open_table(events::OWNERS)?;
    let history = db.open_table(events::HISTORY)?;
    let heads = db.open_table(events::HEADS)?;
    let end = state.body.tree_size();
    // Each history append has exactly one row in each table. The walk
    // below checks the expected rows but cannot see another identity's
    // extra history or head at the same index.
    if owners.len()? != history.len()?
        || owners.len()? != heads.len()?
        || owners
            .last()?
            .is_some_and(|(index, _)| index.value() >= end)
    {
        return Err(Error::Corrupt);
    }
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
                        .get((index, height))?
                        .is_none_or(|row| *row.value() != hash)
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
            let owner = owners.get(index)?;
            let row = history.get((id.as_bytes(), index))?;
            // The first revocation is terminal, so its index in the final
            // leaf distinguishes repeated revokes from history appends.
            if revoke && matches!(leaf.value, Value::Revoked { index: first, .. } if first < index)
            {
                if owner.is_some() || row.is_some() {
                    return Err(Error::Corrupt);
                }
                continue;
            }
            let head = row.ok_or(Error::Corrupt)?;
            if leaf.modified <= index
                || (leaf.modified == index + 1 && head.value() != &leaf.head)
                || owner.is_none_or(|entry| entry.value() != id.as_bytes())
                || heads
                    .get((id.as_bytes(), head.value()))?
                    .is_none_or(|entry| entry.value() != index)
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
