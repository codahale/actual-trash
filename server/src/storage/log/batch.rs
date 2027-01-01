//! Construct a consecutive advance from admitted bytes and the published
//! paths. Only the body is reserved. The same inputs regenerate its proof.

use crate::{
    Error, Result,
    storage::{State, events, map},
};
use actual_trash_keys::{
    Event,
    certificate::{Body, MAX_BATCH_BYTES, Pins, validate_batch, verify_events},
    directory::{Fork, Leaf, Prefix},
    tlog::{Frontier, leaf_hash},
};
use axum::body::Bytes;
use rusqlite::Connection;

pub(super) struct Batch {
    pub(super) body: Body,
    pub(super) data: Bytes,
    raw_len: usize,
    base: State,
    frontier: Frontier,
    first: Option<Prefix>,
    leaves: Vec<Leaf>,
    forks: Vec<(Prefix, Fork)>,
    ranks: Vec<(u64, [u64; 2])>,
    history: Vec<Leaf>,
}

impl Batch {
    pub(super) fn select(
        db: &Connection,
        base: &State,
        admitted: u64,
        pins: &Pins<'_>,
        max_batch_bytes: usize,
    ) -> Result<Self> {
        let reduction = MAX_BATCH_BYTES - max_batch_bytes;
        Self::build(db, base, admitted, false, |body| {
            pins.validation_budget(body) - reduction
        })
    }

    pub(super) fn recover(
        db: &Connection,
        base: &State,
        reserved: &Body,
        pins: &Pins<'_>,
    ) -> Result<Self> {
        reserved.check_successor(&base.body)?;
        let batch = Self::build(db, base, reserved.tree_size(), true, |body| {
            pins.validation_budget(body)
        })?;
        if batch.body != *reserved {
            return Err(Error::Corrupt);
        }
        Ok(batch)
    }

    fn build(
        db: &Connection,
        base: &State,
        end: u64,
        fixed: bool,
        budget: impl Fn(&Body) -> usize,
    ) -> Result<Self> {
        let start = base.body.tree_size();
        let count = end.checked_sub(start).ok_or(Error::Corrupt)?;
        // The target header can grow at a split, never shrink. Bound the
        // raw prefix before loading paths, even for a corrupt reservation.
        let upper = budget(&base.body);
        let limit = count.min((upper / Event::SIZES[0]) as u64);
        if limit == 0 || (fixed && limit != count) {
            return Err(Error::Corrupt);
        }
        let mut data = Vec::with_capacity(upper.min(limit as usize * Event::MAX_SIZE));
        let mut ranges = Vec::with_capacity(limit as usize);
        events::scan(db, start, start + limit, |raw| {
            let next = data.len() + raw.len();
            if next > upper {
                if fixed {
                    return Err(Error::Corrupt);
                }
                return Ok(false);
            }
            ranges.push(data.len()..next);
            data.extend_from_slice(raw);
            Ok(true)
        })?;
        let mut selected = ranges
            .into_iter()
            .map(|range| Event::parse(&data[range]).map_err(|_| Error::Corrupt))
            .collect::<Result<Vec<_>>>()?;
        let mut raw_len = data.len();
        let mut loaded = None;
        while !selected.is_empty() {
            let mut ids: Vec<_> = selected.iter().map(Event::identity).collect();
            ids.sort_unstable();
            ids.dedup();
            let mut view = match loaded.take() {
                Some(view) => view,
                None => timed!("paths", base.paths(db, &ids))?,
            };
            let proof = timed!("proof", view.witness_proof(&ids))?;
            let total = raw_len + proof.len();
            let mut available = upper;
            if total <= upper {
                let mut frontier = base.frontier.clone();
                let history = timed!("reduce", {
                    for event in &selected {
                        frontier.append(leaf_hash(event.as_bytes()))?;
                    }
                    let verified = verify_events(&selected).map_err(|_| Error::Corrupt)?;
                    view.append_batch(&verified)?
                });
                let body = Body::from_parts(
                    base.body.log_id(),
                    frontier.size(),
                    frontier.root(),
                    view.root(),
                    view.population().clone(),
                )?;
                available = budget(&body);
                if total <= available {
                    // Release the full path view before independently validating
                    // the wire proof. Only the publication delta survives.
                    let first = view.first();
                    let leaves = view.changed_leaves().collect();
                    let forks = view.changed_forks().collect();
                    let ranks = view.changed_ranks().collect();
                    drop(view);
                    drop(selected);
                    data.truncate(raw_len);
                    data.reserve_exact(proof.len());
                    data.extend_from_slice(&proof);
                    drop(proof);
                    if timed!(
                        "validate",
                        validate_batch(&base.body, &base.frontier, &body, &data)
                    )? != frontier
                    {
                        return Err(Error::Corrupt);
                    }
                    return Ok(Self {
                        body,
                        data: data.into(),
                        raw_len,
                        base: base.clone(),
                        frontier,
                        first,
                        leaves,
                        forks,
                        ranks,
                        history,
                    });
                }
            } else {
                // The shorter prefix opens a subset of the same paths. The
                // proof must change, but this view has not applied any events.
                loaded = Some(view);
            }
            if fixed {
                return Err(Error::Corrupt);
            }
            // Dropping a suffix changes the multiproof and possibly the
            // target depth. Always rebuild and measure the new bytes.
            let trim = (total - available).div_ceil(Event::SIZES[0]);
            let kept = selected.len().saturating_sub(trim).max(selected.len() / 2);
            for event in selected.drain(kept..) {
                raw_len -= event.as_bytes().len();
            }
        }
        Err(Error::Corrupt)
    }

    /// The log may have admitted a suffix while witnesses validated the batch.
    /// Bind the staged changes to the exact base and recheck the reserved
    /// bytes against the live transaction before installing any rows.
    pub(super) fn install(&self, tx: &Connection, base: &State) -> Result<State> {
        if &self.base != base {
            return Err(Error::Stale);
        }
        let size = self.body.tree_size();
        let mut data = self.data.get(..self.raw_len).ok_or(Error::Corrupt)?;
        events::scan(tx, base.body.tree_size(), size, |raw| {
            data = data.strip_prefix(raw).ok_or(Error::Corrupt)?;
            Ok(true)
        })?;
        if !data.is_empty() {
            return Err(Error::Corrupt);
        }
        for leaf in &self.history {
            events::record(tx, leaf)?;
        }
        map::save_rows(
            tx,
            size,
            self.leaves.iter().copied(),
            self.forks.iter().copied(),
            self.ranks.iter().copied(),
        )?;
        Ok(State {
            body: self.body.clone(),
            frontier: self.frontier.clone(),
            first: self.first,
        })
    }
}

#[cfg(test)]
mod tests;
