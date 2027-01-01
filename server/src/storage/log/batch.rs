//! Construct a consecutive advance from admitted bytes and the published
//! paths. Only the body is reserved. The same inputs regenerate its proof.

use crate::{
    Error, Result,
    storage::{State, events, reduce},
};
use actual_trash_keys::{
    Event,
    certificate::{Body, MAX_BATCH_BYTES, Pins, validate_batch},
    tlog::leaf_hash,
};
use axum::body::Bytes;
use rusqlite::Connection;

pub(super) struct Batch {
    pub(super) body: Body,
    pub(super) data: Bytes,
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
        for index in start..start + limit {
            let raw = events::event(db, end, index)?;
            let next = data.len() + raw.len();
            if next > upper {
                if fixed {
                    return Err(Error::Corrupt);
                }
                break;
            }
            ranges.push(data.len()..next);
            data.extend_from_slice(&raw);
        }
        let mut selected = ranges
            .into_iter()
            .map(|range| Event::parse(&data[range]).map_err(|_| Error::Corrupt))
            .collect::<Result<Vec<_>>>()?;
        let mut raw_len = data.len();
        while !selected.is_empty() {
            let mut ids: Vec<_> = selected.iter().map(Event::identity).collect();
            ids.sort_unstable();
            ids.dedup();
            let mut view = timed!("paths", base.paths(db, &ids))?;
            let proof = timed!("proof", view.witness_proof(&ids))?;
            let total = raw_len + proof.len();
            let mut available = upper;
            if total <= upper {
                let mut frontier = base.frontier.clone();
                timed!(
                    "reduce",
                    for event in &selected {
                        frontier.append(leaf_hash(event.as_bytes()))?;
                        view.append(&event.verify().map_err(|_| Error::Corrupt)?)?;
                    }
                );
                let body = Body::from_parts(
                    base.body.log_id(),
                    frontier.size(),
                    frontier.root(),
                    view.root(),
                    view.population().clone(),
                )?;
                available = budget(&body);
                if total <= available {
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
                    });
                }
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

    /// Materialize the reserved prefix in the publication transaction.
    /// Recheck it against the snapshot, independently of the proof bytes.
    pub(super) fn install(&self, tx: &Connection, base: &State) -> Result<State> {
        let start = base.body.tree_size();
        let end = self.body.tree_size();
        if start >= end {
            return Err(Error::Corrupt);
        }
        let mut data = self.data.as_ref();
        let mut frontier = base.frontier.clone();
        let mut parsed = Vec::new();
        for index in start..end {
            let raw = events::event(tx, end, index)?;
            let bytes = data.split_off(..raw.len()).ok_or(Error::Corrupt)?;
            if bytes != raw {
                return Err(Error::Corrupt);
            }
            frontier.append(leaf_hash(bytes))?;
            parsed.push(Event::parse(bytes).map_err(|_| Error::Corrupt)?);
        }
        let state = reduce(tx, base, frontier, parsed)?;
        if state.body != self.body {
            return Err(Error::Corrupt);
        }
        Ok(state)
    }
}

#[cfg(test)]
mod tests;
