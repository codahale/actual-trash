//! Readers restrict every lookup to a single serving version.

use super::{Owned, SNAPSHOTS, State, Version, events};
use crate::{Error, Result};
use actual_trash_keys::{
    Identity,
    certificate::Body,
    directory::{Leaf, Openings, Prefix, group_targets},
    tlog::{Frontier, Hash},
};
use redb::{ReadTransaction, ReadableDatabase, ReadableTable};
use std::sync::Arc;

fn read(size: u64, row: Version<'_>) -> Result<(State, Vec<u8>)> {
    let state = State::load(row)?;
    if size != state.body.tree_size() || !row.3.starts_with(row.0) {
        return Err(Error::Corrupt);
    }
    Ok((state, row.3.to_vec()))
}

pub(super) fn current(db: &ReadTransaction) -> Result<Option<(State, Vec<u8>)>> {
    let versions = db.open_table(SNAPSHOTS)?;
    let Some((key, row)) = versions.last()? else {
        return Ok(None);
    };
    read(key.value(), row.value()).map(Some)
}

#[derive(Clone)]
pub struct Reader(pub(super) Arc<Owned>);

impl Reader {
    pub fn current(&self) -> Result<Option<Snapshot>> {
        let db = self.0.db.begin_read()?;
        let Some((state, certificate)) = current(&db)? else {
            return Ok(None);
        };
        Ok(Some(Snapshot {
            db,
            state,
            certificate,
        }))
    }

    pub fn at(&self, size: u64) -> Result<Option<Snapshot>> {
        let db = self.0.db.begin_read()?;
        let version = db
            .open_table(SNAPSHOTS)?
            .get(size)?
            .map(|row| read(size, row.value()))
            .transpose()?;
        Ok(version.map(|(state, certificate)| Snapshot {
            db,
            state,
            certificate,
        }))
    }

    pub fn versions(&self) -> Result<Vec<u64>> {
        let db = self.0.db.begin_read()?;
        db.open_table(SNAPSHOTS)?
            .iter()?
            .rev()
            .map(|row| Ok(row?.0.value()))
            .collect()
    }
}

pub struct Snapshot {
    db: ReadTransaction,
    state: State,
    certificate: Vec<u8>,
}

impl Snapshot {
    pub fn body(&self) -> &Body {
        &self.state.body
    }
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }
    pub fn frontier(&self) -> &Frontier {
        &self.state.frontier
    }

    fn size(&self) -> u64 {
        self.body().tree_size()
    }

    pub fn find(&self, raw: &[u8]) -> Result<Option<u64>> {
        events::find(&self.db, self.size(), raw)
    }
    pub fn event(&self, index: u64) -> Result<Vec<u8>> {
        events::event(&self.db, self.size(), index)
    }
    pub fn interval(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        events::interval(&self.db, self.size(), start, end)
    }
    pub fn roots(&self, old: u64, new: u64) -> Result<Vec<Hash>> {
        events::roots(&self.db, self.size(), old, new)
    }
    pub fn leaf(&self, id: Identity) -> Result<Leaf> {
        Ok(self.state.paths(&self.db, &[id])?.leaf(id)?)
    }
    pub fn witness_proof(&self, ids: &[Identity]) -> Result<Vec<u8>> {
        Ok(self.state.paths(&self.db, ids)?.witness_proof(ids)?)
    }
    pub fn group_proof(&self, group: Prefix) -> Result<Vec<u8>> {
        let ids = group_targets(group, self.body().population().depth())?;
        Ok(self.state.paths(&self.db, &ids)?.group_proof(group)?)
    }
    pub fn next_opening(&self, state: &mut Openings) -> Result<Option<(Leaf, Vec<u8>)>> {
        let position = state.newest_remaining();
        if position == 0 {
            return Ok(None);
        }
        let id = events::owner(&self.db, self.size(), position)?;
        Ok(self.state.paths(&self.db, &[id])?.next_opening(state)?)
    }
    pub fn history(
        &self,
        id: Identity,
        old: &Hash,
        new: &Hash,
        emit: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<bool> {
        events::history(&self.db, self.size(), id, old, new, emit)
    }
}
