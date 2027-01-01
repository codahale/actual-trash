//! Readers restrict every lookup to a single serving version.

use super::{
    Owned, State, events, load_version,
    sql::{Read, key, number},
};
use crate::{Error, Result};
use actual_trash_keys::{
    Identity,
    certificate::Body,
    directory::{Leaf, Openings, Prefix, group_targets},
    tlog::{Frontier, Hash},
};
use rusqlite::{Connection, Row};
use std::sync::{Arc, Mutex};

fn serving(row: &Row<'_>) -> Result<(State, Vec<u8>)> {
    let (state, cert) = load_version(row)?;
    if !cert.starts_with(&state.body.encode()) {
        return Err(Error::Corrupt);
    }
    Ok((state, cert))
}

pub(super) fn current(db: &Connection) -> Result<Option<(State, Vec<u8>)>> {
    let mut stmt = db.prepare_cached(
        "SELECT size,body,frontier,first,certificate FROM serving ORDER BY size DESC LIMIT 1",
    )?;
    stmt.query([])?.next()?.map(serving).transpose()
}

#[derive(Clone)]
pub struct Reader(pub(super) Arc<Owned>);

impl Reader {
    pub fn current(&self) -> Result<Option<Snapshot>> {
        self.get(current)
    }

    pub fn at(&self, size: u64) -> Result<Option<Snapshot>> {
        self.get(|db| {
            let mut stmt = db.prepare_cached(
                "SELECT size,body,frontier,first,certificate FROM serving WHERE size=?",
            )?;
            stmt.query([key(size)])?.next()?.map(serving).transpose()
        })
    }

    fn get(
        &self,
        select: impl FnOnce(&Connection) -> Result<Option<(State, Vec<u8>)>>,
    ) -> Result<Option<Snapshot>> {
        let db = self.0.db.begin_read()?;
        let Some((state, cert)) = select(&db)? else {
            return Ok(None);
        };
        Ok(Some(Snapshot {
            db: Arc::new(Mutex::new(db)),
            state,
            cert,
        }))
    }
    pub(super) fn retained(&self) -> Result<impl Iterator<Item = Result<Snapshot>>> {
        let db = self.0.db.begin_read()?;
        let mut versions = Vec::new();
        {
            let mut stmt = db.prepare_cached(
                "SELECT size,body,frontier,first,certificate FROM serving ORDER BY size DESC",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                versions.push(serving(row)?);
            }
        }
        let db = Arc::new(Mutex::new(db));
        Ok(versions.into_iter().map(move |(state, cert)| {
            Ok(Snapshot {
                state,
                cert,
                db: db.clone(),
            })
        }))
    }

    pub fn versions(&self) -> Result<Vec<u64>> {
        let db = self.0.db.begin_read()?;
        let mut stmt = db.prepare_cached("SELECT size FROM serving ORDER BY size DESC")?;
        Ok(stmt
            .query_map([], |row| row.get(0).map(number))?
            .collect::<rusqlite::Result<_>>()?)
    }
}

pub struct Snapshot {
    db: Arc<Mutex<Read>>,
    state: State,
    cert: Vec<u8>,
}

impl Snapshot {
    fn read<T>(&self, query: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let db = self.db.lock().map_err(|_| Error::Corrupt)?;
        query(&db)
    }

    pub fn body(&self) -> &Body {
        &self.state.body
    }
    pub fn certificate(&self) -> &[u8] {
        &self.cert
    }
    pub fn frontier(&self) -> &Frontier {
        &self.state.frontier
    }

    fn size(&self) -> u64 {
        self.body().tree_size()
    }

    pub fn find(&self, raw: &[u8]) -> Result<Option<u64>> {
        self.read(|db| events::find(db, self.size(), raw))
    }
    pub fn event(&self, index: u64) -> Result<Vec<u8>> {
        self.read(|db| events::event(db, self.size(), index))
    }
    pub fn interval(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        self.read(|db| events::interval(db, self.size(), start, end))
    }
    pub fn roots(&self, old: u64, new: u64) -> Result<Vec<Hash>> {
        self.read(|db| events::roots(db, self.size(), old, new))
    }
    pub fn leaf(&self, id: Identity) -> Result<Leaf> {
        self.read(|db| Ok(self.state.paths(db, &[id])?.leaf(id)?))
    }
    pub fn witness_proof(&self, ids: &[Identity]) -> Result<Vec<u8>> {
        self.read(|db| Ok(self.state.paths(db, ids)?.witness_proof(ids)?))
    }
    pub fn group_proof(&self, group: Prefix) -> Result<Vec<u8>> {
        let ids = group_targets(group, self.body().population().depth())?;
        self.read(|db| Ok(self.state.paths(db, &ids)?.group_proof(group)?))
    }
    pub fn next_opening(&self, state: &mut Openings) -> Result<Option<(Leaf, Vec<u8>)>> {
        let position = state.newest_remaining();
        if position == 0 {
            return Ok(None);
        }
        self.read(|db| {
            let id = events::owner(db, self.size(), position)?;
            Ok(self.state.paths(db, &[id])?.next_opening(state)?)
        })
    }
    pub fn history(
        &self,
        id: Identity,
        old: &Hash,
        new: &Hash,
        emit: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<bool> {
        self.read(|db| events::history(|| Ok(db), self.size(), id, old, new, emit))
    }
}
