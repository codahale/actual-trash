//! Authoritative log records. Only the pending body, optional signature
//! and replies go to disk. Replay reconstructs the proof from admissions.

use super::{Batch, Round, audit};
use crate::{
    Error, Result,
    storage::{State, map, snapshot, sql::key},
};
use actual_trash_keys::{
    Identity,
    certificate::{Body, CosignResponse, Pins, Signature},
    tlog::{Frontier, Hash},
};
use axum::body::Bytes;
use rusqlite::{Connection, OptionalExtension};
use std::{collections::BTreeMap, sync::Arc};
use verified_garbage::hashes::sha512::Sha512;

pub(super) fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE log_state (
            id INTEGER PRIMARY KEY CHECK (id = 0),
            record BLOB NOT NULL
        ) STRICT;",
    )?;
    Ok(())
}

#[derive(Clone)]
pub(super) struct Proposal {
    pub body: Body,
    pub signature: Option<Arc<Signature>>,
    pub replies: BTreeMap<Identity, Bytes>,
    // Shared across head clones on admission. Rebuilt from the exact
    // reserved prefix on restart and dropped at publication.
    pub batch: Option<Arc<Batch>>,
    recovered: bool,
}

impl Proposal {
    pub fn reserve(body: Body) -> Self {
        Self {
            body,
            signature: None,
            replies: BTreeMap::new(),
            batch: None,
            recovered: false,
        }
    }

    pub fn advance(batch: Batch) -> Self {
        let mut proposal = Self::reserve(batch.body.clone());
        proposal.batch = Some(Arc::new(batch));
        proposal
    }

    pub fn round(&self, base: u64, renewal: bool) -> Round {
        Round {
            body: self.body.clone(),
            base,
            renewal,
            signed: self.replies.keys().copied().collect(),
            recovered: self.recovered,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.body.encode());
        if let Some(signature) = &self.signature {
            out.extend_from_slice(signature.as_slice());
            for (id, reply) in &self.replies {
                out.extend_from_slice(id.as_bytes());
                out.extend_from_slice(reply);
            }
        }
    }

    fn decode(mut bytes: &[u8], pins: &Pins<'_>) -> Result<Self> {
        let len = Body::framed_len(bytes)?;
        let body = Body::parse(bytes.split_off(..len).ok_or(Error::Corrupt)?)?;
        let mut proposal = Self::reserve(body);
        if !bytes.is_empty() {
            let sig: &Signature = bytes
                .split_off(..size_of::<Signature>())
                .ok_or(Error::Corrupt)?
                .try_into()
                .unwrap();
            proposal.body.verify_log(pins.log(), sig)?;
            proposal.signature = Some(Arc::new(*sig));
            proposal.recovered = true;
        }
        while !bytes.is_empty() {
            let id = Identity::from_bytes(*bytes.first_chunk().ok_or(Error::Corrupt)?);
            bytes = &bytes[Identity::SIZE..];
            let raw = bytes
                .split_off(..CosignResponse::SIZE)
                .ok_or(Error::Corrupt)?;
            if proposal
                .replies
                .last_key_value()
                .is_some_and(|(prev, _)| *prev >= id)
            {
                return Err(Error::Corrupt);
            }
            let key = pins.witnesses().get(&id).ok_or(Error::Corrupt)?;
            proposal
                .body
                .verify_reply(key, CosignResponse::parse(raw)?)?;
            proposal.replies.insert(id, Bytes::copy_from_slice(raw));
        }
        Ok(proposal)
    }

    fn assemble(&self, pins: &Pins<'_>) -> Result<Bytes> {
        let replies = self
            .replies
            .iter()
            .map(|(&id, raw)| Ok((id, CosignResponse::parse(raw)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(pins
            .assemble(
                &self.body,
                self.signature.as_deref().ok_or(Error::Corrupt)?,
                &replies,
            )?
            .into())
    }
}

#[derive(Clone)]
pub(super) struct Head {
    pub admitted: Frontier,
    pub published: Option<Proposal>,
    pub certificate: Bytes,
    pub pending: Option<Proposal>,
}

impl Head {
    fn encode(&self) -> Vec<u8> {
        let mut bytes = self.admitted.size().to_be_bytes().to_vec();
        bytes.extend_from_slice(self.admitted.roots().as_flattened());
        if let Some(pending) = &self.pending {
            pending.encode(&mut bytes);
        }
        bytes
    }

    fn hash(&self, record: &[u8]) -> Hash {
        let mut h = Sha512::default();
        h.update(b"ATL1");
        h.update(&(record.len() as u64).to_be_bytes());
        h.update(record);
        h.update(&self.certificate);
        h.finalize()
    }

    pub fn digest(&self) -> Hash {
        self.hash(&self.encode())
    }

    pub fn save(&self, tx: &Connection) -> Result<Hash> {
        let bytes = self.encode();
        tx.prepare_cached(
            "INSERT INTO log_state(id, record) VALUES (0, ?1)
             ON CONFLICT(id) DO UPDATE SET record = excluded.record",
        )?
        .execute([&bytes])?;
        Ok(self.hash(&bytes))
    }

    pub fn recover(db: &Connection, pins: &Pins<'_>, retained: Option<&[u8]>) -> Result<Self> {
        if db.query_row(
            "SELECT (SELECT count(*) FROM serving) > 1 OR EXISTS (SELECT 1 FROM private)",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(Error::Corrupt);
        }
        let record: Vec<u8> = db
            .query_row("SELECT record FROM log_state WHERE id = 0", [], |row| {
                row.get(0)
            })
            .optional()?
            .ok_or(Error::Corrupt)?;
        let (size, mut bytes) = record.split_first_chunk::<8>().ok_or(Error::Corrupt)?;
        let size = u64::from_be_bytes(*size);
        let roots = bytes
            .split_off(..size.count_ones() as usize * size_of::<Hash>())
            .ok_or(Error::Corrupt)?;
        let admitted = Frontier::restore(size, roots.as_chunks::<64>().0)?;
        let mut pending = (!bytes.is_empty())
            .then(|| Proposal::decode(bytes, pins))
            .transpose()?;
        let snapshot = snapshot::current(db)?;
        let base = snapshot.as_ref().map(|(state, _)| state);
        audit::replay(db, pins, &admitted, base, retained)?;
        match (base, &mut pending) {
            (None, Some(p)) if p.body == Body::genesis(pins.log()) => (),
            (Some(base), Some(p))
                if p.body.tree_size() <= size && p.body.tree_size() > base.body.tree_size() =>
            {
                p.batch = Some(Arc::new(Batch::recover(db, base, &p.body, pins)?));
            }
            (Some(_), None) => (),
            _ => return Err(Error::Corrupt),
        }
        let mut head = Self {
            admitted,
            pending,
            published: None,
            certificate: Bytes::new(),
        };
        if let Some((state, cert)) = snapshot {
            let checked = pins.verify(&cert)?;
            if *checked.body() != state.body {
                return Err(Error::Corrupt);
            }
            let mut p = Proposal::reserve(state.body);
            p.signature = Some(Arc::new(*checked.signature()));
            p.replies = checked
                .replies()
                .iter()
                .map(|(&id, r)| (id, Bytes::copy_from_slice(r.as_bytes())))
                .collect();
            head.published = Some(p);
            head.certificate = cert.into();
        }
        Ok(head)
    }

    /// Publish on quorum, or refresh a certified base even while the next
    /// body is pending. Existing database readers keep their old snapshots.
    pub fn publish(&mut self, tx: &Connection, pins: &Pins<'_>) -> Result<()> {
        let current = snapshot::current(tx)?.map(|(state, _)| state);
        let advance = self
            .pending
            .as_ref()
            .is_some_and(|p| p.replies.len() >= pins.threshold());
        let state = if advance {
            let mut p = self.pending.take().unwrap();
            let state = if let Some(base) = current {
                let batch = p.batch.take().ok_or(Error::Corrupt)?;
                if batch.body != p.body {
                    return Err(Error::Corrupt);
                }
                let state = batch.install(tx, &base)?;
                if tx.execute(
                    "DELETE FROM serving WHERE size = ?1",
                    [key(base.body.tree_size())],
                )? != 1
                {
                    return Err(Error::Corrupt);
                }
                map::prune(tx, state.body.tree_size())?;
                state
            } else {
                State::genesis(pins)
            };
            p.recovered = false;
            self.published = Some(p);
            state
        } else {
            current.ok_or(Error::Corrupt)?
        };
        let published = self.published.as_ref().ok_or(Error::Corrupt)?;
        if state.body != published.body {
            return Err(Error::Corrupt);
        }
        self.certificate = published.assemble(pins)?;
        state.install(tx, &self.certificate, 0)
    }
}
