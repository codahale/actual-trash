mod audit;
pub use audit::audit_log;

use crate::{Error, Result, db};
use actual_trash_keys::{
    EncapsulationKey1024, Event, Identity, State, VerifyingKey87,
    checkpoint::{Signature, WitnessPolicy},
    log::{
        self, Append, Publication, Publisher, Read, Submission, Tile,
        admission::{Class, Limits},
    },
    tlog::{Frontier, Hash, HashTile, ProofPlan, verify_consistency},
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::{collections::BTreeMap, path::Path};

/// A single append-only log with one pinned publication policy.
pub struct LogStore<'a> {
    db: Connection,
    log: &'a VerifyingKey87,
    policy: WitnessPolicy<'a>,
}

pub(crate) struct PendingRound {
    pub witnesses: Vec<Identity>,
    pub request: Vec<u8>,
}

fn binding(log: &VerifyingKey87, policy: &WitnessPolicy<'_>) -> Result<Vec<u8>> {
    policy.check_log(log).map_err(|_| Error::Configuration)?;
    let mut bytes = Identity::from(log).as_bytes().to_vec();
    bytes.extend_from_slice(&(policy.threshold() as u64).to_be_bytes());
    bytes.extend_from_slice(&(policy.required_responses() as u64).to_be_bytes());
    for id in policy.witness_ids() {
        bytes.extend_from_slice(id.as_bytes());
    }
    Ok(bytes)
}

impl<'a> LogStore<'a> {
    /// Initialize an empty log. Never overwrite an existing database.
    pub fn create(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
    ) -> Result<Self> {
        let db = db::create(path.as_ref(), "log", &binding(log, &policy)?, |tx| {
            tx.execute_batch(include_str!("log.sql"))?;
            tx.execute_batch(include_str!("admission.sql"))?;
            tx.execute(
                "INSERT INTO head VALUES(1, ?, ?, ?, NULL, NULL)",
                params![0u64.to_be_bytes(), &[] as &[u8], Frontier::default().root()],
            )?;
            Ok(())
        })?;
        Ok(Self { db, log, policy })
    }

    /// Authenticate both saved rounds and check their consistency with the
    /// current frontier. This does not replay the entire event history.
    pub fn open(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
    ) -> Result<Self> {
        let store = Self::connect(path.as_ref(), log, policy)?;
        store.checked_head()?;
        Ok(store)
    }

    // Reads and publication operations authenticate the head in their own snapshot.
    pub(crate) fn connect(
        path: &Path,
        log: &'a VerifyingKey87,
        policy: WitnessPolicy<'a>,
    ) -> Result<Self> {
        let db = db::open(path, "log", &binding(log, &policy)?)?;
        Ok(Self { db, log, policy })
    }

    fn checked_head(&self) -> Result<(Frontier, Publisher<'a>)> {
        let _snapshot = self.db.unchecked_transaction()?;
        self.read_head()
    }

    // The caller holds a read transaction for the frontier and proof tiles.
    fn read_head(&self) -> Result<(Frontier, Publisher<'a>)> {
        let head = self.frontier()?;
        let publisher = self.publisher()?;
        for body in [publisher.published(), publisher.pending()]
            .into_iter()
            .flatten()
        {
            let plan = ProofPlan::new(body.tree_size(), head.size()).map_err(|_| Error::Corrupt)?;
            let tiles = self.proof_tiles(plan.tiles())?;
            let proof = plan
                .build(|t| tiles.get(&t).map(Vec::as_slice))
                .map_err(|_| Error::Corrupt)?;
            verify_consistency(
                body.tree_size(),
                head.size(),
                body.root(),
                &head.root(),
                &proof,
            )
            .map_err(|_| Error::Corrupt)?;
        }
        Ok((head, publisher))
    }

    pub fn frontier(&self) -> Result<Frontier> {
        let (size, roots, root) = self.db.query_row(
            "SELECT size, roots, root FROM head WHERE singleton = 1",
            [],
            |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Hash>(2)?)),
        )?;
        let (roots, tail) = roots.as_chunks();
        let frontier =
            Frontier::restore(u64::from_be_bytes(size), roots).map_err(|_| Error::Corrupt)?;
        if !tail.is_empty() || frontier.root() != root {
            return Err(Error::Corrupt);
        }
        Ok(frontier)
    }

    pub fn identity(&self, id: Identity) -> Result<Option<State>> {
        let row = self
            .db
            .query_row(
                "SELECT seq, ek, leaf FROM identities WHERE id = ?",
                [id.as_bytes()],
                |r| {
                    Ok((
                        r.get::<_, Option<_>>(0)?,
                        r.get::<_, Option<[u8; EncapsulationKey1024::SIZE]>>(1)?,
                        r.get::<_, Option<Hash>>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(match row {
            None => None,
            Some((None, None, None)) => Some(State::Revoked),
            Some((Some(seq), ek, Some(leaf_hash))) => Some(State::Active {
                seq: u64::from_be_bytes(seq),
                ek: ek
                    .as_ref()
                    .map(EncapsulationKey1024::from_bytes)
                    .transpose()
                    .map_err(|_| Error::Corrupt)?
                    .map(Box::new),
                leaf_hash,
            }),
            _ => return Err(Error::Corrupt),
        })
    }

    /// Precheck and verify without holding the SQLite writer lock.
    pub fn prepare<'b>(&self, raw: &'b [u8]) -> Result<Submission<'b>> {
        let event = Event::parse(raw).map_err(log::Error::Event)?;
        let existing = self.identity(event.identity())?;
        Ok(Submission::from_event(event, existing.as_ref())?)
    }

    /// Recheck the transition against the latest state under the append lock.
    pub fn commit(&mut self, submission: Submission<'_>) -> Result<()> {
        self.commit_limited(submission, Limits::default(), || 0)
    }

    /// Reclassify and charge a verified submission only after the transition
    /// succeeds under the append lock. Read the clock while holding that lock.
    pub fn commit_limited(
        &mut self,
        submission: Submission<'_>,
        limits: Limits,
        now: impl FnOnce() -> u64,
    ) -> Result<()> {
        let tx = db::write(&self.db)?;
        let mut head = self.frontier()?;
        let current = self.identity(submission.identity())?;
        db::persist(|saved| {
            submission.commit(&mut head, current.as_ref(), |old, append| {
                let class =
                    Class::classify(matches!(append.state, State::Revoked), current.as_ref());
                saved(
                    crate::admission::charge(&tx, limits, class, append.id, now)
                        .and_then(|()| append_tx(tx, old, append)),
                )
            })
        })
    }

    pub fn submit(&mut self, raw: &[u8]) -> Result<()> {
        self.commit(self.prepare(raw)?)
    }

    /// Serve a published checkpoint or an exact historical tile prefix from
    /// a single read transaction. Pending signatures are never exposed.
    pub fn get(&self, path: &str) -> Result<Vec<u8>> {
        let _snapshot = self.db.unchecked_transaction()?;
        let (head, publisher) = self.read_head()?;
        let read = Read::parse(path, head.size())?;
        match read {
            Read::Checkpoint => Ok(read.serve(&publisher, |_| None)?.to_vec()),
            Read::Prefix { tile, .. } => {
                let mut bytes = self.tile(tile)?;
                let prefix = read
                    .serve(&publisher, |_| Some(&bytes))
                    .map_err(|_| Error::Corrupt)?;
                bytes.truncate(prefix.len());
                Ok(bytes)
            }
        }
    }

    fn tile(&self, tile: Tile) -> Result<Vec<u8>> {
        let (level, index, width) = coordinate(tile);
        let mut query = self.db.prepare(
            "SELECT slot, data FROM tiles WHERE level = ? AND idx = ? AND slot <= ? ORDER BY slot",
        )?;
        let mut rows = query.query(params![level, index, width])?;
        let mut bytes = Vec::new();
        for slot in 1..=width {
            let row = rows.next()?.ok_or(Error::Corrupt)?;
            if row.get::<_, i64>(0)? != slot {
                return Err(Error::Corrupt);
            }
            bytes.extend_from_slice(row.get_ref(1)?.as_blob().map_err(|_| Error::Corrupt)?);
        }
        Ok(bytes)
    }

    fn proof_tiles(&self, tiles: &[HashTile]) -> Result<BTreeMap<HashTile, Vec<u8>>> {
        tiles
            .iter()
            .map(|&t| Ok((t, self.tile(Tile::Hash(t))?)))
            .collect()
    }

    // Borrow both records directly from SQLite until validation finishes.
    fn with_publication<T>(&self, read: impl FnOnce(Publication<'_>) -> Result<T>) -> Result<T> {
        let mut query = self
            .db
            .prepare("SELECT published, pending FROM head WHERE singleton = 1")?;
        let mut rows = query.query([])?;
        let row = rows.next()?.ok_or(Error::Corrupt)?;
        let blob = |i: usize| {
            row.get_ref(i)?
                .as_blob_or_null()
                .map_err(|_| Error::Corrupt)
        };
        read(Publication {
            published: blob(0)?,
            pending: blob(1)?,
        })
    }

    /// Reverify the publication records, including partial witness sets.
    pub fn publisher(&self) -> Result<Publisher<'a>> {
        self.with_publication(|saved| {
            Publisher::restore(self.log, self.policy.clone(), saved).map_err(|_| Error::Corrupt)
        })
    }

    /// Freeze a committed prefix, then release the snapshot before signing.
    /// Returns true for immediate publication under a zero threshold.
    pub fn begin(&mut self, sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>) -> Result<bool> {
        let (head, mut publisher) = self.checked_head()?;
        self.sign(&head, &mut publisher, sign)
    }

    /// Resume the durable round or sign the latest prefix. None means the
    /// zero-threshold policy published the checkpoint immediately.
    pub(crate) fn start_or_resume(
        &mut self,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<Option<PendingRound>> {
        let (head, mut publisher) = self.checked_head()?;
        if publisher.pending().is_none() && self.sign(&head, &mut publisher, sign)? {
            return Ok(None);
        }
        Ok(Some(PendingRound {
            witnesses: publisher.outstanding().collect(),
            request: publisher.initial_request()?,
        }))
    }

    fn sign(
        &self,
        head: &Frontier,
        publisher: &mut Publisher<'a>,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<bool> {
        let request = publisher.begin(head)?;
        let signature = sign(request.message(), request.context()).ok_or(Error::Signing)?;
        db::persist(|saved| request.commit(&signature, |old, new| saved(self.save(old, new))))
    }

    /// Build a cosign request for a pending round, optionally retrying a 409.
    pub fn request(&self, id: Identity, stale: Option<&[u8]>) -> Result<Vec<u8>> {
        let _snapshot = self.db.unchecked_transaction()?;
        let (_, publisher) = self.read_head()?;
        let plan = publisher.request_plan(id, stale)?;
        let tiles = self.proof_tiles(plan.tiles())?;
        Ok(plan.encode(|tile| tiles.get(&tile).map(Vec::as_slice))?)
    }

    /// Persist a verified witness reply. Returns true on publication.
    pub fn accept(&mut self, id: Identity, signature: &[u8]) -> Result<bool> {
        let (_, mut publisher) = self.checked_head()?;
        db::persist(|saved| publisher.accept(id, signature, |old, new| saved(self.save(old, new))))
    }

    fn save(&self, old: Publication<'_>, new: Publication<'_>) -> Result<()> {
        let tx = db::write(&self.db)?;
        db::changed(tx.execute(
            "UPDATE head SET published = ?, pending = ?
             WHERE singleton = 1 AND published IS ? AND pending IS ?",
            params![new.published, new.pending, old.published, old.pending],
        )?)?;
        db::commit(tx)
    }
}

fn coordinate(tile: Tile) -> (i64, [u8; 8], i64) {
    match tile {
        Tile::Events(t) => (-1, t.index().to_be_bytes(), t.width() as i64),
        Tile::Hash(t) => (t.level() as i64, t.index().to_be_bytes(), t.width() as i64),
    }
}

fn append_tx(tx: Transaction<'_>, old: &Frontier, append: &Append) -> Result<()> {
    {
        let mut insert = tx.prepare("INSERT INTO tiles VALUES(?, ?, ?, ?)")?;
        let mut write = |tile, data: &[u8]| -> Result<()> {
            let (level, index, slot) = coordinate(tile);
            db::changed(insert.execute(params![level, index, slot, data])?)
        };
        write(Tile::Events(append.tile), &append.frame)?;
        for &(tile, ref hash) in &append.hashes {
            write(Tile::Hash(tile), hash)?;
        }
    }
    let (seq, ek, leaf) = match &append.state {
        State::Revoked => (None, None, None),
        State::Active { seq, ek, leaf_hash } => (
            Some(seq.to_be_bytes()),
            ek.as_deref().map(EncapsulationKey1024::as_bytes),
            Some(leaf_hash),
        ),
    };
    db::changed(tx.execute(
        "INSERT INTO identities VALUES(?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, ek = excluded.ek, leaf = excluded.leaf",
        params![append.id.as_bytes(), seq, ek, leaf],
    )?)?;
    let next = &append.frontier;
    db::changed(tx.execute(
        "UPDATE head SET size = ?, roots = ?, root = ? WHERE singleton = 1 AND size = ? AND roots = ?",
        params![next.size().to_be_bytes(), next.roots().as_flattened(), next.root(),
            old.size().to_be_bytes(), old.roots().as_flattened()])?)?;
    db::commit(tx)
}
