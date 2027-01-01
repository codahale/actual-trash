//! Admission and publication for a single log (§§6.3, 7.2–7.3).
//!
//! Keep the independent record outside the database's restore domain.
//! Never initialize a previously used key, even if both files are missing.
//! A joint rollback requires independent operator reconciliation.

// Temporary overlapping stage timings for the publication benchmark.
macro_rules! timed {
    ($name:literal, $op:expr) => {{
        let start = crate::storage::log::timing().then(std::time::Instant::now);
        let value = $op;
        if let Some(start) = start {
            eprintln!("stage {} {}", $name, start.elapsed().as_nanos());
        }
        value
    }};
}

fn timing() -> bool {
    static ENABLED: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("PUBLICATION_TIMING").is_some());
    *ENABLED
}

mod anchor;
mod audit;
mod batch;

mod access;
mod publisher;
mod record;
use super::sql::{Database, Write};
use super::{Owned, Reader, Role, Snapshot, Store, events, snapshot};
use crate::{Error, Result};
pub use access::{GroupStats, Limits, router, router_with_grouping};
use actual_trash_keys::{
    Identity, VerifiedEvent, VerifyingKey87,
    certificate::{Body, CosignResponse, MAX_BATCH_BYTES, Pins, Signature},
    tlog::Frontier,
};
use anchor::Anchor;
use axum::body::Bytes;
use batch::Batch;
pub use publisher::Publisher;
use record::{Head, Proposal};
use std::{
    collections::BTreeSet,
    io,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
};
use verified_garbage::mldsa87::SigningKey87;

#[derive(Clone)]
pub struct Config {
    pub db: PathBuf,
    pub independent: PathBuf,
    pub log: VerifyingKey87,
    pub witnesses: Vec<VerifyingKey87>,
    pub threshold: usize,
    pub faults: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub admitted: u64,
    pub published: Option<u64>,
    pub pending: Option<u64>,
}

impl Config {
    pub fn pins(&self) -> Result<Pins<'_>> {
        Ok(Pins::new(
            &self.log,
            &self.witnesses,
            self.threshold,
            self.faults,
        )?)
    }

    /// Exclusively create both records and reserve genesis. The caller must
    /// independently establish first use of the log key before calling this.
    pub fn initialize(&self) -> Result<()> {
        if self.db == self.independent || self.independent.try_exists()? {
            return Err(Error::Configuration);
        }
        let store = Store::create(&self.db, Role::Log, self.pins()?)?;
        let tx = store.owned.write()?;
        anchor::init(&tx)?;
        record::init(&tx)?;
        access::init(&tx)?;
        let head = Head {
            admitted: Frontier::default(),
            published: None,
            certificate: Bytes::new(),
            pending: Some(Proposal::reserve(Body::genesis(&self.log))),
        };
        let digest = head.save(&tx)?;
        Anchor::create(&self.independent, &store.pins, tx, digest)?;
        Ok(())
    }

    /// Replay admissions and check certificates without changing either source.
    /// Allow scratch space for the database, its WAL and the replay indexes.
    pub fn audit(&self, retained: Option<&[u8]>) -> Result<Report> {
        let pins = self.pins()?;
        let path = self.db.canonicalize()?;
        let _lock = crate::Ownership::acquire(&path)?;
        // Never let SQLite open the original files during an offline audit.
        // The WAL can hold committed log state. Rebuild its shared memory
        // index in scratch while holding exclusive ownership of the source.
        let scratch = tempfile::tempdir()?;
        let copy = scratch.path().join("log");
        std::fs::copy(&path, &copy)?;
        let wal = super::sidecar(&path, "-wal");
        if wal.try_exists()? {
            std::fs::copy(wal, super::sidecar(&copy, "-wal"))?;
        }
        let database = Database::open(&copy)?;
        let db = database.begin_read()?;
        super::check_binding(&db, &super::binding(Role::Log, &pins))?;
        let head = Head::recover(&db, &pins, retained)?;
        Anchor::audit(&self.independent, &pins, &db, head.digest())?;
        Ok(Report {
            admitted: head.admitted.size(),
            published: head.published.as_ref().map(|p| p.body.tree_size()),
            pending: head.pending.as_ref().map(|p| p.body.tree_size()),
        })
    }
}

struct Writer {
    anchor: Anchor,
    head: Head,
}

impl Writer {
    fn commit(&mut self, tx: Write<'_>, next: Head) -> Result<()> {
        let digest = next.save(&tx)?;
        self.anchor.commit(tx, digest)?;
        if timing() {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            eprintln!(
                "progress {} {} {}",
                START
                    .get_or_init(std::time::Instant::now)
                    .elapsed()
                    .as_nanos(),
                next.admitted.size(),
                next.published.as_ref().map_or(0, |p| p.body.tree_size())
            );
        }
        self.head = next;
        Ok(())
    }
}

// Only standalone-verified bytes may enter the writer queue.
struct Admission {
    raw: Bytes,
    limits: Limits,
    now: u64,
}

impl Admission {
    fn new(verified: &VerifiedEvent<'_>, limits: Limits, now: u64) -> Self {
        Self {
            raw: Bytes::copy_from_slice(verified.event().as_bytes()),
            limits,
            now,
        }
    }
}

pub struct Log {
    config: Config,
    max_batch_bytes: usize,
    owned: Arc<Owned>,
    writer: Mutex<Writer>,
    published: tokio::sync::watch::Sender<u64>,
    // Some marks the first durable arrival at an idle log. None signals
    // remaining backlog after quorum, ready for immediate publication.
    growth: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
}

#[derive(Clone)]
pub struct Round {
    pub body: Body,
    pub base: u64,
    pub renewal: bool,
    pub signed: BTreeSet<Identity>,
    pub recovered: bool,
}

// Publication replaces both the pending proposal and the certified base.
// Share them until each witness has built its first request.
struct Payload {
    signature: Arc<Signature>,
    validation: Bytes,
    certificate: Bytes,
}

impl Payload {
    fn new(target: &Proposal, certificate: &Bytes) -> Result<Self> {
        Ok(Self {
            signature: target.signature.clone().ok_or(Error::Signing)?,
            // Late first uploads retain the wire bytes only, never the staged rows.
            validation: target
                .batch
                .as_ref()
                .map(|batch| batch.data.clone())
                .unwrap_or_default(),

            certificate: certificate.clone(),
        })
    }
}

impl Log {
    /// Admission flush limits for the HTTP router.
    pub const DEFAULT_GROUP_SIZE: usize = 128;
    pub const DEFAULT_GROUP_DELAY: std::time::Duration = std::time::Duration::from_millis(1);

    /// Maximum cosign request size for new reservations by default.
    pub const DEFAULT_BATCH_BYTES: usize = 4 * 1024 * 1024;
    // Even the largest policy needs at most 1,251,261 bytes for one event
    // with its validation data, maximum header and full catch-up reserve (§10.2).
    const MIN_BATCH_BYTES: usize = 2 * 1024 * 1024;

    pub fn open(config: Config) -> Result<Self> {
        Self::open_with_batch_limit(config, Self::DEFAULT_BATCH_BYTES)
    }

    /// Limit new cosign requests to 2–64 MiB, including the catch-up reserve.
    /// A pending reservation always recovers under the full protocol budget.
    pub fn open_with_batch_limit(config: Config, max_batch_bytes: usize) -> Result<Self> {
        if !(Self::MIN_BATCH_BYTES..=MAX_BATCH_BYTES).contains(&max_batch_bytes) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "max batch size must be between 2 and 64 MiB",
            )
            .into());
        }
        let store = Store::open(&config.db, Role::Log, config.pins()?)?;
        let db = store.owned.db.begin_read()?;
        let head = Head::recover(&db, &store.pins, None)?;
        let anchor = Anchor::open(&config.independent, &store.pins, &db, head.digest())?;
        drop(db);
        let owned = store.owned;
        let mut writer = Writer { anchor, head };
        if writer
            .head
            .pending
            .as_ref()
            .is_some_and(|p| p.replies.len() >= config.threshold)
        {
            let tx = owned.write()?;
            let mut next = writer.head.clone();
            next.publish(&tx, &store.pins)?;
            writer.commit(tx, next)?;
        }
        Ok(Self {
            config,
            max_batch_bytes,
            owned,
            published: tokio::sync::watch::Sender::new(
                writer
                    .head
                    .published
                    .as_ref()
                    .map_or(0, |p| p.body.tree_size()),
            ),
            writer: Mutex::new(writer),
            growth: tokio::sync::watch::channel(None).0,
        })
    }

    fn pins(&self) -> Pins<'_> {
        self.config
            .pins()
            .expect("validated immutable log configuration")
    }

    fn lock(&self) -> Result<MutexGuard<'_, Writer>> {
        let mut writer = self.writer.lock().map_err(|_| Error::Rollback)?;
        writer.anchor.check()?;
        Ok(writer)
    }

    /// Start a read transaction outside the interval between the database
    /// commit and the independent record update.
    pub fn snapshot(&self) -> Result<Option<Snapshot>> {
        let _guard = self.lock()?;
        Reader(self.owned.clone()).current()
    }

    /// Observe the latest durably certified prefix. Intermediate advances
    /// can be coalesced when the receiver falls behind.
    pub fn published(&self) -> tokio::sync::watch::Receiver<u64> {
        self.published.subscribe()
    }

    pub fn admit(&self, verified: &VerifiedEvent<'_>, limits: Limits, now: u64) -> Result<u64> {
        self.admit_group(&[Admission::new(verified, limits, now)])?
            .pop()
            .unwrap()
    }

    // Invalidating a group must never release a success or advance a quota.
    // A policy rejection affects only that entry, in enqueue order.
    fn admit_group(&self, requests: &[Admission]) -> Result<Vec<Result<u64>>> {
        let mut writer = timed!("admit_lock", self.lock())?;
        let mut next = writer.head.clone();
        let tx = self.owned.write()?;
        let mut results = Vec::with_capacity(requests.len());
        for request in requests {
            let raw = &request.raw;
            let index = next.admitted.size();
            if let Some(prior) = events::find(&tx, index, raw)? {
                results.push(Ok(prior));
            } else if index == u64::MAX {
                results.push(Err(Error::Exhausted));
            } else {
                let event = actual_trash_keys::Event::parse(raw).map_err(|_| Error::Corrupt)?;
                match access::charge(&tx, request.limits, event, request.now) {
                    Err(e @ Error::RateLimited(_)) => results.push(Err(e)),
                    Err(e) => return Err(e),
                    Ok(()) => {
                        events::append(&tx, &mut next.admitted, raw)?;
                        results.push(Ok(index));
                    }
                }
            }
        }
        if next.admitted.size() != writer.head.admitted.size() {
            let idle = writer.head.pending.is_none()
                && writer
                    .head
                    .published
                    .as_ref()
                    .is_some_and(|p| p.body.tree_size() == writer.head.admitted.size());
            writer.commit(tx, next)?;
            if idle {
                self.growth.send_replace(Some(tokio::time::Instant::now()));
            }
        }
        Ok(results)
    }

    /// Keep admissions available during proof construction. Recheck the
    /// base after reacquiring the lock, then reserve and sign separately.
    pub fn prepare(&self, key: &SigningKey87, renew: bool) -> Result<Option<Round>> {
        Ok(self
            .prepare_round(key, renew, true)?
            .map(|(round, _)| round))
    }

    fn prepare_round(
        &self,
        key: &SigningKey87,
        renew: bool,
        allow_growth: bool,
    ) -> Result<Option<(Round, Option<Payload>)>> {
        if Identity::from(key.verifying_key()) != Identity::from(&self.config.log) {
            return Err(Error::Configuration);
        }
        let mut writer = self.lock()?;
        if writer.head.pending.is_none() {
            let published = writer.head.published.as_ref().ok_or(Error::Corrupt)?;
            let size = writer.head.admitted.size();
            let base = published.body.tree_size();
            if !allow_growth || base == size {
                return Ok(renew.then(|| (published.round(base, true), None)));
            }
            let db = self.owned.db.begin_read()?;
            drop(writer);
            let (base, _) = snapshot::current(&db)?.ok_or(Error::Corrupt)?;
            let batch = timed!(
                "select",
                Batch::select(&db, &base, size, &self.pins(), self.max_batch_bytes)
            )?;
            drop(db);
            writer = self.lock()?;
            if writer.head.pending.is_none() {
                if writer.head.published.as_ref().map(|p| &p.body) != Some(&base.body) {
                    return Ok(None);
                }
                let mut next = writer.head.clone();
                next.pending = Some(Proposal::advance(batch));
                timed!("reserve", writer.commit(self.owned.write()?, next))?;
            }
        }
        if writer.head.pending.as_ref().unwrap().signature.is_none() {
            let mut next = writer.head.clone();
            let target = next.pending.as_mut().unwrap();
            let signature = timed!("sign", key.sign(&target.body.encode(), Body::LOG_CONTEXT))
                .map_err(|_| Error::Signing)?;
            target.body.verify_log(&self.config.log, &signature)?;
            target.signature = Some(Arc::new(signature));
            timed!("save_signature", writer.commit(self.owned.write()?, next))?;
        }
        let base = writer
            .head
            .published
            .as_ref()
            .map_or(0, |p| p.body.tree_size());
        let target = writer.head.pending.as_ref().unwrap();
        let round = target.round(base, false);
        let initial = (!round.recovered)
            .then(|| Payload::new(target, &writer.head.certificate))
            .transpose()?;
        Ok(Some((round, initial)))
    }

    /// Recheck the live target on every retry. A probe recovers a missing
    /// response and cannot carry a proof to an uncertified body.
    pub fn request(&self, round: &Round, old: Option<u64>, probe: bool) -> Result<Option<Bytes>> {
        self.build_request(round, old, probe, None)
    }

    fn build_request(
        &self,
        round: &Round,
        old: Option<u64>,
        probe: bool,
        initial: Option<&Payload>,
    ) -> Result<Option<Bytes>> {
        let writer = self.lock()?;
        let head = &writer.head;
        let base = round.base;
        let published = head.published.as_ref().map_or(0, |p| p.body.tree_size());
        let live;
        let payload = if let Some(first) = initial {
            first
        } else {
            let current = if round.renewal {
                head.published.as_ref().filter(|_| head.pending.is_none())
            } else {
                head.pending.as_ref()
            };
            let Some(target) = current.filter(|p| p.body == round.body) else {
                return Ok(None);
            };
            if published != base {
                return Err(Error::Stale);
            }
            live = Payload::new(target, &head.certificate)?;
            &live
        };
        let old = old.filter(|n| !probe && *n < base);
        let start = if probe { round.body.tree_size() } else { base };
        let mut header = start.to_be_bytes().to_vec();
        header.extend(round.body.encode());
        header.extend_from_slice(payload.signature.as_ref());
        header.push(u8::from(old.is_some()));
        if let Some(old) = old {
            header.extend(old.to_be_bytes());
            // Late replies can enlarge the certificate while this upload
            // waits for capacity. Only use the snapshot after publication.
            header.extend_from_slice(if published == base {
                &head.certificate
            } else {
                &payload.certificate
            });
            let db = self.owned.db.begin_read()?;
            header.extend_from_slice(events::roots(&db, base, old, base)?.as_flattened());
        }
        drop(writer);
        let data = if probe || round.renewal {
            &[][..]
        } else {
            &payload.validation[..]
        };
        if header.len() + data.len() > MAX_BATCH_BYTES {
            return Err(Error::Corrupt);
        }
        header.extend_from_slice(data);
        Ok(Some(header.into()))
    }

    /// Return whether this peer actually signed this body. A late valid
    /// reply confirms progress even if its target has been superseded.
    pub fn collect(&self, body: &Body, id: Identity, bytes: &[u8]) -> Result<bool> {
        let pins = self.pins();
        let (Some(key), Ok(reply)) = (pins.witnesses().get(&id), CosignResponse::parse(bytes))
        else {
            return Ok(false);
        };
        if body.log_id() != Identity::from(&self.config.log)
            || body.verify_reply(key, reply).is_err()
        {
            return Ok(false);
        }
        let mut writer = self.lock()?;
        let mut next = writer.head.clone();
        let pending = next.pending.as_ref().is_some_and(|p| &p.body == body);
        let record = if pending {
            &mut next.pending
        } else {
            &mut next.published
        };
        let Some(target) = record
            .as_mut()
            .filter(|p| &p.body == body && p.signature.is_some())
        else {
            return Ok(true);
        };
        if let Some(old) = target.replies.get(&id)
            && CosignResponse::parse(old)?.timestamp() >= reply.timestamp()
        {
            return Ok(true);
        }
        target.replies.insert(id, Bytes::copy_from_slice(bytes));
        let tx = self.owned.write()?;
        if !pending || target.replies.len() >= pins.threshold() {
            timed!("install", next.publish(&tx, &pins))?;
        }
        let advance = pending && next.pending.is_none();
        writer.commit(tx, next)?;
        if advance {
            self.published.send_replace(body.tree_size());
            if writer.head.admitted.size() > body.tree_size() {
                self.growth.send_replace(None);
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) fn fixture(dir: &std::path::Path) -> (Config, SigningKey87, SigningKey87) {
    let log = SigningKey87::from_seed(&[9; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[5; 32]).unwrap();
    (
        Config {
            db: dir.join("log.sqlite"),
            independent: dir.join("log.guard"),
            log: log.verifying_key().clone(),
            witnesses: vec![witness.verifying_key().clone()],
            threshold: 1,
            faults: 0,
        },
        log,
        witness,
    )
}

#[cfg(test)]
pub(crate) fn reply(body: &Body, key: &SigningKey87, time: u64) -> Vec<u8> {
    let mut raw = time.to_be_bytes().to_vec();
    raw.extend(
        key.sign(&body.timestamped(time), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    raw
}

#[cfg(test)]
mod tests;
