//! Validating witness service (KEYS.md §§6.2 and 7.4).
//!
//! Each log has a separate lock and two durable files. Never restore
//! independent records with primary files. The witness has no upstream
//! connection and never stores an identity map.

mod store;
mod wire;
use store::Store;
use wire::{Header, Reader, Tail};

use crate::{Error, Result};
use actual_trash_https::{BINARY, binary};
use actual_trash_keys::{
    Identity, VerifyingKey87,
    certificate::{
        Body, CosignResponse, Error as Verification, Pins, Signature, WITNESS_RENEWAL,
        validate_batch,
    },
    tlog::{Frontier, Hash},
};
use axum::{
    Router,
    extract::{Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE},
    },
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::SystemTime,
};
use tokio::sync::Semaphore;
use verified_garbage::mldsa87::SigningKey87;

/// Upper bound for an exported operator recovery record.
pub const MAX_RECORD_BYTES: usize = crate::slots::Role::Witness.size();

type Reply = Box<[u8; CosignResponse::SIZE]>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    body: Body,
    log_sig: Option<Box<Signature>>,
    frontier: Frontier,
    last_signed: Option<u64>,
    reply: Option<Reply>,
    halted: bool,
    // Resolve on restart before serving. Keep a verified signature while
    // halted so a recovery cannot silently discard known later activity.
    intent: Option<(Body, Reply)>,
}

impl Record {
    fn genesis(log: &VerifyingKey87) -> Self {
        Self {
            body: Body::genesis(log),
            log_sig: None,
            frontier: Frontier::default(),
            last_signed: None,
            reply: None,
            halted: false,
            intent: None,
        }
    }

    fn check(&self, pins: &Pins<'_>, own: &VerifyingKey87) -> Result<()> {
        self.body.check_frontier(&self.frontier)?;
        if !pins.witnesses().contains_key(&Identity::from(own))
            || self.body.log_id() != Identity::from(pins.log())
        {
            return Err(Error::Configuration);
        }
        if let Some(sig) = &self.log_sig {
            self.body.verify_log(pins.log(), sig)?;
        } else if self.body.tree_size() != 0 || self.last_signed.is_some() {
            return Err(Error::Corrupt);
        }
        if let Some(raw) = &self.reply {
            let reply = CosignResponse::parse(raw.as_slice())?;
            if Some(reply.timestamp()) != self.last_signed || self.log_sig.is_none() {
                return Err(Error::Corrupt);
            }
            self.body.verify_reply(own, reply)?;
        } else if self.body.tree_size() == 0 && self.log_sig.is_some() {
            return Err(Error::Corrupt);
        }
        if let Some((ahead, raw)) = &self.intent {
            if ahead.log_id() != self.body.log_id() || ahead.tree_size() <= self.body.tree_size() {
                return Err(Error::Corrupt);
            }
            if self.halted {
                ahead.verify_reply(own, CosignResponse::parse(raw.as_slice())?)?;
            }
        } else if self.halted {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    // Storage recovery checks every intact predecessor, including renewals.
    fn follows(&self, prior: &Self) -> bool {
        if self.body.log_id() != prior.body.log_id() {
            return false;
        }
        if prior.halted {
            let Some((ahead, raw)) = &prior.intent else {
                return false;
            };
            let time = u64::from_be_bytes(*raw.first_chunk().unwrap());
            return !self.halted
                && self.intent.is_none()
                && self.body.check_successor(ahead).is_ok()
                && self.last_signed.is_some_and(|t| t >= time)
                && (&self.body != ahead || self.reply.is_some());
        }
        if self.body != prior.body {
            return prior.intent.is_none()
                && self.intent.is_none()
                && !self.halted
                && self.body.check_successor(&prior.body).is_ok()
                && self.last_signed == prior.last_signed
                && self.reply.is_none()
                && self.log_sig.is_some();
        }
        if self.frontier != prior.frontier {
            return false;
        }
        if self.intent.is_some() || prior.intent.is_some() {
            let transition = if self.halted {
                self.intent == prior.intent && self.intent.is_some()
            } else {
                self.intent.is_some() != prior.intent.is_some()
            };
            return transition
                && self.log_sig == prior.log_sig
                && self.last_signed == prior.last_signed
                && self.reply == prior.reply;
        }
        if self.halted
            || self.log_sig.is_none()
            || self.reply.is_none()
            || prior.log_sig.is_some() && prior.log_sig != self.log_sig
        {
            return false;
        }
        self.last_signed.is_some_and(|t| {
            prior
                .last_signed
                .is_none_or(|old| t >= old && (prior.reply.is_none() || t - old >= WITNESS_RENEWAL))
        })
    }

    fn advance(&self, body: Body, signature: Box<Signature>, frontier: Frontier) -> Self {
        Self {
            body,
            log_sig: Some(signature),
            frontier,
            last_signed: self.last_signed,
            reply: None,
            halted: false,
            intent: None,
        }
    }
}

/// Independent provisioning for one log and witness pair.
pub struct Config {
    pub log: VerifyingKey87,
    pub witnesses: Vec<VerifyingKey87>,
    pub threshold: usize,
    pub faults: usize,
    pub primary: PathBuf,
    pub independent: PathBuf,
}

impl Config {
    fn pins(&self, own: &VerifyingKey87) -> Result<Pins<'_>> {
        let pins = Pins::new(&self.log, &self.witnesses, self.threshold, self.faults)?;
        if !pins.witnesses().contains_key(&Identity::from(own)) {
            return Err(Error::Configuration);
        }
        Ok(pins)
    }

    /// The caller must independently establish first use of this witness
    /// and log key pair before calling this method.
    pub fn initialize(&self, own: &VerifyingKey87) -> Result<()> {
        Store::create(&self.primary, &self.independent, &self.pins(own)?, own)?;
        Ok(())
    }

    fn open(&self, own: &VerifyingKey87) -> Result<Store> {
        let mut store = Store::open(&self.primary, &self.independent, &self.pins(own)?, own)?;
        resolve_intent(&mut store, own)?;
        Ok(store)
    }

    /// Export the complete local record. The operator must establish
    /// continuity independently before using such bytes for restoration.
    pub fn export(&self, own: &VerifyingKey87) -> Result<Vec<u8>> {
        let store = self.open(own)?;
        let mut bytes = store::binding(&self.pins(own)?, own)?
            .as_flattened()
            .to_vec();
        bytes.extend(store::encode_record(store.record()));
        Ok(bytes)
    }

    /// Restore a halted pair using independently confirmed latest state.
    /// Retire the key if the operator cannot establish this state.
    pub fn restore(&self, own: &VerifyingKey87, confirmed: &[u8]) -> Result<()> {
        let mut store = self.open(own)?;
        let binding = store::binding(&self.pins(own)?, own)?;
        let bytes = confirmed
            .strip_prefix(binding.as_flattened())
            .ok_or(Error::Configuration)?;
        let record = store::decode_record(bytes)?;
        record.check(&self.pins(own)?, own)?;
        if !store.record().halted
            || record.halted
            || record.intent.is_some()
            || record.body.tree_size() < store.record().body.tree_size()
            || record.last_signed < store.record().last_signed
        {
            return Err(Error::Rollback);
        }
        record.body.check_successor(&store.record().body)?;
        store.restore(record)
    }
}

fn resolve_intent(store: &mut Store, own: &VerifyingKey87) -> Result<()> {
    if !store.record().halted
        && let Some((body, raw)) = &store.record().intent
    {
        let mut next = store.record().clone();
        next.halted = body
            .verify_reply(own, CosignResponse::parse(raw.as_slice())?)
            .is_ok();
        if !next.halted {
            next.intent = None;
        }
        store.commit(next)?;
    }
    Ok(())
}

struct Log {
    config: Config,
    writer: Mutex<Store>,
}

impl Log {
    fn lock(&self) -> Result<MutexGuard<'_, Store>> {
        let mut guard = self.writer.lock().map_err(|_| Error::WitnessStopped)?;
        guard.check()?;
        if guard.record().halted || guard.record().intent.is_some() {
            return Err(Error::WitnessStopped);
        }
        Ok(guard)
    }
}

pub struct Service {
    key: SigningKey87,
    logs: BTreeMap<Identity, Log>,
    clock: fn() -> Option<u64>,
    #[cfg(test)]
    before_direct_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    // Validation also needs heap space for proof siblings and forks.
    requests: Arc<Semaphore>,
}

impl Service {
    pub fn open(key: SigningKey87, configs: Vec<Config>) -> Result<Self> {
        let mut logs = BTreeMap::new();
        for config in configs {
            let id = Identity::from(&config.log);
            let writer = Mutex::new(config.open(key.verifying_key())?);
            if logs.insert(id, Log { config, writer }).is_some() {
                return Err(Error::Configuration);
            }
        }
        if logs.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            key,
            logs,
            clock: || {
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .map(|v| v.as_secs())
            },
            requests: Arc::new(Semaphore::new(2)),
            #[cfg(test)]
            before_direct_commit: Mutex::new(None),
        })
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/cosign", post(cosign))
            .layer(middleware::map_response(
                |mut response: Response| async move {
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    response
                },
            ))
            .with_state(Arc::new(self))
    }
}

enum Rejection {
    Status(StatusCode),
    Behind(u64),
}

type Answer<T> = std::result::Result<T, Rejection>;

impl From<StatusCode> for Rejection {
    fn from(code: StatusCode) -> Self {
        Self::Status(code)
    }
}

impl From<Error> for Rejection {
    fn from(error: Error) -> Self {
        eprintln!("witness operation failed: {error}");
        Self::Status(StatusCode::SERVICE_UNAVAILABLE)
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        match self {
            Self::Status(code) => code.into_response(),
            Self::Behind(size) => (
                StatusCode::CONFLICT,
                [(CONTENT_TYPE, BINARY)],
                size.to_be_bytes().to_vec(),
            )
                .into_response(),
        }
    }
}

const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

fn verification_status(error: Verification) -> StatusCode {
    if error == Verification::Malformed {
        StatusCode::BAD_REQUEST
    } else {
        INVALID
    }
}

enum Action {
    CatchUp(u64),
    Direct,
    Sign,
}

struct Session {
    service: Arc<Service>,
    header: Header,
    target: Body,
    // Hold capacity until the last blocking operation returns, including
    // after cancellation of a network request.
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Session {
    fn log(&self) -> &Log {
        &self.service.logs[&self.header.log]
    }

    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&Self) -> Answer<T> + Send + 'static,
    ) -> Answer<T> {
        let session = Arc::clone(self);
        tokio::task::spawn_blocking(move || f(&session))
            .await
            .map_err(|_| UNAVAILABLE)?
    }

    // Compare the target before considering a stale or absent base proof.
    fn decide(&self, store: &Store) -> Answer<Action> {
        let current = &store.record().body;
        let size = current.tree_size();
        let end = self.target.tree_size();
        if end < size {
            return Err(INVALID.into());
        }
        if end == size {
            if current != &self.target {
                eprintln!(
                    "conflicting signed checkpoints at size {end} for log {}",
                    self.header.log
                );
                return Err(INVALID.into());
            }
            return Ok(Action::Sign);
        }
        if size == self.header.base {
            return Ok(Action::Direct);
        }
        if size < self.header.base && self.header.catchup {
            return Ok(Action::CatchUp(size));
        }
        Err(Rejection::Behind(size))
    }

    fn assess(&self) -> Answer<Action> {
        let store = self.log().lock()?;
        self.decide(&store)
    }

    fn need_proof(&self, old: u64, store: &Store) -> Answer<bool> {
        match self.decide(store)? {
            Action::CatchUp(d) if d != old => Err(Rejection::Behind(d)),
            Action::CatchUp(_) => Ok(true),
            _ => Ok(false),
        }
    }

    /// Reassess after signature verification. If the only outstanding
    /// signature belongs to this key, make its verification recoverable
    /// before testing it. Never wait for the extension in this case.
    fn check_certificate(&self, old: u64, cert: &[u8]) -> Answer<Option<(Body, Box<Signature>)>> {
        let log = self.log();
        let own = self.service.key.verifying_key();
        let pins = log.config.pins(own)?;
        let renewal = (self.header.base == self.target.tree_size()).then_some(&self.target);
        let checked = pins.check_catchup(cert, Identity::from(own), self.header.base, renewal);
        let mut store = log.lock()?;
        let Action::CatchUp(current) = self.decide(&store)? else {
            return Ok(None);
        };
        let mut checked = checked.map_err(verification_status);
        if let Ok(candidate) = &checked
            && let Some(own_reply) = candidate.own()
        {
            let mut intent = store.record().clone();
            intent.intent = Some((candidate.body().clone(), Box::new(*own_reply.as_bytes())));
            store.commit(intent)?;
            resolve_intent(&mut store, own)?;
            if store.record().halted {
                eprintln!(
                    "witness signature ahead of durable state for log {}",
                    self.header.log
                );
                return Err(UNAVAILABLE.into());
            }
            checked = Err(INVALID);
        }
        // A valid signature ahead of our state always halts above. Otherwise
        // a stale starting size takes precedence over certificate errors.
        if current != old {
            return Err(Rejection::Behind(current));
        }
        let checked = checked?;
        Ok(Some((
            checked.body().clone(),
            Box::new(*checked.signature()),
        )))
    }

    fn catch_up(
        &self,
        old: u64,
        cert: Option<(Body, Box<Signature>)>,
        roots: &[Hash],
    ) -> Answer<()> {
        let mut store = self.log().lock()?;
        if self.need_proof(old, &store)? {
            let (body, signature) = cert.ok_or(INVALID)?;
            let prior = store.record();
            let frontier = body
                .extend(&prior.body, &prior.frontier, roots)
                .map_err(|_| INVALID)?;
            let next = prior.advance(body, signature, frontier);
            store.commit(next)?;
        }
        Ok(())
    }

    fn finish(&self, data: &[u8]) -> Answer<Reply> {
        let log = self.log();
        loop {
            let mut store = log.lock()?;
            match self.decide(&store)? {
                Action::CatchUp(size) => return Err(Rejection::Behind(size)),
                Action::Sign => return self.sign(&mut store),
                Action::Direct => {
                    let generation = store.generation();
                    let base = store.record().clone();
                    drop(store);
                    let frontier = validate_batch(&base.body, &base.frontier, &self.target, data);
                    #[cfg(test)]
                    if let Some(pause) = self.service.before_direct_commit.lock().unwrap().take() {
                        pause();
                    }
                    let mut store = log.lock()?;
                    if generation != store.generation() {
                        continue;
                    }
                    let frontier = frontier.map_err(verification_status)?;
                    store.commit(base.advance(
                        self.target.clone(),
                        self.header.signature.clone(),
                        frontier,
                    ))?;
                    return self.sign(&mut store);
                }
            }
        }
    }

    /// Sample the clock under the per-log lock even for a cache hit.
    fn sign(&self, store: &mut Store) -> Answer<Reply> {
        let current = store.record();
        if current.halted || current.intent.is_some() || current.body != self.target {
            return Err(UNAVAILABLE.into());
        }
        let now = (self.service.clock)().ok_or(UNAVAILABLE)?;
        if let Some(last) = current.last_signed {
            let elapsed = now.checked_sub(last).ok_or(UNAVAILABLE)?;
            if elapsed < WITNESS_RENEWAL
                && let Some(cached) = &current.reply
            {
                return Ok(cached.clone());
            }
        }
        let message = self.target.timestamped(now);
        let key = &self.service.key;
        let signature = key
            .sign(&message, Body::WITNESS_CONTEXT)
            .map_err(|_| UNAVAILABLE)?;
        let mut reply = Box::new([0; CosignResponse::SIZE]);
        reply[..8].copy_from_slice(&now.to_be_bytes());
        reply[8..].copy_from_slice(&signature);
        self.target
            .verify_reply(
                key.verifying_key(),
                CosignResponse::parse(reply.as_slice()).unwrap(),
            )
            .map_err(|_| UNAVAILABLE)?;
        let mut next = current.clone();
        next.log_sig
            .get_or_insert_with(|| self.header.signature.clone());
        next.last_signed = Some(now);
        next.reply = Some(reply.clone());
        store.commit(next)?;
        Ok(reply)
    }
}

async fn cosign(State(service): State<Arc<Service>>, request: Request) -> Answer<Response> {
    if request.uri().query().is_some() || !binary(request.headers()) {
        return Err(StatusCode::BAD_REQUEST.into());
    }
    let declared = request
        .headers()
        .get(CONTENT_LENGTH)
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or(StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    let mut input = Reader::new(request.into_body(), declared)?;
    let permit = service
        .requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| UNAVAILABLE)?;
    let header = input.header().await?;
    let log = service.logs.get(&header.log).ok_or(StatusCode::NOT_FOUND)?;
    let pins = log.config.pins(service.key.verifying_key())?;
    let target = header.verify(&pins)?;
    let session = Arc::new(Session {
        service: service.clone(),
        header,
        target,
        _permit: permit,
    });
    let mut action = session.run(Session::assess).await?;
    let base = session.header.base;
    if session.header.catchup {
        let old = input.old(base).await?;
        let needed = session
            .run(move |s| {
                let store = s.log().lock()?;
                s.need_proof(old, &store)
            })
            .await?;
        if let Some(cert) = input
            .proof(&session.header, &session.target, &pins, old, needed)
            .await?
        {
            let checked = session
                .run(move |s| s.check_certificate(old, &cert))
                .await?;
            let roots = input.roots(old, base).await?;
            session
                .run(move |s| s.catch_up(old, checked, &roots))
                .await?;
        }
        action = session.run(Session::assess).await?;
    }
    let mode = if base == session.target.tree_size() {
        Tail::Renewal
    } else if matches!(action, Action::Sign) {
        Tail::Duplicate
    } else {
        Tail::Direct
    };
    let data = input.finish(mode).await?;
    let reply = session.run(move |s| s.finish(&data)).await?;
    Ok(([(CONTENT_TYPE, BINARY)], reply.to_vec()).into_response())
}

#[cfg(test)]
mod tests;
