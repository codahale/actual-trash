//! Axum adapters for KEYS.md §§7.2–7.4.
use crate::{
    Error, LogStore, Result, WitnessStore,
    admission::{self, Admission},
    https::{self, Endpoint},
    provision,
};
use actual_trash_keys::{
    Event, Identity, VerifyingKey87,
    checkpoint::{self, WitnessPolicy},
    log::{
        self,
        admission::{Class, Limits},
    },
    witness::CosignRequest,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, Method, StatusCode,
        header::{
            ACCEPT_RANGES, CACHE_CONTROL, CONTENT_RANGE, CONTENT_TYPE, IF_RANGE, RANGE,
            RETRY_AFTER, WWW_AUTHENTICATE,
        },
    },
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    num::NonZeroU32,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use tokio::sync::{Semaphore, SemaphorePermit};
use verified_garbage::mldsa87::SigningKey87;

use actual_trash_https::{BINARY, binary};
const NO_STORE: &str = "no-store";

async fn payload(request: Request, max: usize) -> std::result::Result<Bytes, StatusCode> {
    if request.uri().query().is_some() || !binary(request.headers()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    to_bytes(request.into_body(), max)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)
}

async fn read_path(request: Request) -> std::result::Result<String, StatusCode> {
    if request.method() != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let (parts, body) = request.into_parts();
    if parts.uri.query().is_some() || to_bytes(body, 0).await.is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Path<T> would percent-decode the input before the canonical syntax check.
    Ok(parts.uri.path().to_owned())
}

fn bytes(status: StatusCode, cache: &'static str, data: impl Into<Body>) -> Response {
    (
        status,
        [(CONTENT_TYPE, BINARY), (CACHE_CONTROL, cache)],
        data.into(),
    )
        .into_response()
}

fn failure(error: Error) -> Response {
    use checkpoint::Error as W;
    use log::Error as L;
    let status = match error {
        Error::Unauthorized => {
            return (
                StatusCode::UNAUTHORIZED,
                [(WWW_AUTHENTICATE, "Bearer"), (CACHE_CONTROL, NO_STORE)],
            )
                .into_response();
        }
        Error::RateLimited(delay) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [
                    (RETRY_AFTER, delay.to_string()),
                    (CACHE_CONTROL, NO_STORE.into()),
                ],
            )
                .into_response();
        }
        Error::Log(L::Event(actual_trash_keys::Error::Conflict)) => StatusCode::CONFLICT,
        Error::Log(L::MalformedPath | L::Event(_)) => StatusCode::BAD_REQUEST,
        Error::Log(L::NotFound) | Error::Witness(W::WrongLog) => StatusCode::NOT_FOUND,
        Error::Witness(W::Malformed | W::InvalidGenesis | W::InvalidLogSignature) => {
            StatusCode::BAD_REQUEST
        }
        Error::Witness(W::Stale(old)) => {
            return bytes(StatusCode::CONFLICT, NO_STORE, old.to_be_bytes().to_vec());
        }
        Error::Witness(W::Equivocation | W::Rollback | W::InvalidProof) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        _ => {
            eprintln!("server operation failed: {error}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    status.into_response()
}

static WORKERS: Semaphore = Semaphore::const_new(16);
// A framed Revoke may look up its identity even when all ordinary workers
// are busy. Only one targeting an active identity can use reserved verification.
static LOOKUPS: Semaphore = Semaphore::const_new(2);
static REVOCATIONS: Semaphore = Semaphore::const_new(2);

enum Permit {
    Worker(SemaphorePermit<'static>),
    Lookup(SemaphorePermit<'static>),
}

impl Permit {
    fn for_submission(raw: &[u8]) -> std::result::Result<Self, StatusCode> {
        if let Ok(slot) = WORKERS.try_acquire() {
            return Ok(Self::Worker(slot));
        }
        if !Event::parse(raw)
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .is_revoke()
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        LOOKUPS
            .try_acquire()
            .map(Self::Lookup)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    }

    // Release the lookup slot before signature verification. Unregistered
    // revocations can proceed only if an ordinary worker has become available.
    fn into_worker(self, class: Class) -> Option<SemaphorePermit<'static>> {
        match self {
            Self::Worker(slot) => Some(slot),
            Self::Lookup(_lookup) => {
                let pool = if class == Class::ActiveRevoke {
                    &REVOCATIONS
                } else {
                    &WORKERS
                };
                pool.try_acquire().ok()
            }
        }
    }
}

async fn execute(run: impl FnOnce() -> Result<Response> + Send + 'static) -> Response {
    let Ok(permit) = WORKERS.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    execute_on(Permit::Worker(permit), move |_permit| run()).await
}

// Keep the permit inside the blocking job even if its client disconnects.
async fn execute_on(
    permit: Permit,
    run: impl FnOnce(Permit) -> Result<Response> + Send + 'static,
) -> Response {
    match tokio::task::spawn_blocking(move || run(permit)).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => failure(error),
        Err(e) => {
            eprintln!("worker failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Immutable configuration shared by the HTTP handlers and publisher.
pub struct LogService {
    path: PathBuf,
    shared: OnceLock<Arc<crate::log_store::Shared>>,
    pub(crate) key: SigningKey87,
    pub(crate) peers: BTreeMap<Identity, (VerifyingKey87, Endpoint)>,
    threshold: usize,
    faults: usize,
    admission: Admission,
    token: Option<https::SubmissionToken>,
}

impl LogService {
    pub fn new(
        path: PathBuf,
        key: SigningKey87,
        witnesses: Vec<(VerifyingKey87, Endpoint)>,
        threshold: usize,
        faults: usize,
    ) -> Result<Self> {
        WitnessPolicy::new(witnesses.iter().map(|(vk, _)| vk), threshold, faults)?
            .check_log(key.verifying_key())?;
        let peers = witnesses
            .into_iter()
            .map(|(vk, endpoint)| (Identity::from(&vk), (vk, endpoint)))
            .collect();
        Ok(Self {
            path,
            shared: OnceLock::new(),
            key,
            peers,
            threshold,
            faults,
            admission: Admission::default(),
            token: None,
        })
    }

    /// Enable deployment-specific admission limits. The HTTPS listener
    /// supplies the socket peer via an IpAddr request extension.
    pub fn with_admission(mut self, limits: Limits, per_ip: Option<NonZeroU32>) -> Self {
        self.admission = Admission::new(limits, per_ip);
        self
    }

    /// Require a bearer token for Publish and unregistered Revoke only.
    pub fn with_submission_token(mut self, token: https::SubmissionToken) -> Self {
        self.token = Some(token);
        self
    }

    fn policy(&self) -> Result<WitnessPolicy<'_>> {
        Ok(WitnessPolicy::new(
            self.peers.values().map(|(vk, _)| vk),
            self.threshold,
            self.faults,
        )?)
    }

    pub fn initialize(&self) -> Result<()> {
        LogStore::create(&self.path, self.key.verifying_key(), self.policy()?)?;
        Ok(())
    }

    // Startup opens exactly one writer before spawning HTTP or publication jobs.
    pub(crate) fn connect(&self) -> Result<LogStore<'_>> {
        let log = self.key.verifying_key();
        let policy = self.policy()?;
        if let Some(shared) = self.shared.get() {
            return Ok(LogStore {
                shared: shared.clone(),
                log,
                policy,
            });
        }
        let store = LogStore::open(&self.path, log, policy)?;
        self.shared
            .set(store.shared.clone())
            .map_err(|_| Error::Stale)?;
        Ok(store)
    }

    fn store(&self) -> &crate::log_store::Shared {
        self.shared
            .get()
            .expect("the router or publisher opened the log")
    }

    pub(crate) async fn failed(&self) {
        self.store().failed.notified().await;
    }

    pub fn router(self: &Arc<Self>) -> Result<Router> {
        self.connect()?;
        Ok(Router::new()
            .route("/checkpoint", get(log_get))
            .route("/tile/", get(log_get))
            .route("/tile/{*tail}", get(log_get))
            .route("/submit/event", post(submit))
            .with_state(self.clone()))
    }
}

// Support only the single open-ended request used by §7.2. There are no
// validators for If-Range. Other forms get the ordinary complete response.
fn range_start(headers: &HeaderMap) -> Option<usize> {
    let mut values = headers.get_all(RANGE).iter();
    let (unit, range) = values.next()?.to_str().ok()?.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes")
        || values.next().is_some()
        || headers.contains_key(IF_RANGE)
    {
        return None;
    }
    let start = range.strip_suffix('-')?;
    if start.is_empty() || !start.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // A decimal offset too large for usize is beyond any tile.
    Some(start.parse().unwrap_or(usize::MAX))
}

fn event_response(cache: &'static str, data: Bytes, start: Option<usize>) -> Response {
    let len = data.len();
    let mut response = match start {
        None => bytes(StatusCode::OK, cache, data),
        Some(offset) if offset < len => {
            let mut response = bytes(StatusCode::PARTIAL_CONTENT, cache, data.slice(offset..));
            let range = format!("bytes {offset}-{}/{len}", len - 1);
            response
                .headers_mut()
                .insert(CONTENT_RANGE, range.parse().unwrap());
            response
        }
        Some(_) => (
            StatusCode::RANGE_NOT_SATISFIABLE,
            [(CONTENT_RANGE, format!("bytes */{len}"))],
        )
            .into_response(),
    };
    response
        .headers_mut()
        .insert(ACCEPT_RANGES, "bytes".parse().unwrap());
    response
}

async fn log_get(
    State(log): State<Arc<LogService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let start = range_start(req.headers());
    let path = read_path(req).await?;
    Ok(execute(move || {
        let cache = if path == "/checkpoint" {
            "public, max-age=5"
        } else {
            "public, max-age=31536000, immutable"
        };
        let data = log.store().get(&path)?;
        if path.starts_with("/tile/entries/") {
            return Ok(event_response(cache, data.into(), start));
        }
        Ok(bytes(StatusCode::OK, cache, data))
    })
    .await)
}

async fn submit(
    State(log): State<Arc<LogService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let peer = req.extensions().get::<IpAddr>().copied();
    let ordinary_access = log
        .token
        .as_ref()
        .is_none_or(|key| key.accepts(req.headers()));
    let raw = payload(req, Event::MAX_SIZE).await?;
    let permit = Permit::for_submission(&raw)?;
    Ok(execute_on(permit, move |permit| {
        let event = Event::parse(&raw).map_err(log::Error::Event)?;
        let admit = |class| log.admission.check_submission(peer, class, ordinary_access);
        let revoke = event.is_revoke();
        // Publish needs no identity lookup to decide access.
        if !revoke {
            admit(Class::Publish)?;
        }
        let store = log.store();
        let current = store.identity(event.identity())?;
        let class = Class::classify(revoke, current.as_ref());
        if revoke {
            admit(class)?;
        }
        let Some(_worker) = permit.into_worker(class) else {
            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
        };
        let submission = log::Submission::from_event(event, current.as_ref())?;
        store.commit_limited(submission, log.admission.limits, admission::now)?;
        Ok(StatusCode::OK.into_response())
    })
    .await)
}

/// A single witness signing key with independent, explicitly provisioned logs.
pub struct WitnessService {
    key: SigningKey87,
    logs: BTreeMap<Identity, (VerifyingKey87, PathBuf)>,
    records: PathBuf,
}

struct ServingWitness {
    key: SigningKey87,
    stores: BTreeMap<Identity, WitnessStore>,
}

impl WitnessService {
    pub fn new(
        key: SigningKey87,
        logs: Vec<(VerifyingKey87, PathBuf)>,
        records: PathBuf,
    ) -> provision::Result<Self> {
        let mut by_id = BTreeMap::new();
        for (log, path) in logs {
            if log.as_bytes() == key.verifying_key().as_bytes() {
                return Err(checkpoint::Error::RoleConflict.into());
            }
            if by_id.insert(Identity::from(&log), (log, path)).is_some() {
                return Err("duplicate witness log".into());
            }
        }
        if by_id.is_empty() {
            return Err("a witness requires at least one log".into());
        }
        Ok(Self {
            key,
            logs: by_id,
            records,
        })
    }

    /// First provisioning only. Never reinitialize a previously used key pair.
    pub fn initialize(&self) -> provision::Result<()> {
        if self.logs.len() != 1 {
            return Err("initialize one log at a time".into());
        }
        let (id, (log, path)) = self.logs.first_key_value().unwrap();
        WitnessStore::create(
            path,
            self.records.join(id.to_string()),
            log,
            self.key.verifying_key(),
        )?;
        Ok(())
    }

    pub fn router(self) -> Result<Router> {
        let mut stores = BTreeMap::new();
        for (id, (log, path)) in self.logs {
            let store = WitnessStore::open(
                path,
                self.records.join(id.to_string()),
                &log,
                self.key.verifying_key(),
            )?;
            stores.insert(id, store);
        }
        Ok(Router::new()
            .route("/checkpoint/", get(last_signed))
            .route("/checkpoint/{*id}", get(last_signed))
            .route("/cosign", post(cosign))
            .fallback(|| async { StatusCode::NOT_FOUND })
            .layer(middleware::map_response(
                |mut response: Response| async move {
                    response
                        .headers_mut()
                        .insert(CACHE_CONTROL, NO_STORE.parse().unwrap());
                    response
                },
            ))
            .with_state(Arc::new(ServingWitness {
                key: self.key,
                stores,
            })))
    }
}

impl ServingWitness {
    fn store(&self, id: Identity) -> Result<&WitnessStore> {
        self.stores
            .get(&id)
            .ok_or_else(|| checkpoint::Error::WrongLog.into())
    }
}

async fn last_signed(
    State(witness): State<Arc<ServingWitness>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let path = read_path(req).await?;
    let id = path
        .strip_prefix("/checkpoint/")
        .ok_or(StatusCode::BAD_REQUEST)?
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(execute(move || {
        Ok(match witness.store(id)?.last_signed()? {
            Some(data) => bytes(StatusCode::OK, NO_STORE, data),
            None => StatusCode::NOT_FOUND.into_response(),
        })
    })
    .await)
}

async fn cosign(
    State(witness): State<Arc<ServingWitness>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let wire = payload(
        req,
        4772 + 64 * actual_trash_keys::tlog::MAX_CONSISTENCY_PROOF,
    )
    .await?;
    Ok(execute(move || {
        let request = CosignRequest::parse(&wire)?;
        let id = request.log_id();
        let result = witness
            .store(id)?
            .cosign_request(request, |msg, ctx| witness.key.sign(msg, ctx).ok());
        if matches!(result, Err(Error::Witness(checkpoint::Error::Equivocation))) {
            eprintln!("verified conflicting checkpoints for log {id}");
        }
        Ok(bytes(StatusCode::OK, NO_STORE, result?.to_vec()))
    })
    .await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash_keys::SigningRequest;
    use tower::ServiceExt;

    #[tokio::test]
    async fn reserved_workers_only_verify_revocations_of_active_identities() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(
            LogService::new(
                dir.path().join("log"),
                SigningKey87::from_seed(&[1; 32]).unwrap(),
                vec![],
                0,
                0,
            )
            .unwrap(),
        );
        log.initialize().unwrap();
        let router = log.router().unwrap();
        let send = |data: Vec<u8>| {
            router.clone().oneshot(
                Request::post("/submit/event")
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(data))
                    .unwrap(),
            )
        };
        let event = |label: u8, revoke: bool| {
            let key = SigningKey87::from_seed(&[label; 32]).unwrap();
            let request = if revoke {
                SigningRequest::revoke(key.verifying_key())
            } else {
                SigningRequest::publish(key.verifying_key(), None, None).unwrap()
            };
            let signature = key.sign(request.message(), request.context()).unwrap();
            request.finish(&signature).unwrap()
        };
        assert_eq!(
            send(event(2, false)).await.unwrap().status(),
            StatusCode::OK
        );
        let _busy = WORKERS.try_acquire_many(16).unwrap();
        for request in [event(3, false), event(3, true)] {
            assert_eq!(
                send(request).await.unwrap().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let revoke = event(2, true);
        let lookup = Permit::for_submission(&revoke).unwrap();
        assert_eq!(LOOKUPS.available_permits(), 1);
        let worker = lookup.into_worker(Class::ActiveRevoke).unwrap();
        assert_eq!(LOOKUPS.available_permits(), 2);
        assert_eq!(REVOCATIONS.available_permits(), 1);
        drop(worker);
        let busy = REVOCATIONS.try_acquire_many(2).unwrap();
        assert_eq!(
            send(revoke.clone()).await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(LOOKUPS.available_permits(), 2);
        drop(busy);
        let mut invalid = revoke.clone();
        *invalid.last_mut().unwrap() ^= 1;
        assert_eq!(
            send(invalid).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(send(revoke).await.unwrap().status(), StatusCode::OK);
        assert_eq!(REVOCATIONS.available_permits(), 2);
        assert_eq!(LOOKUPS.available_permits(), 2);
        assert_eq!(log.connect().unwrap().frontier().unwrap().size(), 2);
    }
}
