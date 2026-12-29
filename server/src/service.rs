//! Axum adapters for KEYS.md §§7.2–7.4.
use crate::record::Record;
use crate::{
    Error, LogStore, Result, WitnessStore,
    https::{self, Endpoint},
};
use actual_trash_keys::{
    Identity, VerifyingKey87,
    checkpoint::{self, WitnessPolicy},
    log,
    witness::CosignRequest,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{
        HeaderMap, Method, StatusCode,
        header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE},
    },
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};
use tokio::sync::Semaphore;
use verified_garbage::mldsa87::SigningKey87;

pub(crate) const BINARY: &str = "application/octet-stream";
const NO_STORE: &str = "no-store";

pub(crate) fn binary(headers: &HeaderMap) -> bool {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    types
        .next()
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(BINARY.as_bytes()))
        && types.next().is_none()
        && !headers.contains_key(CONTENT_ENCODING)
}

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

// Keep the permit inside the blocking job even if its client disconnects.
async fn execute(run: impl FnOnce() -> Result<Response> + Send + 'static) -> Response {
    static WORKERS: Semaphore = Semaphore::const_new(16);
    let Ok(permit) = WORKERS.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        run()
    })
    .await
    {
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
    pub(crate) key: SigningKey87,
    pub(crate) peers: BTreeMap<Identity, (VerifyingKey87, Endpoint)>,
    threshold: usize,
    faults: usize,
}

impl LogService {
    pub fn new(
        path: PathBuf,
        key: SigningKey87,
        witnesses: Vec<(VerifyingKey87, Endpoint)>,
        threshold: usize,
        faults: usize,
    ) -> Result<Self> {
        WitnessPolicy::new(witnesses.iter().map(|(vk, _)| vk), threshold, faults)?;
        let peers = witnesses
            .into_iter()
            .map(|(vk, endpoint)| (Identity::from(&vk), (vk, endpoint)))
            .collect();
        Ok(Self {
            path,
            key,
            peers,
            threshold,
            faults,
        })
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

    pub(crate) fn open(&self) -> Result<LogStore<'_>> {
        LogStore::open(&self.path, self.key.verifying_key(), self.policy()?)
    }

    pub fn router(self: &Arc<Self>) -> Result<Router> {
        self.open()?;
        Ok(Router::new()
            .route("/checkpoint", get(log_get))
            .route("/tile/", get(log_get))
            .route("/tile/{*tail}", get(log_get))
            .route("/submit/event", post(submit))
            .with_state(self.clone()))
    }
}

async fn log_get(
    State(log): State<Arc<LogService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let path = read_path(req).await?;
    Ok(execute(move || {
        let cache = if path == "/checkpoint" {
            "public, max-age=5"
        } else {
            "public, max-age=31536000, immutable"
        };
        Ok(bytes(StatusCode::OK, cache, log.open()?.get(&path)?))
    })
    .await)
}

async fn submit(
    State(log): State<Arc<LogService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let event = payload(req, 8861).await?;
    Ok(execute(move || {
        log.open()?.submit(&event)?;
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

impl WitnessService {
    pub fn new(
        key: SigningKey87,
        logs: Vec<(VerifyingKey87, PathBuf)>,
        records: PathBuf,
    ) -> https::Result<Self> {
        let mut by_id = BTreeMap::new();
        for (log, path) in logs {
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
    pub fn initialize(&self) -> https::Result<()> {
        if self.logs.len() != 1 {
            return Err("initialize one log at a time".into());
        }
        let (log, path) = self.logs.values().next().unwrap();
        if path.try_exists()? {
            return Err("witness database already exists".into());
        }
        Record::create(&self.records, log, self.key.verifying_key())?;
        WitnessStore::create(path, log, self.key.verifying_key())?;
        Ok(())
    }

    fn open(&self, id: Identity) -> Result<(WitnessStore<'_>, Record)> {
        let (log, path) = self.logs.get(&id).ok_or(checkpoint::Error::WrongLog)?;
        let record = Record::open(&self.records, id, self.key.verifying_key())?;
        let expected = record.body()?;
        let store = WitnessStore::open(path, log, self.key.verifying_key())?;
        Record::check(expected, store.state()?.last_body())?;
        Ok((store, record))
    }

    pub fn router(self: &Arc<Self>) -> Result<Router> {
        for &id in self.logs.keys() {
            self.open(id)?;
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
            .with_state(self.clone()))
    }
}

async fn last_signed(
    State(witness): State<Arc<WitnessService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let path = read_path(req).await?;
    let id = path
        .strip_prefix("/checkpoint/")
        .ok_or(StatusCode::BAD_REQUEST)?
        .parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(execute(move || {
        Ok(match witness.open(id)?.0.last_signed()? {
            Some(data) => bytes(StatusCode::OK, NO_STORE, data),
            None => StatusCode::NOT_FOUND.into_response(),
        })
    })
    .await)
}

async fn cosign(
    State(witness): State<Arc<WitnessService>>,
    req: Request,
) -> std::result::Result<Response, StatusCode> {
    let wire = payload(
        req,
        4772 + 64 * actual_trash_keys::tlog::MAX_CONSISTENCY_PROOF,
    )
    .await?;
    Ok(execute(move || {
        let id = CosignRequest::parse(&wire)?.log_id();
        let (mut store, record) = witness.open(id)?;
        let result = store.cosign_checked(
            &wire,
            |previous, next| record.reserve(previous, next),
            |msg, ctx| witness.key.sign(msg, ctx).ok(),
        );
        if matches!(result, Err(Error::Witness(checkpoint::Error::Equivocation))) {
            eprintln!("verified conflicting checkpoints for log {id}");
        }
        Ok(bytes(StatusCode::OK, NO_STORE, result?.to_vec()))
    })
    .await)
}
