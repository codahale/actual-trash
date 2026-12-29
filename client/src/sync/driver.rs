//! The same driver runs on direct HTTPS and deterministic test transcripts.
use actual_trash_https::{BINARY, binary};
use actual_trash_keys::{
    Event, Identity,
    checkpoint::WitnessedCheckpoint,
    client::{self, Client, Freshness, Pending, Reason, Reply, Report, Update},
    tlog::{MAX_TILE_ENTRY_SIZE, TILE_WIDTH},
    witness::RESPONSE_SIZE,
};
use futures_util::{StreamExt, stream};
use http_body_util::{BodyExt, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::{Body, Bytes},
    header::{AGE, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER},
};
use std::{collections::BTreeMap, fmt, time::Duration};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Configuration,
    Transport(BoxError),
    /// HTTP diagnostics are not protocol data. Preserve Retry-After in
    /// either standard form for the caller's scheduling policy.
    Http {
        status: u16,
        retry_after: Option<String>,
    },
    InvalidResponse,
    Protocol(client::Error),
}

impl From<client::Error> for Error {
    fn from(error: client::Error) -> Self {
        Self::Protocol(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration => {
                f.write_str("HTTPS endpoints do not match the pinned deployment")
            }
            Self::Transport(e) => write!(f, "HTTPS request failed: {e}"),
            Self::Http {
                status,
                retry_after,
            } => {
                write!(f, "unexpected HTTP status {status}")?;
                if let Some(delay) = retry_after {
                    write!(f, " (Retry-After: {delay})")?;
                }
                Ok(())
            }
            Self::InvalidResponse => f.write_str("invalid HTTP response"),
            Self::Protocol(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e.as_ref()),
            Self::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

impl Error {
    fn http<B>(response: &Response<B>) -> Self {
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Self::Http {
            status: response.status().as_u16(),
            retry_after,
        }
    }

    fn unavailable(&self) -> bool {
        matches!(
            self,
            Self::Transport(_)
                | Self::Http {
                    status: 404 | 408 | 429 | 500..=599,
                    ..
                }
        )
    }
}

/// Neither outcome proves inclusion. Await independent freshening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    Queued,
}

/// A single atomic write requested by freshening.
pub enum Change<'a> {
    /// Commit all deltas, including pending key promotions and audit records.
    Commit(&'a Update, &'a Report),
    /// Persist only the budget warning, retaining the previous verified time.
    Deferred(Freshness),
}

#[derive(Debug)]
#[must_use = "surface freshness, witness warnings and own-key alerts"]
pub struct SyncReport {
    pub freshness: Freshness,
    pub report: Report,
}

// A witness identity selects exactly one locally bound, direct origin.
// Only the production transport can establish this provenance.
pub trait Transport {
    type Body: Body<Data = Bytes, Error: Into<BoxError>> + Unpin;
    fn send<T, F: Future<Output = Result<T>>>(
        &self,
        witness: Option<Identity>,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Self::Body>) -> F,
    ) -> impl Future<Output = Result<T>>;
}

fn get(path: &str, cache: Option<&str>) -> Request<Bytes> {
    let mut request = Request::get(path);
    if let Some(value) = cache {
        request = request.header(CACHE_CONTROL, value);
    }
    request.body(Bytes::new()).expect("canonical Keys path")
}

fn check_binary<B>(response: &Response<B>) -> Result<()> {
    if response.status() != StatusCode::OK {
        return Err(Error::http(response));
    }
    if !binary(response.headers()) {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

async fn bounded<B>(response: Response<B>, limit: usize) -> Result<Bytes>
where
    B: Body<Data = Bytes, Error: Into<BoxError>>,
{
    check_binary(&response)?;
    Limited::new(response.into_body(), limit)
        .collect()
        .await
        .map(|body| body.to_bytes())
        .map_err(|_| Error::InvalidResponse)
}

async fn checkpoint(io: &impl Transport, retry: bool) -> Result<Bytes> {
    let request = get("/checkpoint", retry.then_some("no-cache"));
    io.send(None, request, |r| bounded(r, WitnessedCheckpoint::MAX_SIZE))
        .await
}

async fn witness(
    io: &impl Transport,
    id: Identity,
    path: &str,
) -> (Identity, Result<Option<Bytes>>) {
    let reply = io
        .send(Some(id), get(path, Some("no-store")), |r| async move {
            if r.status() != StatusCode::OK {
                return Err(Error::http(&r));
            }
            let no_store = r
                .headers()
                .get_all(CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .any(|s| s.trim().eq_ignore_ascii_case("no-store"));
            if !no_store || r.headers().contains_key(AGE) {
                return Ok(None);
            }
            bounded(r, RESPONSE_SIZE).await.map(Some)
        })
        .await;
    (id, reply)
}

fn tile_path(level: &str, index: u64, width: usize) -> String {
    if width == TILE_WIDTH {
        format!("/tile/{level}/{index}")
    } else {
        format!("/tile/{level}/{index}.p/{width}")
    }
}

// Return false only for a budget deferral. Once a frame has been fed to
// the staged decoder, a broken transfer must abort the entire attempt.
async fn stream_tile(
    response: Response<impl Body<Data = Bytes> + Unpin>,
    limit: usize,
    remaining: &mut u64,
    ingest: &mut client::Ingestion<'_>,
) -> Result<bool> {
    check_binary(&response)?;
    let mut body = response.into_body();
    if let Some(size) = body.size_hint().exact() {
        if size > limit as u64 {
            return Err(Error::InvalidResponse);
        }
        if size > *remaining {
            return Ok(false);
        }
    }
    let mut left = limit;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Error::InvalidResponse)?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        left = left
            .checked_sub(chunk.len())
            .ok_or(Error::InvalidResponse)?;
        if chunk.len() as u64 > *remaining {
            *remaining = 0;
            return Ok(false);
        }
        *remaining -= chunk.len() as u64;
        ingest.feed(&chunk)?;
    }
    Ok(true)
}

pub async fn freshen(
    io: &impl Transport,
    client: &mut Client<'_>,
    remaining: &mut u64,
    now: impl FnOnce() -> u64,
    persist: impl FnOnce(Change<'_>) -> bool,
) -> Result<SyncReport> {
    let path = format!("/checkpoint/{}", client.log_id());
    let mut round = client.begin(&checkpoint(io, false).await?)?;
    let ids: Vec<_> = round.witnesses().collect();
    let replies = stream::iter(ids)
        .map(|id| witness(io, id, &path))
        .buffer_unordered(8);
    futures_util::pin_mut!(replies);
    while let Some((id, response)) = replies.next().await {
        let reply = match &response {
            Ok(Some(data)) => Reply::Direct(data),
            Ok(None) => Reply::Cached,
            Err(_) => Reply::Unavailable,
        };
        round = round.observe(id, reply)?;
    }
    let retry = if round.needs_retry() {
        // Allow an in-flight publication a short, bounded chance to finish.
        tokio::time::sleep(Duration::from_millis(200)).await;
        match checkpoint(io, true).await {
            Ok(cp) => Some(cp),
            Err(e) if e.unavailable() => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let checks = round.checks(retry.as_deref())?;
    let mut hashes = BTreeMap::new();
    for tile in checks.hash_tiles() {
        let path = tile_path(&tile.level().to_string(), tile.index(), tile.width());
        let size = tile.width() * 64;
        match io.send(None, get(&path, None), |r| bounded(r, size)).await {
            Ok(bytes) => {
                tile.decode(&bytes).map_err(client::Error::from)?;
                hashes.insert(tile, bytes);
            }
            Err(e) if e.unavailable() => (),
            Err(e) => return Err(e),
        }
    }
    let mut ingest = checks.verify(|tile| hashes.get(&tile).map(Bytes::as_ref))?;
    drop(hashes);

    while let Some(tile) = ingest.next_tile() {
        let path = tile_path("entries", tile.index(), tile.width());
        let limit = tile.width() * (4 + MAX_TILE_ENTRY_SIZE);
        let complete = if *remaining == 0 {
            Ok(false)
        } else {
            io.send(None, get(&path, None), |r| {
                stream_tile(r, limit, remaining, &mut ingest)
            })
            .await
        };
        match complete {
            Ok(true) => ingest = ingest.finish_tile()?,
            Ok(false) => {
                let report = Report {
                    warnings: ingest.warnings().clone(),
                    ..Report::default()
                };
                ingest.defer(|status| persist(Change::Deferred(status)))?;
                return Ok(SyncReport {
                    freshness: Freshness::NotFresh(Reason::BudgetDeferred),
                    report,
                });
            }
            Err(e) if e.unavailable() => ingest = ingest.unavailable()?,
            Err(e) => return Err(e),
        }
    }
    let report = ingest.commit(now(), |update, report| {
        persist(Change::Commit(update, report))
    })?;
    Ok(SyncReport {
        freshness: client.snapshot().freshness.expect("committed sync"),
        report,
    })
}

pub async fn publish(
    io: &impl Transport,
    client: &mut Client<'_>,
    raw: &[u8],
    persist: impl FnOnce(Identity, &Pending) -> bool,
) -> Result<Admission> {
    client.authorize_publish(raw, persist)?;
    submit(io, raw).await
}

pub async fn revoke(io: &impl Transport, raw: &[u8]) -> Result<Admission> {
    let event = Event::parse(raw).map_err(client::Error::from)?;
    if !event.is_revoke() {
        return Err(client::Error::Event(actual_trash_keys::Error::Malformed).into());
    }
    event.verify().map_err(client::Error::from)?;
    submit(io, raw).await
}

pub(crate) async fn submit(io: &impl Transport, raw: &[u8]) -> Result<Admission> {
    let request = Request::post("/submit/event")
        .header(CONTENT_TYPE, BINARY)
        .body(Bytes::copy_from_slice(raw))
        .expect("fixed submission path");
    io.send(None, request, |r| async move {
        match r.status() {
            StatusCode::OK => {
                Limited::new(r.into_body(), 0)
                    .collect()
                    .await
                    .map_err(|_| Error::InvalidResponse)?;
                Ok(Admission::Admitted)
            }
            StatusCode::ACCEPTED => Ok(Admission::Queued),
            _ => Err(Error::http(&r)),
        }
    })
    .await
}
