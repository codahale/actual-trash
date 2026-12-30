//! The same driver runs on direct HTTP(S) and deterministic test transcripts.
use actual_trash_https::{BINARY, binary};
use actual_trash_keys::{
    Identity, Revocation,
    checkpoint::WitnessedCheckpoint,
    client::{self, Client, Freshness, Pending, Report, Update},
    log::Tile,
    tlog::MAX_TILE_ENTRY_SIZE,
};
use http_body_util::{BodyExt, Limited};
use hyper::{
    HeaderMap, Request, Response, StatusCode,
    body::{Body, Bytes},
    header::{ACCEPT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, RANGE, RETRY_AFTER},
};
use std::fmt;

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
                f.write_str("log endpoint or witness pins conflict with the deployment")
            }
            Self::Transport(e) => write!(f, "HTTP request failed: {e}"),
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
}

pub type SyncResult<E = Error> = std::result::Result<SyncReport, E>;

/// Neither outcome proves inclusion. Await independent freshening.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    Queued,
}

/// A single atomic write requested by freshening.
pub enum Change<'a> {
    /// The prior snapshot and the changes to commit together, including
    /// pending key promotions and audit records.
    Commit(&'a client::Snapshot, &'a Update),
    /// Persist the deferral, retaining the previous verified time.
    Deferred(Freshness),
}

#[derive(Debug)]
#[must_use = "surface freshness and own-key alerts"]
pub struct SyncReport {
    pub freshness: Freshness,
    pub report: Report,
}

pub trait Transport {
    type Body: Body<Data = Bytes, Error: Into<BoxError>> + Unpin;
    fn send<T, F: Future<Output = Result<T>>>(
        &self,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Self::Body>) -> F,
    ) -> impl Future<Output = Result<T>>;
}

fn get(path: &str) -> Request<Bytes> {
    Request::get(path)
        .body(Bytes::new())
        .expect("canonical Keys path")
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

fn decimal(s: &str) -> Option<usize> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

// A 206 must cover exactly the requested offset through the last byte of
// this immutable width. Never infer a total from a partial response body.
fn suffix_len(headers: &HeaderMap, offset: usize, limit: usize) -> Option<usize> {
    let mut values = headers.get_all(CONTENT_RANGE).iter();
    let (unit, range) = values.next()?.to_str().ok()?.split_once(' ')?;
    let (span, total) = range.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    let total = decimal(total)?;
    if offset == 0
        || !binary(headers)
        || values.next().is_some()
        || !unit.eq_ignore_ascii_case("bytes")
        || decimal(start)? != offset
        || total <= offset
        || total > limit
        || decimal(end)? != total - 1
    {
        return None;
    }
    let len = total - offset;
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    if let Some(value) = lengths.next()
        && (decimal(value.to_str().ok()?)? != len || lengths.next().is_some())
    {
        return None;
    }
    Some(len)
}

// Return false only for a budget deferral. Once a frame has been fed to
// the staged decoder, a broken transfer must abort the entire attempt.
async fn stream_tile(
    response: Response<impl Body<Data = Bytes> + Unpin>,
    limit: usize,
    remaining: &mut u64,
    ingest: &mut client::Ingestion<'_>,
) -> Result<bool> {
    let suffix = if response.status() == StatusCode::PARTIAL_CONTENT {
        Some(
            suffix_len(response.headers(), ingest.cached_prefix_len(), limit)
                .ok_or(Error::InvalidResponse)?,
        )
    } else {
        check_binary(&response)?;
        if response.headers().contains_key(CONTENT_RANGE) {
            return Err(Error::InvalidResponse);
        }
        None
    };
    let mut body = response.into_body();
    let mut left = suffix.unwrap_or(limit);
    if let Some(size) = body.size_hint().exact() {
        if size > left as u64 || suffix.is_some() && size != left as u64 {
            return Err(Error::InvalidResponse);
        }
        if size > *remaining {
            return Ok(false);
        }
    }
    if suffix.is_some() {
        if left as u64 > *remaining {
            return Ok(false);
        }
        ingest.feed_cached_prefix()?;
    }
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
    if suffix.is_some() && left != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(true)
}

pub async fn freshen(
    io: &impl Transport,
    client: &mut Client<'_>,
    remaining: &mut u64,
    mut now: impl FnMut() -> Option<u64>,
    persist: impl FnOnce(Change<'_>) -> bool,
) -> SyncResult {
    let bytes = io
        .send(get("/checkpoint"), |r| {
            bounded(r, WitnessedCheckpoint::MAX_SIZE)
        })
        .await?;
    let mut ingest = client.begin(&bytes, &mut now)?;
    let report = loop {
        let Some(tile) = ingest.next_tile() else {
            break ingest.commit_with_snapshot(now, |state, update| {
                persist(Change::Commit(state, update))
            })?;
        };
        let path = Tile::Events(tile).path();
        let limit = tile.width() * (4 + MAX_TILE_ENTRY_SIZE);
        let complete = if *remaining == 0 {
            false
        } else {
            let mut request = get(&path);
            let headers = request.headers_mut();
            headers.insert(ACCEPT_ENCODING, "identity".parse().unwrap());
            let offset = ingest.cached_prefix_len();
            if offset != 0 {
                headers.insert(RANGE, format!("bytes={offset}-").parse().unwrap());
            }
            io.send(request, |r| stream_tile(r, limit, remaining, &mut ingest))
                .await?
        };
        if !complete {
            break ingest.defer(|status| persist(Change::Deferred(status)))?;
        }
        ingest = ingest.finish_tile()?;
    };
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
    let certificate = Revocation::verify(raw).map_err(client::Error::from)?;
    submit(io, certificate.as_bytes()).await
}

pub(crate) async fn submit(io: &impl Transport, raw: &[u8]) -> Result<Admission> {
    let request = Request::post("/submit/event")
        .header(CONTENT_TYPE, BINARY)
        .body(Bytes::copy_from_slice(raw))
        .expect("fixed submission path");
    io.send(request, |r| async move {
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
