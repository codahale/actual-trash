//! Log HTTP access and independent publication and revocation budgets.

mod queue;

use super::{Admission, Log};
use crate::storage::sql::{key, number};
use crate::{Error, Result};
use actual_trash_https::{BINARY, SubmissionToken, binary};
use actual_trash_keys::Event;
use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE},
    },
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
pub use queue::GroupStats;
use queue::Queue;
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    num::NonZeroU32,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

const CHECKPOINT: &str = "public, max-age=5, must-revalidate, no-transform";
const EVENTS: &str = "public, max-age=31536000, immutable, no-transform";
const BAD: StatusCode = StatusCode::BAD_REQUEST;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

/// Fixed Unix-time windows. Identity and peer limits apply separately to
/// each event type. An absent cap disables that limit.
#[derive(Clone, Copy)]
pub struct Limits {
    pub window_seconds: NonZeroU32,
    pub publications: Option<NonZeroU32>,
    pub revocations: Option<NonZeroU32>,
    pub per_identity: Option<NonZeroU32>,
    pub per_ip: Option<NonZeroU32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            window_seconds: NonZeroU32::new(3600).unwrap(),
            publications: None,
            revocations: None,
            per_identity: None,
            per_ip: None,
        }
    }
}

impl Limits {
    fn through(self, now: u64) -> u64 {
        let width = u64::from(self.window_seconds.get());
        now.saturating_add(width - 1 - now % width)
    }
}

fn increment(used: u32, cap: Option<NonZeroU32>, through: u64, now: u64) -> Result<u32> {
    if cap.is_some_and(|n| used >= n.get()) {
        return Err(Error::RateLimited((through - now).saturating_add(1)));
    }
    Ok(used.saturating_add(1))
}

pub(super) fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE admission_windows(
        lane INTEGER PRIMARY KEY, through INTEGER NOT NULL, total INTEGER NOT NULL
    ) STRICT;
    CREATE TABLE quotas(
        lane INTEGER NOT NULL, identity BLOB NOT NULL, used INTEGER NOT NULL,
        PRIMARY KEY(lane,identity)
    ) STRICT, WITHOUT ROWID;",
    )?;
    Ok(())
}

/// Check both limits before changing either counter. Rejections can share
/// a transaction with accepted events on either side of a window boundary.
pub(super) fn charge(db: &Connection, limits: Limits, event: Event<'_>, now: u64) -> Result<()> {
    let lane = u8::from(event.is_revoke());
    let cap = if event.is_revoke() {
        limits.revocations
    } else {
        limits.publications
    };
    if cap.is_none() && limits.per_identity.is_none() {
        return Ok(());
    }
    let window = db
        .prepare_cached("SELECT through,total FROM admission_windows WHERE lane=?")?
        .query_row([lane], |r| Ok((number(r.get(0)?), r.get::<_, u32>(1)?)))
        .optional()?
        .filter(|(end, _)| now <= *end);
    let (through, total) = window.unwrap_or_else(|| (limits.through(now), 0));
    let total = increment(total, cap, through, now)?;
    let id = event.identity();
    let used = if let Some(limit) = limits.per_identity {
        let used = if window.is_some() {
            db.prepare_cached("SELECT used FROM quotas WHERE lane=? AND identity=?")?
                .query_row(params![lane, id.as_bytes()], |r| r.get(0))
                .optional()?
                .unwrap_or(0)
        } else {
            0
        };
        Some(increment(used, Some(limit), through, now)?)
    } else {
        None
    };
    if window.is_none() {
        db.execute("DELETE FROM quotas WHERE lane=?", [lane])?;
    }
    if let Some(used) = used {
        db.prepare_cached("INSERT OR REPLACE INTO quotas(lane,identity,used) VALUES(?,?,?)")?
            .execute(params![lane, id.as_bytes(), used])?;
    }
    db.prepare_cached(
        "INSERT OR REPLACE INTO admission_windows(lane,through,total) VALUES(?,?,?)",
    )?
    .execute(params![lane, key(through), total])?;
    Ok(())
}

const PEERS: usize = 4096;

// Attempts include failed authentication and duplicate submissions. Keep
// socket addresses in memory only, bounded independently in each lane.
#[derive(Default)]
struct Attempts {
    through: u64,
    counts: HashMap<IpAddr, u32>,
    order: VecDeque<IpAddr>,
}

impl Attempts {
    fn check(&mut self, ip: IpAddr, limits: Limits, now: u64) -> Result<()> {
        if self.counts.is_empty() || now > self.through {
            self.through = limits.through(now);
            self.counts.clear();
            self.order.clear();
        }
        let ip = ip.to_canonical();
        if !self.counts.contains_key(&ip) {
            if self.order.len() == PEERS {
                self.counts.remove(&self.order.pop_front().unwrap());
            }
            self.order.push_back(ip);
        }
        let count = self.counts.entry(ip).or_default();
        *count = increment(*count, limits.per_ip, self.through, now)?;
        Ok(())
    }
}

struct Lane {
    workers: Arc<Semaphore>,
    attempts: Mutex<Attempts>,
}

impl Lane {
    fn new(slots: usize) -> Self {
        Self {
            workers: Arc::new(Semaphore::new(slots)),
            attempts: Mutex::default(),
        }
    }
}

struct Access {
    log: Arc<Log>,
    token: Option<SubmissionToken>,
    limits: Limits,
    readers: Arc<Semaphore>,
    publish: Lane,
    revoke: Lane,
    queue: Arc<Queue>,
}

impl Access {
    fn new(
        log: Arc<Log>,
        token: Option<SubmissionToken>,
        limits: Limits,
        queue: Arc<Queue>,
    ) -> Self {
        Self {
            log,
            token,
            limits,
            readers: Arc::new(Semaphore::new(16)),
            publish: Lane::new(16),
            revoke: Lane::new(2),
            queue,
        }
    }

    fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/checkpoint", get(read))
            .route("/events", get(read))
            .route("/events/", get(read))
            .route("/events/{*interval}", get(read))
            .route("/submit/event", post(submit))
            .layer(middleware::map_response(
                |mut response: Response| async move {
                    response
                        .headers_mut()
                        .entry(CACHE_CONTROL)
                        .or_insert(HeaderValue::from_static("no-store"));
                    response
                },
            ))
            .with_state(self)
    }
}

pub fn router(log: Arc<Log>, token: Option<SubmissionToken>, limits: Limits) -> Router {
    router_with_grouping(
        log,
        token,
        limits,
        Log::DEFAULT_GROUP_SIZE,
        Log::DEFAULT_GROUP_DELAY,
    )
    .unwrap()
    .0
}

/// Configure the maximum entries per group (1–256) and delay from the
/// first queued event. An ongoing commit can delay the next group further.
pub fn router_with_grouping(
    log: Arc<Log>,
    token: Option<SubmissionToken>,
    limits: Limits,
    max_events: usize,
    delay: Duration,
) -> Result<(Router, Arc<GroupStats>)> {
    let access = Access::new(log, token, limits, Queue::new(max_events, delay)?);
    let stats = access.queue.stats.clone();
    Ok((Arc::new(access).router(), stats))
}

type Http<T> = std::result::Result<T, StatusCode>;

async fn payload(request: Request, max: usize) -> Http<Bytes> {
    let (parts, body) = request.into_parts();
    if parts.uri.query().is_some() {
        return Err(BAD);
    }
    let bytes = to_bytes(body, max).await.map_err(|_| BAD)?;
    let mut lengths = parts.headers.get_all(CONTENT_LENGTH).iter();
    if let Some(length) = lengths.next()
        && (lengths.next().is_some()
            || !length.as_bytes().iter().all(u8::is_ascii_digit)
            || length.to_str().ok().and_then(|n| n.parse::<usize>().ok()) != Some(bytes.len()))
    {
        return Err(BAD);
    }
    Ok(bytes)
}

async fn run<T: Send + 'static>(
    pool: Arc<Semaphore>,
    work: impl FnOnce(OwnedSemaphorePermit) -> Result<T> + Send + 'static,
) -> Http<Result<T>> {
    let permit = pool.try_acquire_owned().map_err(|_| UNAVAILABLE)?;
    tokio::task::spawn_blocking(move || work(permit))
        .await
        .map_err(|_| UNAVAILABLE)
}

fn respond(result: Result<Response>) -> Http<Response> {
    match result {
        Ok(response) => Ok(response),
        Err(Error::RateLimited(delay)) => Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(RETRY_AFTER, delay.to_string())],
        )
            .into_response()),
        Err(error) => {
            eprintln!("log operation failed: {error}");
            Err(UNAVAILABLE)
        }
    }
}

fn decimal(raw: &str) -> Http<u64> {
    if (raw.len() > 1 && raw.starts_with('0')) || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD);
    }
    raw.parse().map_err(|_| BAD)
}

// The transport can retain slices after it finishes polling the response.
// Keep the permit with the allocation until the last slice is dropped.
struct ReadBuffer {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for ReadBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

async fn read(State(access): State<Arc<Access>>, req: Request) -> Http<Response> {
    // Inspect raw path segments. Percent decoding could hide noncanonical integers.
    let interval = match req.uri().path() {
        "/checkpoint" => None,
        path => {
            let (start, end) = path
                .strip_prefix("/events/")
                .and_then(|s| s.split_once('/'))
                .ok_or(BAD)?;
            let (start, end) = (decimal(start)?, decimal(end)?);
            if start >= end {
                return Err(BAD);
            }
            Some((start, end))
        }
    };
    payload(req, 0).await?;
    let result = run(access.readers.clone(), move |permit| {
        let Some(snapshot) = access.log.snapshot()? else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let (cache, data) = if let Some((start, end)) = interval {
            if end > snapshot.body().tree_size() {
                return Ok(StatusCode::NOT_FOUND.into_response());
            }
            (EVENTS, snapshot.interval(start, end)?)
        } else {
            (CHECKPOINT, snapshot.certificate().to_vec())
        };
        let bytes = Bytes::from_owner(ReadBuffer {
            data,
            _permit: permit,
        });
        Ok(([(CONTENT_TYPE, BINARY), (CACHE_CONTROL, cache)], bytes).into_response())
    })
    .await?;
    respond(result)
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| Error::Configuration)
}

enum Submission {
    Rejected(Response),
    Queued(oneshot::Receiver<Result<()>>),
}

async fn submit(State(access): State<Arc<Access>>, req: Request) -> Http<Response> {
    if !binary(req.headers()) {
        return Err(BAD);
    }
    let peer = req.extensions().get::<IpAddr>().copied();
    let authorized = access
        .token
        .as_ref()
        .is_none_or(|token| token.accepts(req.headers()));
    let raw = payload(req, Event::MAX_SIZE).await?;
    // Only Revoke has the shortest wire length. Parse and verify the
    // complete frame under a permit before trusting the identity.
    let workers = if raw.len() == Event::SIZES[0] {
        access.revoke.workers.clone()
    } else {
        access.publish.workers.clone()
    };
    let result = run(workers, move |_permit| {
        let Ok(event) = Event::parse(&raw) else {
            return Ok(Submission::Rejected(BAD.into_response()));
        };
        if access.limits.per_ip.is_some() {
            let lane = if event.is_revoke() {
                &access.revoke
            } else {
                &access.publish
            };
            lane.attempts
                .lock()
                .map_err(|_| Error::Configuration)?
                .check(peer.ok_or(Error::Configuration)?, access.limits, now()?)?;
        }
        if !event.is_revoke() && !authorized {
            return Ok(Submission::Rejected(
                (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, "Bearer")]).into_response(),
            ));
        }
        let Ok(verified) = event.verify() else {
            return Ok(Submission::Rejected(BAD.into_response()));
        };
        let request = Admission::new(&verified, access.limits, now()?);
        Ok(match access.queue.push(access.log.clone(), request) {
            Some(reply) => Submission::Queued(reply),
            None => Submission::Rejected(UNAVAILABLE.into_response()),
        })
    })
    .await?;
    // Do not occupy a verification worker while waiting for either sync.
    respond(match result {
        Ok(Submission::Rejected(reply)) => Ok(reply),
        Ok(Submission::Queued(reply)) => reply
            .await
            .map_err(|_| UNAVAILABLE)?
            .map(|()| StatusCode::OK.into_response()),
        Err(error) => Err(error),
    })
}

#[cfg(test)]
mod tests;
