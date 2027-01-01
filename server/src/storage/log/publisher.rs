//! Drive the durable log's pending checkpoint and idle renewals (§6.3).
//! A witness's progress selects only the next catch-up proof. All retries
//! must obtain fresh permission from the log before sending anything.

use super::{Log, Payload, Round};
use crate::https::{self, Endpoint};
use actual_trash_https::{BINARY, TlsConnector, binary};
use actual_trash_keys::{
    Identity,
    certificate::{CosignResponse, WITNESS_RENEWAL},
};
use axum::{
    body::{Body, Bytes, to_bytes},
    http::{
        HeaderMap, Request, Response, StatusCode,
        header::{CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER},
    },
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::{
    sync::{Semaphore, watch},
    task::{JoinSet, spawn_blocking},
    time::{Instant, sleep, sleep_until},
};
use verified_garbage::mldsa87::SigningKey87;

const CADENCE: Duration = Duration::from_secs(WITNESS_RENEWAL);

pub struct Publisher {
    log: Arc<Log>,
    key: Arc<SigningKey87>,
    peers: Vec<Arc<Peer>>,
    tls: Option<TlsConnector>,
}

// The final receiver drops when all first uploads have acquired capacity
// and built their requests. The next batch can start before replies arrive.
struct Initial {
    payload: Payload,
    _queued: watch::Receiver<()>,
}

struct Peer {
    id: Identity,
    endpoint: Endpoint,
    hint: Mutex<Option<u64>>,
}

impl Publisher {
    pub fn new(
        log: Arc<Log>,
        key: SigningKey87,
        peers: BTreeMap<Identity, Endpoint>,
        tls: Option<TlsConnector>,
    ) -> https::Result<Self> {
        let pins = log.pins();
        if pins.log().as_bytes() != key.verifying_key().as_bytes()
            || !pins.witnesses().keys().eq(peers.keys())
        {
            return Err(crate::Error::Configuration.into());
        }
        if tls.is_none() && peers.values().any(Endpoint::is_https) {
            return Err("missing witness trust anchors".into());
        }
        if peers.values().any(|peer| !peer.is_https()) {
            eprintln!("warning: development HTTP trusts the network to reach witnesses");
        }
        let peers = peers
            .into_iter()
            .map(|(id, endpoint)| {
                Arc::new(Peer {
                    id,
                    endpoint,
                    hint: Mutex::new(None),
                })
            })
            .collect();
        Ok(Self {
            log,
            key: Arc::new(key),
            peers,
            tls,
        })
    }

    /// Returning from the worker stops the listener on a local failure.
    /// Network failures affect only the corresponding witness.
    /// Accumulate for at most `delay` after an idle log admits its first
    /// group. Drain outstanding admissions immediately after each quorum.
    pub async fn run(self, delay: Duration) {
        if let Err(error) = self.publish(delay).await {
            eprintln!("log publication stopped: {error}");
        }
    }

    async fn publish(self, delay: Duration) -> https::Result<()> {
        let delay = delay.clamp(Duration::from_millis(1), CADENCE);
        // Bound full uploads separately so a stalled renewal cannot delay
        // the next advance. A full request can be as large as 64 MiB.
        let advances = Arc::new(Semaphore::new(4));
        let renewals = Arc::new(Semaphore::new(64));
        let mut tasks = JoinSet::new();
        let mut active: Option<(u64, bool, watch::Sender<()>)> = None;
        let (queued, _) = watch::channel(());
        let mut growth = self.log.growth.subscribe();
        // Check recovered state immediately, before waiting for new arrivals.
        let mut renewal = Instant::now();
        let mut next = Some(renewal);
        loop {
            tokio::select! {
                _ = growth.changed() => {
                    next = Some(match *growth.borrow_and_update() {
                        Some(first) => first + delay,
                        None => Instant::now(),
                    });
                    continue;
                }
                _ = async {
                    sleep_until(next.unwrap()).await;
                    queued.closed().await;
                }, if next.is_some() => (),
                _ = sleep_until(renewal) => (),
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    result??;
                    continue;
                }
            }
            let now = Instant::now();
            let renew = now >= renewal;
            if renew {
                renewal = now + CADENCE;
            }
            let grow = queued.is_closed() && next.is_some_and(|at| now >= at);
            if grow {
                next = None;
            }
            let log = self.log.clone();
            let key = self.key.clone();
            let round = spawn_blocking(move || log.prepare_round(&key, renew, grow)).await??;
            let Some((round, initial)) = round else {
                continue;
            };
            let end = round.body.tree_size();
            if let Some((size, idle, tick)) = &active
                && *size == end
                && *idle == round.renewal
            {
                // Keep one task per witness. A new idle tick wakes completed
                // renewals without moving queued witnesses to the back.
                if round.renewal {
                    renewal = Instant::now() + CADENCE;
                    tick.send_replace(());
                }
                continue;
            }
            renewal = Instant::now() + CADENCE;
            let permits = if round.renewal { &renewals } else { &advances };
            let initial = initial.map(|payload| {
                Arc::new(Initial {
                    payload,
                    _queued: queued.subscribe(),
                })
            });
            let round = Arc::new(round);
            // Supersede retries and probes, preserving first uploads and
            // accepting late signatures and hints for the original body.
            let (tick, ticks) = watch::channel(());
            active = Some((end, round.renewal, tick));
            for peer in &self.peers {
                if !round.renewal && round.signed.contains(&peer.id) {
                    continue;
                }
                tasks.spawn(peer.clone().attempt(
                    self.log.clone(),
                    round.clone(),
                    self.tls.clone(),
                    permits.clone(),
                    ticks.clone(),
                    initial.clone(),
                ));
            }
        }
    }
}

impl Peer {
    fn remember(&self, size: u64) {
        let mut hint = self.hint.lock().unwrap();
        *hint = (*hint).max(Some(size));
    }

    async fn attempt(
        self: Arc<Self>,
        log: Arc<Log>,
        round: Arc<Round>,
        tls: Option<TlsConnector>,
        permits: Arc<Semaphore>,
        mut ticks: watch::Receiver<()>,
        mut initial: Option<Arc<Initial>>,
    ) -> https::Result<()> {
        let session = self.endpoint.session(tls.as_ref());
        let end = round.body.tree_size();
        let advance = round.base < end;
        let mut probe = advance && round.recovered;
        let mut conflict = None;
        let mut backoff = Duration::from_secs(1);
        loop {
            let first = initial.take();
            let cancellable = first.is_none();
            // Keep the same waiter across ticks so it retains its position.
            let acquire = permits.acquire();
            tokio::pin!(acquire);
            let permit = loop {
                tokio::select! {
                    biased;
                    tick = ticks.changed(), if cancellable => {
                        if tick.is_err() {
                            return Ok(());
                        }
                        conflict = None;
                        backoff = Duration::from_secs(1);
                    }
                    permit = &mut acquire => break permit?,
                }
            };
            // A conflict overrides even a greater remembered size for this
            // retry only. A recovery probe never sends a proof.
            let old = conflict.or_else(|| *self.hint.lock().unwrap());
            let store = log.clone();
            let target = round.clone();
            let wire = spawn_blocking(move || {
                store.build_request(&target, old, probe, first.as_ref().map(|i| &i.payload))
            })
            .await??;
            let Some(wire) = wire else { return Ok(()) };
            if cancellable && ticks.has_changed().is_err() {
                return Ok(());
            }
            let request = Request::post("/cosign")
                .header(CONTENT_TYPE, BINARY)
                .body(wire)?;
            let response = timed!(
                "witness",
                session.request(request, |r| read(r.map(Body::new))).await
            );
            drop(permit);
            let immediate = conflict.is_none();
            conflict = None;
            let mut retry_after = None;
            let id = self.id;
            match response {
                Ok(Reply::Signature(bytes)) => {
                    let store = log.clone();
                    let target = round.clone();
                    if spawn_blocking(move || store.collect(&target.body, id, &bytes)).await?? {
                        self.remember(end);
                        if round.renewal && ticks.changed().await.is_ok() {
                            backoff = Duration::from_secs(1);
                            continue;
                        }
                        return Ok(());
                    }
                    eprintln!("invalid signature from witness {id}");
                }
                Ok(Reply::Conflict(size, delay)) => {
                    self.remember(size);
                    conflict = Some(size);
                    retry_after = delay;
                }
                Ok(Reply::Failure(status, delay)) => {
                    eprintln!("witness {id} failed to cosign ({status})");
                    retry_after = delay;
                }
                Err(error) => eprintln!("witness {id} unavailable: {error}"),
            }
            probe = advance && conflict.is_none();
            let delay = if immediate && conflict.is_some() {
                Duration::ZERO
            } else {
                let delay = backoff;
                backoff = (backoff * 2).min(CADENCE);
                delay
            };
            tokio::select! {
                tick = ticks.changed() => {
                    if tick.is_err() {
                        return Ok(());
                    }
                    conflict = None;
                    backoff = Duration::from_secs(1);
                }
                _ = sleep(delay.max(retry_after.unwrap_or_default())) => (),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Signature(Bytes),
    Conflict(u64, Option<Duration>),
    Failure(StatusCode, Option<Duration>),
}

// Discard diagnostics without reading. Bound both declared and received
// lengths, including the eight-byte exception for 409.
async fn read(response: Response<Body>) -> Reply {
    let (parts, body) = response.into_parts();
    let after = retry_after(&parts.headers, SystemTime::now());
    let failure = Reply::Failure(parts.status, after);
    let length = match parts.status {
        StatusCode::OK => CosignResponse::SIZE,
        StatusCode::CONFLICT => 8,
        _ => return failure,
    };
    if !binary(&parts.headers)
        || parts.headers.get_all(CONTENT_LENGTH).iter().any(|v| {
            let Ok(value) = v.to_str() else { return true };
            !value.bytes().all(|b| b.is_ascii_digit()) || value.parse::<usize>() != Ok(length)
        })
    {
        return failure;
    }
    let Ok(bytes) = to_bytes(body, length).await else {
        return failure;
    };
    if bytes.len() != length {
        return failure;
    }
    if parts.status == StatusCode::OK {
        Reply::Signature(bytes)
    } else {
        Reply::Conflict(u64::from_be_bytes(*bytes.first_chunk().unwrap()), after)
    }
}

fn retry_after(headers: &HeaderMap, now: SystemTime) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?;
    let delay = if value.bytes().all(|b| b.is_ascii_digit()) {
        Duration::from_secs(value.parse().ok()?)
    } else {
        httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or_default()
    };
    Some(delay.min(Duration::from_secs(86400)))
}

#[cfg(test)]
mod tests;
