//! Retry the same durable round until quorum, even across process restarts.
use crate::{
    Error, LogService, LogStore,
    https::{self, Endpoint},
};
use actual_trash_https::{BINARY, binary};
use actual_trash_keys::{
    Identity,
    checkpoint::{CosignResponse, WITNESS_RENEWAL},
    log,
};
use axum::{
    body::{Body, Bytes, to_bytes},
    http::{
        HeaderMap, Request, Response, StatusCode,
        header::{CONTENT_TYPE, RETRY_AFTER},
    },
};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{
    task::{JoinSet, spawn_blocking},
    time::{Instant, sleep_until},
};
use tokio_rustls::TlsConnector;

#[derive(Debug, PartialEq, Eq)]
pub enum WitnessReply<'a> {
    Signature(CosignResponse<'a>),
    Stale([u8; 8]),
}

impl<'a> WitnessReply<'a> {
    /// Only these two status, media type and length combinations carry
    /// protocol data. Verify the response against the requested checkpoint.
    pub fn parse(status: StatusCode, headers: &HeaderMap, body: &'a [u8]) -> Option<Self> {
        if !binary(headers) {
            return None;
        }
        match status {
            StatusCode::OK => Some(Self::Signature(CosignResponse::parse(body).ok()?)),
            StatusCode::CONFLICT => Some(Self::Stale(body.try_into().ok()?)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NoGrowth,
    Pending,
    /// Retry renewal with backoff while continuing to check for growth.
    RenewalPending,
    Published,
}

pub struct Publisher {
    log: Arc<LogService>,
    tls: Option<TlsConnector>,
    next_attempt: BTreeMap<Identity, Instant>,
    renewal_due: Instant,
}

impl LogService {
    // No journal mutex is held across a network round trip.
    async fn update<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut LogStore<'_>) -> crate::Result<T> + Send + 'static,
    ) -> crate::Result<T> {
        let log = self.clone();
        spawn_blocking(move || f(&mut log.connect()?))
            .await
            .map_err(std::io::Error::other)?
    }
}

impl Publisher {
    pub fn new(log: Arc<LogService>, tls: Option<TlsConnector>) -> https::Result<Self> {
        if tls.is_none() && log.peers.values().any(|(_, peer)| peer.is_https()) {
            return Err("missing witness trust anchors".into());
        }
        if log.peers.values().any(|(_, peer)| !peer.is_https()) {
            eprintln!("warning: development HTTP trusts the network to reach witnesses");
        }
        log.connect()?;
        Ok(Self {
            log,
            tls,
            next_attempt: BTreeMap::new(),
            renewal_due: Instant::now(),
        })
    }

    /// One publication attempt, with one immediate proof retry per witness.
    pub async fn step(&mut self) -> https::Result<Outcome> {
        self.step_with_interval(Duration::from_secs(WITNESS_RENEWAL))
            .await
    }

    async fn step_with_interval(&mut self, interval: Duration) -> https::Result<Outcome> {
        let signer = self.log.clone();
        let start = Instant::now();
        let renew = start >= self.renewal_due;
        let round = match self
            .log
            .update(move |store| {
                store.start_or_resume(renew, |msg, ctx| signer.key.sign(msg, ctx).ok())
            })
            .await
        {
            Ok(Some(round)) => round,
            Ok(None) => return Ok(Outcome::Published),
            Err(Error::Log(log::Error::NoGrowth)) => return Ok(Outcome::NoGrowth),
            Err(e) => return Err(e.into()),
        };
        let next_renewal = start + Duration::from_secs(WITNESS_RENEWAL);
        let mut replies = 0;
        let mut published = round.renewal;
        let mut deadline = start + interval;
        let tls = &self.tls;
        let mut requests = JoinSet::new();
        let mut ids = round.witnesses.into_iter();
        let initial = Bytes::from(round.request);
        loop {
            while requests.len() < 8 {
                let Some(id) = ids.next() else { break };
                if self
                    .next_attempt
                    .get(&id)
                    .is_some_and(|t| *t > Instant::now())
                {
                    continue;
                }
                let log = self.log.clone();
                let tls = tls.clone();
                let wire = initial.clone();
                requests.spawn(async move {
                    let reply =
                        cosign(&log, id, &log.peers[&id].1, tls.as_ref(), wire, round.size).await;
                    (id, reply)
                });
            }
            // A slow renewal may span several growth checks on an idle log.
            // Prefer the check even when there is a backlog of ready replies.
            let next = tokio::select! {
                biased;
                _ = sleep_until(deadline), if published => {
                    if deadline >= next_renewal {
                        break;
                    }
                    let size = self.log.update(|store| Ok(store.frontier()?.size())).await?;
                    if size != round.size {
                        break;
                    }
                    deadline = (Instant::now() + interval).min(next_renewal);
                    continue;
                }
                reply = requests.join_next() => reply,
            };
            let Some(reply) = next else {
                break;
            };
            let (id, result) = reply?;
            match result {
                Ok(Attempt::Signature(sig)) => {
                    // Serialize compare-and-swap commits while requests run concurrently.
                    match self
                        .log
                        .update(move |store| {
                            if published {
                                store.renew(id, &sig)?;
                                Ok(true)
                            } else {
                                store.accept(id, &sig)
                            }
                        })
                        .await
                    {
                        Ok(visible) => {
                            // Commit at quorum. Keep useful later replies in memory
                            // even when an expired signature helped reach quorum.
                            published = visible;
                            replies += 1;
                        }
                        Err(Error::Log(log::Error::Checkpoint(e))) => {
                            eprintln!("invalid witness reply from {id}: {e}");
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Ok(Attempt::Later(delay)) => {
                    self.next_attempt.insert(id, Instant::now() + delay);
                }
                Err(e) => eprintln!("witness {id} unavailable: {e}"),
            }
        }
        Ok(if !published {
            Outcome::Pending
        } else if round.renewal && replies < self.log.threshold {
            Outcome::RenewalPending
        } else {
            // A resumed advance may rely on old durable replies. If fewer
            // than k witnesses answered this round, refresh them immediately.
            self.renewal_due = if replies < self.log.threshold {
                Instant::now()
            } else {
                next_renewal
            };
            Outcome::Published
        })
    }

    /// Publish immediately on startup. Back off incomplete rounds separately
    /// from the normal cadence. Stop the server on uncertain journal writes.
    pub async fn run(mut self, interval: Duration) {
        let log = self.log.clone();
        tokio::select! {
            _ = log.failed() => eprintln!("journal stopped, shutting down"),
            _ = self.publish_loop(interval) => (),
        }
    }

    async fn publish_loop(&mut self, interval: Duration) {
        let mut failures = 0;
        let cadence = Duration::from_secs(WITNESS_RENEWAL);
        let interval = interval.min(cadence);
        loop {
            let start = Instant::now();
            let outcome = self.step_with_interval(interval).await.unwrap_or_else(|e| {
                eprintln!("publication failed: {e}");
                Outcome::Pending
            });
            let delay = next_delay(outcome, &mut failures, interval);
            let retry = (Instant::now() + delay).min(start + cadence);
            if outcome == Outcome::Pending {
                sleep_until(retry).await;
                continue;
            }
            if outcome == Outcome::RenewalPending {
                self.renewal_due = retry;
            }
            let mut next = start + interval;
            if self.renewal_due > start {
                next = next.min(self.renewal_due);
            }
            sleep_until(next).await;
        }
    }
}

fn next_delay(outcome: Outcome, failures: &mut usize, interval: Duration) -> Duration {
    const RETRIES: [u64; 7] = [1, 2, 4, 8, 16, 32, 60];
    match outcome {
        Outcome::NoGrowth => return interval,
        Outcome::Published => {
            *failures = 0;
            return interval;
        }
        Outcome::Pending | Outcome::RenewalPending => (),
    }
    let delay = RETRIES[*failures];
    *failures = (*failures + 1).min(RETRIES.len() - 1);
    Duration::from_secs(delay)
}

enum Attempt {
    Signature(Bytes),
    Later(Duration),
}

// Only the binary signature and stale-size response carry protocol data.
async fn read_cosign(response: Response<Body>) -> https::Result<Response<Bytes>> {
    let (parts, body) = response.into_parts();
    let data = match (parts.status, binary(&parts.headers)) {
        (StatusCode::OK, true) => to_bytes(body, CosignResponse::SIZE).await?,
        // A malformed 409 is just a diagnostic. Keep its retry headers.
        (StatusCode::CONFLICT, true) => to_bytes(body, 8).await.unwrap_or_default(),
        _ => Bytes::new(),
    };
    Ok(Response::from_parts(parts, data))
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

async fn cosign(
    log: &Arc<LogService>,
    id: Identity,
    peer: &Endpoint,
    tls: Option<&TlsConnector>,
    mut wire: Bytes,
    target: u64,
) -> https::Result<Attempt> {
    let session = peer.session(tls);
    let mut retried = false;
    loop {
        let request = Request::post("/cosign")
            .header(CONTENT_TYPE, BINARY)
            .body(wire)?;
        let response = session
            .request(request, |r| read_cosign(r.map(Body::new)))
            .await??;
        match WitnessReply::parse(response.status(), response.headers(), response.body()) {
            Some(WitnessReply::Signature(_)) => {
                return Ok(Attempt::Signature(response.into_body()));
            }
            Some(WitnessReply::Stale(size)) if !retried => {
                retried = true;
                wire = log
                    .update(move |store| store.retry_cosign(id, target, size))
                    .await?
                    .into();
            }
            _ => {
                if let Some(delay) = retry_after(response.headers(), SystemTime::now()) {
                    return Ok(Attempt::Later(delay));
                }
                return Err(format!("unexpected cosign response ({})", response.status()).into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use verified_garbage::mldsa87::SigningKey87;

    // Fail a read if the application polls a broken diagnostic stream.
    struct Interrupted;

    impl hyper::body::Body for Interrupted {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            panic!("polled diagnostic body")
        }
    }

    #[tokio::test]
    async fn retry_scheduling_ignores_diagnostics() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let hour = Duration::from_secs(3600);
        for header in ["3600".to_owned(), httpdate::fmt_http_date(now + hour)] {
            for code in [429, 503] {
                for body in [
                    Body::empty(),
                    Body::from(vec![1; 8000]),
                    Body::new(Interrupted),
                ] {
                    let reply = Response::builder()
                        .status(code)
                        .header(CONTENT_TYPE, BINARY)
                        .header(RETRY_AFTER, &header)
                        .body(body)
                        .unwrap();
                    let reply = read_cosign(reply).await.unwrap();
                    assert_eq!(reply.status(), code);
                    assert_eq!(retry_after(reply.headers(), now), Some(hour));
                    assert!(reply.body().is_empty());
                }
            }
        }
    }

    #[test]
    fn retries_are_bounded_and_invalid_dates_ignored() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for (value, expected) in [
            ("172800", Some(86400)),
            ("Sun, 06 Nov 1994 08:49:37 GMT", Some(0)),
            ("not a date", None),
            ("+5", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(RETRY_AFTER, value.parse().unwrap());
            assert_eq!(
                retry_after(&headers, now),
                expected.map(Duration::from_secs)
            );
        }
    }

    #[tokio::test]
    async fn only_exact_binary_cosign_replies_are_protocol_data() {
        for (code, size) in [(200, CosignResponse::SIZE), (409, 8)] {
            for length in [size - 1, size, size + 1] {
                let reply = Response::builder()
                    .status(code)
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(vec![1; length]))
                    .unwrap();
                let r = read_cosign(reply).await;
                if code == 200 && length > size {
                    assert!(r.is_err());
                    continue;
                }
                let r = r.unwrap();
                assert_eq!(
                    WitnessReply::parse(r.status(), r.headers(), r.body()).is_some(),
                    length == size
                );
            }
        }
        let r = Response::builder()
            .status(409)
            .body(Body::new(Interrupted))
            .unwrap();
        assert!(read_cosign(r).await.unwrap().body().is_empty());
    }

    #[tokio::test]
    async fn zero_threshold_publishes_once_without_peers() {
        let dir = tempfile::tempdir().unwrap();
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let log = Arc::new(LogService::new(dir.path().join("log"), key, vec![], 0, 0).unwrap());
        log.initialize().unwrap();
        let mut publisher = Publisher::new(log, None).unwrap();
        assert_eq!(publisher.step().await.unwrap(), Outcome::Published);
        assert_eq!(publisher.step().await.unwrap(), Outcome::NoGrowth);
    }

    #[tokio::test]
    async fn uncertain_append_stops_publication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let log = Arc::new(LogService::new(path.clone(), key, vec![], 0, 0).unwrap());
        log.initialize().unwrap();
        let publisher = Publisher::new(log.clone(), None).unwrap();
        // An unexpected length makes the first checkpoint append fail.
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_len(file.metadata().unwrap().len() + 1).unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            publisher.run(Duration::from_secs(60)),
        )
        .await
        .unwrap();
        assert!(matches!(
            log.connect().unwrap().frontier(),
            Err(Error::JournalStopped)
        ));
    }

    proptest! {
        #[test]
        fn backoff_caps_and_resets(interval in 1..=86400u64, rounds in prop::collection::vec(0..=20u8, 1..32)) {
            let interval = Duration::from_secs(interval);
            let mut failures = 0;
            for n in rounds {
                for i in 0..n {
                    let pending = if n % 2 == 0 { Outcome::Pending } else { Outcome::RenewalPending };
                    prop_assert_eq!(next_delay(pending, &mut failures, interval),
                        Duration::from_secs((1 << i).min(60)));
                    prop_assert_eq!(next_delay(Outcome::NoGrowth, &mut failures, interval), interval);
                }
                prop_assert_eq!(next_delay(Outcome::Published, &mut failures, interval), interval);
            }
        }
    }
}
