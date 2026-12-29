//! Retry the same durable round until quorum, even across process restarts.
use crate::{
    Error, LogService, LogStore,
    https::{self, Endpoint},
};
use actual_trash_https::{BINARY, binary};
use actual_trash_keys::{Identity, checkpoint::Signature, log};
use axum::{
    body::Bytes,
    http::{
        HeaderMap, Request, StatusCode,
        header::{CONTENT_TYPE, RETRY_AFTER},
    },
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{
    task::{JoinSet, spawn_blocking},
    time::{Instant, sleep},
};
use tokio_rustls::TlsConnector;

#[derive(Debug, PartialEq, Eq)]
pub enum WitnessReply<'a> {
    Signature(&'a Signature),
    Stale([u8; 8]),
}

impl<'a> WitnessReply<'a> {
    /// Only these two status, media type and length combinations carry
    /// protocol data. The pending checkpoint still has to verify the signature.
    pub fn parse(status: StatusCode, headers: &HeaderMap, body: &'a [u8]) -> Option<Self> {
        if !binary(headers) {
            return None;
        }
        match status {
            StatusCode::OK => Some(Self::Signature(body.try_into().ok()?)),
            StatusCode::CONFLICT => Some(Self::Stale(body.try_into().ok()?)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NoGrowth,
    Pending,
    Published,
}

pub struct Publisher {
    log: Arc<LogService>,
    tls: Option<TlsConnector>,
    next_attempt: BTreeMap<Identity, Instant>,
}

impl LogService {
    // Each operation reopens the durable snapshot. No transaction or database
    // handle is held across a network round trip.
    async fn update<T: Send + 'static>(
        self: &Arc<Self>,
        f: impl FnOnce(&mut LogStore<'_>) -> crate::Result<T> + Send + 'static,
    ) -> crate::Result<T> {
        let log = self.clone();
        spawn_blocking(move || f(&mut log.publication_store()?))
            .await
            .map_err(std::io::Error::other)?
    }
}

impl Publisher {
    pub fn new(log: Arc<LogService>, tls: Option<TlsConnector>) -> https::Result<Self> {
        if !log.peers.is_empty() && tls.is_none() {
            return Err("missing witness trust anchors".into());
        }
        Ok(Self {
            log,
            tls,
            next_attempt: BTreeMap::new(),
        })
    }

    /// One publication attempt, with one immediate proof retry per witness.
    pub async fn step(&mut self) -> https::Result<Outcome> {
        let signer = self.log.clone();
        let round = match self
            .log
            .update(move |store| store.start_or_resume(|msg, ctx| signer.key.sign(msg, ctx).ok()))
            .await
        {
            Ok(Some(round)) => round,
            Ok(None) => return Ok(Outcome::Published),
            Err(Error::Log(log::Error::NoGrowth)) => return Ok(Outcome::NoGrowth),
            Err(e) => return Err(e.into()),
        };
        let tls = self.tls.as_ref().ok_or("missing witness trust anchors")?;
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
                    let reply = cosign(&log, id, &log.peers[&id].1, &tls, wire).await;
                    (id, reply)
                });
            }
            let Some(reply) = requests.join_next().await else {
                break;
            };
            let (id, result) = reply?;
            match result {
                Ok(Attempt::Signature(sig)) => {
                    // Serialize compare-and-swap commits while requests run concurrently.
                    match self.log.update(move |store| store.accept(id, &sig)).await {
                        Ok(true) => return Ok(Outcome::Published),
                        Ok(false) => (),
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
        Ok(Outcome::Pending)
    }

    /// Publish immediately on startup. Back off incomplete rounds separately
    /// from the normal cadence, and retry after transient storage failures.
    pub async fn run(mut self, interval: Duration) {
        let mut failures = 0;
        loop {
            let outcome = self.step().await.unwrap_or_else(|e| {
                eprintln!("publication failed: {e}");
                Outcome::Pending
            });
            sleep(next_delay(outcome, &mut failures, interval)).await;
        }
    }
}

fn next_delay(outcome: Outcome, failures: &mut usize, interval: Duration) -> Duration {
    const RETRIES: [u64; 7] = [1, 2, 4, 8, 16, 32, 60];
    if outcome != Outcome::Pending {
        *failures = 0;
        return interval;
    }
    let delay = RETRIES[*failures];
    *failures = (*failures + 1).min(RETRIES.len() - 1);
    Duration::from_secs(delay)
}

enum Attempt {
    Signature(Bytes),
    Later(Duration),
}

async fn cosign(
    log: &Arc<LogService>,
    id: Identity,
    peer: &Endpoint,
    tls: &TlsConnector,
    mut wire: Bytes,
) -> https::Result<Attempt> {
    let mut retried = false;
    loop {
        let request = Request::post("/cosign")
            .header(CONTENT_TYPE, BINARY)
            .body(wire)?;
        let response = peer.exchange(tls, request, 4627).await?;
        match WitnessReply::parse(response.status(), response.headers(), response.body()) {
            Some(WitnessReply::Signature(_)) => {
                return Ok(Attempt::Signature(response.into_body()));
            }
            Some(WitnessReply::Stale(size)) if !retried => {
                retried = true;
                wire = log
                    .update(move |store| store.request(id, Some(&size)))
                    .await?
                    .into();
            }
            _ => {
                if let Some(seconds) = response
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|s| s.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    return Ok(Attempt::Later(Duration::from_secs(seconds.min(86400))));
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

    proptest! {
        #[test]
        fn backoff_caps_and_resets(interval in 1..=86400u64, rounds in prop::collection::vec(0..=20u8, 1..32)) {
            let interval = Duration::from_secs(interval);
            let mut failures = 0;
            for n in rounds {
                for i in 0..n {
                    prop_assert_eq!(next_delay(Outcome::Pending, &mut failures, interval),
                        Duration::from_secs((1 << i).min(60)));
                }
                let done = if n % 2 == 0 { Outcome::NoGrowth } else { Outcome::Published };
                prop_assert_eq!(next_delay(done, &mut failures, interval), interval);
            }
        }
    }
}
