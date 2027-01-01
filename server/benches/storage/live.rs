//! Paced open-loop submissions and a 3-of-4 publisher over loopback HTTP.
use super::{fixture::LOG, load::submit, stats};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body as Checkpoint, MAX_BATCH_BYTES, Signature},
};
use actual_trash_server::{
    https::Listener,
    storage::log::{Config, Limits, Log, Publisher, router},
    validating,
};
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::StatusCode,
    response::IntoResponse,
};
use std::{
    collections::BTreeMap,
    future::pending,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{sleep, sleep_until, timeout},
};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

// The fourth witness accepts genesis, misses advances during a short
// outage, then validates actual catch-up proofs. The other three are
// unmodified. Count only successful responses to requests with proofs.
fn intermittent(service: Router, outage: Duration, recovered: watch::Sender<bool>) -> Router {
    let first = Arc::new(OnceLock::new());
    Router::new().fallback(move |req: Request| {
        let service = service.clone();
        let first = first.clone();
        let recovered = recovered.clone();
        async move {
            let (parts, body) = req.into_parts();
            let wire = to_bytes(body, MAX_BATCH_BYTES).await.unwrap();
            let len = Checkpoint::framed_len(&wire[8..]).unwrap();
            let target = Checkpoint::parse(&wire[8..8 + len]).unwrap();
            if target.tree_size() != 0 && first.get_or_init(Instant::now).elapsed() < outage {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            let proof = wire[8 + len + size_of::<Signature>()] == 1;
            let response = service
                .oneshot(Request::from_parts(parts, Body::from(wire)))
                .await
                .unwrap();
            if proof && response.status().is_success() {
                recovered.send_replace(true);
            }
            response
        }
    })
}

pub fn run(raw: &[Vec<u8>], rate: usize, interval_ms: u64, delay_ms: u64) {
    assert!(rate > 0 && interval_ms > 0);
    let dir = tempfile::tempdir().unwrap();
    let keys = [78, 79, 80, 81].map(|seed| SigningKey87::from_seed(&[seed; 32]).unwrap());
    let config = Config {
        db: dir.path().join("log.db"),
        independent: dir.path().join("log.guard"),
        log: LOG.verifying_key().clone(),
        witnesses: keys.iter().map(|key| key.verifying_key().clone()).collect(),
        threshold: 3,
        faults: 1,
    };
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config.clone()).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let mut jobs = JoinSet::new();
        let mut peers = BTreeMap::new();
        let (recovered, mut catchup) = watch::channel(false);
        for (i, key) in keys.into_iter().enumerate() {
            let id = Identity::from(key.verifying_key());
            let state = validating::Config {
                log: config.log.clone(),
                witnesses: config.witnesses.clone(),
                threshold: config.threshold,
                faults: config.faults,
                primary: dir.path().join(format!("validator-{i}")),
                independent: dir.path().join(format!("validator-{i}.guard")),
            };
            state.initialize(key.verifying_key()).unwrap();
            let mut app = validating::Service::open(key, vec![state])
                .unwrap()
                .router();
            if i == 3 && delay_ms > 0 {
                app = intermittent(app, Duration::from_millis(delay_ms), recovered.clone());
            }
            let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), None)
                .await
                .unwrap();
            peers.insert(
                id,
                format!("http://{}", listener.local_addr().unwrap())
                    .parse()
                    .unwrap(),
            );
            jobs.spawn(async move { listener.serve(app, pending()).await.unwrap() });
        }
        let key = SigningKey87::from_seed(&[77; 32]).unwrap();
        let publisher = Publisher::new(log.clone(), key, peers, None).unwrap();
        jobs.spawn(publisher.run(Duration::from_millis(interval_ms)));
        timeout(Duration::from_secs(30), async {
            while log.snapshot().unwrap().is_none() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("genesis publication");
        let mut progress = log.published();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        jobs.spawn(async move {
            while progress.changed().await.is_ok() {
                let end = *progress.borrow_and_update();
                tx.send((end, Instant::now())).unwrap();
            }
        });

        let app = router(log.clone(), None, Limits::default());
        let mut submits = JoinSet::new();
        let mut replies = Vec::with_capacity(raw.len());
        let start = Instant::now();
        for (i, bytes) in raw.iter().enumerate() {
            let due = start + Duration::from_secs_f64(i as f64 / rate as f64);
            if due > Instant::now() {
                sleep_until(due.into()).await;
            }
            while let Some(result) = submits.try_join_next() {
                replies.push(result.unwrap());
            }
            assert!(submits.len() < 2048, "submission generator overloaded");
            let app = app.clone();
            let bytes = Bytes::copy_from_slice(bytes);
            submits.spawn(async move {
                let status = submit(&app, bytes).await;
                (i, due, Instant::now(), status)
            });
        }
        replies.extend(submits.join_all().await);
        let busy = replies
            .iter()
            .filter(|r| r.3 == StatusCode::SERVICE_UNAVAILABLE)
            .count();
        replies.retain(|r| r.3 == StatusCode::OK);
        assert_eq!(raw.len(), busy + replies.len());
        report(&log, raw, rate, start, &mut rx, &replies).await;
        if delay_ms > 0 {
            let caught_up = matches!(
                timeout(Duration::from_secs(2), catchup.wait_for(|done| *done)).await,
                Ok(Ok(_))
            );
            println!("outage_ms={delay_ms} proof_accepted={caught_up}");
        }
        jobs.shutdown().await;
    });
}

async fn report(
    log: &Log,
    raw: &[Vec<u8>],
    rate: usize,
    start: Instant,
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<(u64, Instant)>,
    replies: &[(usize, Instant, Instant, StatusCode)],
) {
    let size = replies.len();
    let last = replies.iter().map(|r| r.2).max().expect("no admissions");
    let mut rounds = Vec::new();
    loop {
        let (end, at) = timeout(Duration::from_secs(180), rx.recv())
            .await
            .expect("publication stalled")
            .unwrap();
        rounds.push((end, at));
        if end == size as u64 {
            break;
        }
        assert!(end < size as u64);
    }
    let cert = rounds.last().unwrap().1;
    let backlog = |at| {
        let acknowledged = replies.iter().filter(|r| r.2 <= at).count();
        let published = rounds
            .iter()
            .rev()
            .find(|r| r.1 <= at)
            .map_or(0, |r| r.0 as usize);
        acknowledged.saturating_sub(published)
    };
    let elapsed = (last - start).as_secs_f64();
    println!(
        "live target_per_s={rate} offered={} admitted={size} rejected_503={} rounds={} admission_s={elapsed:.4} admitted_per_s={:.2} certified_per_s={:.2} backlog_mid={} backlog_at_ack={} drain_s={:.4}",
        raw.len(),
        raw.len() - size,
        rounds.len(),
        size as f64 / elapsed,
        size as f64 / (cert - start).as_secs_f64(),
        backlog(start + (last - start) / 2),
        backlog(last),
        cert.saturating_duration_since(last).as_secs_f64()
    );
    let snapshot = log.snapshot().unwrap().unwrap();
    assert_eq!(snapshot.body().tree_size(), size as u64);
    let mut ack = Vec::new();
    let mut inclusion = Vec::new();
    let mut lag = Vec::new();
    let mut revoke = Vec::new();
    let mut revoke_ack = Vec::new();
    for &(i, due, done, _) in replies {
        let pos = snapshot.find(&raw[i]).unwrap().unwrap();
        let round = rounds.partition_point(|(end, _)| *end <= pos);
        let at = rounds[round].1;
        ack.push(done - due);
        inclusion.push(at - due);
        lag.push(at.saturating_duration_since(done));
        if Event::parse(&raw[i]).unwrap().is_revoke() {
            revoke.push(at - due);
            revoke_ack.push(done - due);
        }
    }
    stats("live_scheduled_ack", &mut ack);
    stats("live_scheduled_inclusion", &mut inclusion);
    stats("live_ack_inclusion", &mut lag);
    if !revoke.is_empty() {
        stats("live_revoke_scheduled_ack", &mut revoke_ack);
        stats("live_revoke_scheduled_inclusion", &mut revoke);
    }
}
