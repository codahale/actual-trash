//! Exercise the actual submission handler, including verification and overload,
//! while a local witness certifies prefixes. No socket or TLS costs.
use actual_trash_https::BINARY;
use actual_trash_keys::Event;
use actual_trash_server::storage::log::{Config, Limits, Log, router_with_grouping};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, StatusCode, header::CONTENT_TYPE},
};
use std::{
    num::NonZeroU32,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use tokio::task::JoinSet;
use tower::ServiceExt;

pub(super) async fn submit(app: &Router, raw: Bytes) -> StatusCode {
    let request = Request::post("/submit/event")
        .header(CONTENT_TYPE, BINARY)
        .body(Body::from(raw))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

pub fn run(config: &Config, raw: &[Vec<u8>], concurrency: usize, gap_us: u64, drain: bool) {
    assert!(concurrency > 0);
    let is_revoke = |bytes: &[u8]| Event::parse(bytes).unwrap().is_revoke();
    let publications = raw.iter().filter(|bytes| !is_revoke(bytes)).count();
    // Reserve one rotation to check that the accepted event budget is exact.
    let withheld = raw.iter().rposition(|bytes| !is_revoke(bytes)).unwrap();
    let limits = Limits {
        window_seconds: NonZeroU32::MAX,
        publications: NonZeroU32::new((publications - 1).try_into().unwrap()),
        revocations: NonZeroU32::new((raw.len() - publications).try_into().unwrap()),
        per_identity: NonZeroU32::new(2),
        per_ip: None,
    };
    let log = Arc::new(Log::open(config.clone()).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let cap =
            std::env::var("GROUP_CAP").map_or(Log::DEFAULT_GROUP_SIZE, |s| s.parse().unwrap());
        let delay = std::env::var("GROUP_US").map_or(Log::DEFAULT_GROUP_DELAY, |s| {
            Duration::from_micros(s.parse().unwrap())
        });
        let (app, stats) = router_with_grouping(log.clone(), None, limits, cap, delay).unwrap();
        let (stop, done) = mpsc::channel::<()>();
        let writer = log.clone();
        let directory = config.db.parent().unwrap().to_owned();
        let publisher = tokio::task::spawn_blocking(move || {
            let mut rounds = Vec::new();
            let mut space = crate::Space::default();
            if drain {
                done.recv().unwrap();
            } else {
                while let Err(mpsc::RecvTimeoutError::Timeout) =
                    done.recv_timeout(Duration::from_millis(50))
                {
                    let end = crate::publish(&writer);
                    if end > 0 {
                        rounds.push((end, Instant::now()));
                        space.sample(&directory);
                    }
                }
            }
            let drain_start = Instant::now();
            loop {
                let end = crate::publish(&writer);
                if end == 0 {
                    return (drain_start, rounds, space);
                }
                rounds.push((end, Instant::now()));
                space.sample(&directory);
            }
        });
        let requests = raw
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != withheld)
            .flat_map(|(i, bytes)| {
                let copies = 1 + usize::from(i.is_multiple_of(16));
                std::iter::repeat_n((i, Bytes::copy_from_slice(bytes)), copies)
            });
        let mut tasks = JoinSet::new();
        let mut completed = Vec::new();
        let start = Instant::now();
        for (i, bytes) in requests {
            if tasks.len() == concurrency {
                completed.push(tasks.join_next().await.unwrap().unwrap());
            }
            if gap_us != 0 {
                tokio::time::sleep(Duration::from_micros(gap_us)).await;
            }
            let app = app.clone();
            tasks.spawn(async move {
                let sent = Instant::now();
                let mut busy = 0u64;
                loop {
                    match submit(&app, bytes.clone()).await {
                        StatusCode::OK => return (i, sent, sent.elapsed(), busy),
                        StatusCode::SERVICE_UNAVAILABLE
                            if sent.elapsed() < Duration::from_secs(30) =>
                        {
                            busy += 1;
                            tokio::time::sleep(Duration::from_millis(2)).await;
                        }
                        status => panic!("submission {i} failed with {status}"),
                    }
                }
            });
        }
        completed.extend(tasks.join_all().await);
        let elapsed = start.elapsed().as_secs_f64();
        stop.send(()).unwrap();
        let (drain_start, rounds, space) = publisher.await.unwrap();
        println!("log peak_bytes={} peak_wal={}", space.bytes, space.wal);
        let (groups, entries, waiting) = stats.totals();
        println!(
            "cap={cap} delay_us={} groups={groups} mean_entries={:.2} mean_queue_ms={:.3}",
            delay.as_micros(),
            entries as f64 / groups as f64,
            waiting.as_secs_f64() * 1000.0 / entries as f64
        );
        let size = raw.len() - 1;
        let busy: u64 = completed.iter().map(|r| r.3).sum();
        println!(
            "http concurrency={concurrency} gap_us={gap_us} unique={size} retries_503={busy} \
             duplicates={} rounds={} elapsed_s={elapsed:.4} unique_per_s={:.2}",
            completed.len() - size,
            rounds.len(),
            size as f64 / elapsed
        );
        let last_ack = completed.iter().map(|r| r.1 + r.2).max().unwrap();
        let last_cert = rounds.last().unwrap().1;
        let published_at_ack = rounds.iter().rev().find(|r| r.1 <= last_ack).map_or(0, |r| r.0 as usize);
        let certified_s = (last_cert - start).as_secs_f64();
        println!(
            "publication certified_s={certified_s:.4} certified_per_s={:.2} backlog_at_ack={} tail_drain_s={:.4}",
            size as f64 / certified_s,
            size - published_at_ack,
            last_cert.saturating_duration_since(last_ack).as_secs_f64()
        );
        if drain {
            assert_eq!(published_at_ack, 0);
            let seconds = (last_cert - drain_start).as_secs_f64();
            println!("drain elapsed_s={seconds:.4} per_s={:.2}", size as f64 / seconds);
        }
        assert_eq!(
            submit(&app, raw[withheld].clone().into()).await,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(submit(&app, raw[0].clone().into()).await, StatusCode::OK);
        let snapshot = log.snapshot().unwrap().unwrap();
        assert_eq!(snapshot.body().tree_size(), size as u64);
        assert_eq!(snapshot.find(&raw[withheld]).unwrap(), None);
        let mut ack = vec![];
        let mut revoke = vec![];
        let mut inclusion = vec![];
        let mut lag = vec![];
        let mut revoke_inclusion = vec![];
        completed.sort_unstable_by_key(|r| (r.0, r.1));
        let mut prior = None;
        for (i, sent, latency, _) in completed {
            ack.push(latency);
            if prior == Some(i) {
                continue;
            }
            prior = Some(i);
            let pos = snapshot.find(&raw[i]).unwrap().unwrap();
            let round = rounds.partition_point(|(end, _)| *end <= pos);
            let at = rounds[round].1;
            inclusion.push(at.duration_since(sent));
            lag.push(at.saturating_duration_since(sent + latency));
            if is_revoke(&raw[i]) {
                revoke.push(latency);
                revoke_inclusion.push(at.duration_since(sent));
            }
        }
        crate::stats("http_ack", &mut ack);
        crate::stats("http_inclusion", &mut inclusion);
        crate::stats("http_ack_inclusion", &mut lag);
        if !revoke.is_empty() {
            crate::stats("http_revoke_ack", &mut revoke);
            crate::stats("http_revoke_inclusion", &mut revoke_inclusion);
        }
    });
}
