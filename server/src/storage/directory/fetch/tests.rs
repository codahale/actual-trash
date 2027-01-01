use super::*;
use crate::{
    https::{self, Endpoint},
    storage::tests::{certificate, pins, publication, replay},
};
use actual_trash_https::BINARY;
use actual_trash_keys::SigningRequest;
use axum::{
    Router,
    http::{
        Method,
        header::{CONTENT_ENCODING, CONTENT_TYPE, ETAG, LAST_MODIFIED, LOCATION},
    },
};
use std::{future::pending, sync::LazyLock, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use verified_garbage::mldsa87::SigningKey87;

// Repeating a signed revocation leaves the directory unchanged. Use a single
// stored event even in the 10,260-event example.
static EVENT: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let key = SigningKey87::from_seed(&[64; 32]).unwrap();
    let request = SigningRequest::revoke(key.verifying_key());
    let sig = key.sign(request.message(), request.context()).unwrap();
    request.finish(&sig).unwrap()
});

fn frontier(n: u64) -> Frontier {
    let hash = leaf_hash(&EVENT);
    let mut f = Frontier::default();
    for _ in 0..n {
        f.append(hash).unwrap();
    }
    f
}

fn target(size: u64) -> Body {
    let (_, one) = replay(&[&EVENT]);
    Body::from_parts(
        one.log_id(),
        size,
        frontier(size).root(),
        one.directory_root(),
        one.population().clone(),
    )
    .unwrap()
}

// Authenticate the exact candidate bytes even if the event is invalid.
fn single(event: &[u8]) -> Body {
    let one = target(1);
    Body::from_parts(
        one.log_id(),
        1,
        leaf_hash(event),
        one.directory_root(),
        one.population().clone(),
    )
    .unwrap()
}

fn roots(start: u64, end: u64) -> Vec<Hash> {
    cover(start, end)
        .unwrap()
        .map(|(_, height)| frontier(1u64 << height).root())
        .collect()
}

fn interval(start: u64, end: u64) -> Vec<u8> {
    let next = event_end(start, end).unwrap();
    let mut bytes = EVENT.repeat((next - start) as usize);
    bytes.extend_from_slice(roots(next, end).as_flattened());
    bytes
}

fn ok(bytes: impl Into<HttpBody>) -> Response<HttpBody> {
    Response::builder()
        .header(CONTENT_TYPE, BINARY)
        .header(ETAG, "\"opaque\"")
        .header(LAST_MODIFIED, "Sat, 01 Jan 2000 00:00:00 GMT")
        .body(bytes.into())
        .unwrap()
}

struct Origin {
    endpoint: Endpoint,
    requests: mpsc::UnboundedReceiver<(Request<HttpBody>, oneshot::Sender<Response<HttpBody>>)>,
    _jobs: JoinSet<()>,
}

impl Origin {
    async fn new() -> Self {
        let listener = https::Listener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let endpoint = format!("http://{}/origin", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        let router = Router::new().fallback(move |req: Request<HttpBody>| {
            let tx = tx.clone();
            async move {
                let (sender, reply) = oneshot::channel();
                tx.send((req, sender)).unwrap();
                reply.await.unwrap()
            }
        });
        let mut jobs = JoinSet::new();
        jobs.spawn(async move { listener.serve(router, pending()).await.unwrap() });
        Self {
            endpoint,
            requests,
            _jobs: jobs,
        }
    }

    async fn exchange<T>(
        &mut self,
        path: &str,
        revalidate: bool,
        response: Response<HttpBody>,
        request: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        timeout(Duration::from_secs(6), async {
            let (result, ()) = tokio::join!(request, async {
                let (req, reply) = self.requests.recv().await.unwrap();
                assert_eq!(req.method(), Method::GET);
                assert_eq!(
                    req.uri().path_and_query().unwrap().as_str(),
                    format!("/origin{path}")
                );
                assert_eq!(req.headers()[ACCEPT_ENCODING], "identity");
                for name in [
                    "range",
                    "if-range",
                    "if-none-match",
                    "if-match",
                    "if-modified-since",
                    "if-unmodified-since",
                ] {
                    assert!(!req.headers().contains_key(name));
                }
                assert_eq!(
                    req.headers()
                        .get(CACHE_CONTROL)
                        .map(|v| v.to_str().unwrap()),
                    revalidate.then_some("no-cache")
                );
                reply.send(response).unwrap();
            });
            result
        })
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn complete_reads_and_exact_lengths() {
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    let body = certificate(&target(1), 1);
    for code in [206, 304, 307, 404, 503] {
        let mut response = ok(body.clone());
        *response.status_mut() = StatusCode::from_u16(code).unwrap();
        response
            .headers_mut()
            .insert(LOCATION, "/other".parse().unwrap());
        assert!(
            origin
                .exchange(
                    "/checkpoint",
                    false,
                    response,
                    checkpoint(&session, body.len())
                )
                .await
                .is_err()
        );
    }
    assert_eq!(
        origin
            .exchange(
                "/checkpoint",
                false,
                ok(body.clone()),
                checkpoint(&session, pins().max_certificate_len())
            )
            .await
            .unwrap(),
        body
    );
    for length in ["0", "2", "4", "5", "-3", "+3", "x", "18446744073709551616"] {
        let mut response = ok("abc");
        response
            .headers_mut()
            .insert(CONTENT_LENGTH, length.parse().unwrap());
        assert!(read(response, 4).await.is_err(), "{length}");
    }
    for (name, value) in [
        (CONTENT_ENCODING, "gzip"),
        (CONTENT_TYPE, "text/plain"),
        (CONTENT_RANGE, "bytes 0-2/3"),
    ] {
        let mut response = ok("abc");
        response.headers_mut().insert(name, value.parse().unwrap());
        assert!(read(response, 3).await.is_err());
    }
    assert!(read(ok("abcd"), 3).await.is_err());
    let mut response = ok("abc");
    response
        .headers_mut()
        .append(CONTENT_LENGTH, "3".parse().unwrap());
    response
        .headers_mut()
        .append(CONTENT_LENGTH, "3".parse().unwrap());
    assert!(read(response, 3).await.is_err());
    let interrupted = HttpBody::new(http_body_util::Limited::new(HttpBody::from("abcd"), 2));
    assert!(read(ok(interrupted), 4).await.is_err());
    let mut response = ok("abc");
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, "3".parse().unwrap());
    assert_eq!(read(response, 3).await.unwrap(), "abc");
}

#[tokio::test]
async fn covered_intervals_and_lost_or_damaged_cache() {
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    let target = target(1024);
    let mut f = Frontier::default();
    let mut cached = Vec::new();
    for (start, end) in [(0, 1024), (256, 512), (512, 1024), (768, 1024)] {
        assert_eq!(f, frontier(start));
        let batch = origin
            .exchange(
                &format!("/events/{start}/{end}"),
                false,
                ok(interval(start, end)),
                events(&session, &f, &target, &cached, false),
            )
            .await
            .unwrap();
        assert_eq!(batch.raw.len(), 256);
        let next = start + 256;
        assert_eq!(batch.remaining, roots(next, 1024));
        if !cached.is_empty() {
            cached[0][0] ^= 1;
            for missing in [&[][..], cached.as_slice()] {
                let again = origin
                    .exchange(
                        &format!("/events/{start}/1024"),
                        false,
                        ok(interval(start, 1024)),
                        events(&session, &f, &target, missing, false),
                    )
                    .await
                    .unwrap();
                assert_eq!(again.raw, batch.raw);
                assert_eq!(again.remaining, batch.remaining);
            }
        }
        for event in batch.raw {
            assert_eq!(&event[..], EVENT.as_slice());
            f.append(leaf_hash(&event)).unwrap();
        }
        cached = batch.remaining;
        assert_eq!(
            f.extend(&f.root(), 1024, target.log_root(), &cached)
                .unwrap(),
            frontier(1024)
        );
    }
    assert!(cached.is_empty());
    assert_eq!(f, frontier(1024));
}

#[tokio::test]
async fn maximum_interval_and_final_event() {
    use actual_trash_keys::{
        DecapsulationKey1024, Identity,
        directory::{Population, Summary},
        tlog::Error,
    };
    const LIMIT: usize = 2_275_968;
    const PATH: &str = "/events/0/18446744073709551615";
    let key = DecapsulationKey1024::from_seed(&[91; 64]).unwrap();
    let mut bytes = Vec::with_capacity(LIMIT + 1);
    let mut prior = Frontier::default();
    for i in 0..256 {
        let event = publication(i, Some(&key));
        assert_eq!(event.len(), 8861);
        prior.append(leaf_hash(&event)).unwrap();
        bytes.extend(event);
    }
    // Cover [256, 2^63) left to right, then [2^63, 2^64 - 1).
    // Make the final height-zero root an event we can fetch separately.
    let mut proof = Vec::new();
    for height in (8..=62).chain((1..=62).rev()) {
        let root = [proof.len() as u8; 64];
        prior.append_subtree(height, root).unwrap();
        proof.push(root);
    }
    assert_eq!(prior.size(), u64::MAX - 1);
    let mut full = prior.clone();
    let last_leaf = leaf_hash(&EVENT);
    proof.push(last_leaf);
    full.append(last_leaf).unwrap();
    assert_eq!(proof.len(), 118);
    assert_eq!(full.size(), u64::MAX);
    let target = Body::from_parts(
        Identity::from(pins().log()),
        u64::MAX,
        full.root(),
        Summary {
            modified: u64::MAX,
            pair: [u64::MAX - 1, u64::MAX - 2],
            digest: [9; 64],
        },
        Population::new(257, u64::MAX).unwrap(),
    )
    .unwrap();
    let offset = bytes.len();
    bytes.extend_from_slice(proof.as_flattened());
    assert_eq!(bytes.len(), LIMIT);
    bytes.push(0);
    let bytes = Bytes::from(bytes);
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    let empty = Frontier::default();
    let fetch = || events(&session, &empty, &target, &[], false);
    for declared in [false, true] {
        let response = |len: usize| {
            // Hide the size hint so the transport won't infer Content-Length.
            let stream = HttpBody::from(bytes.slice(..len)).into_data_stream();
            let mut response = ok(HttpBody::from_stream(stream));
            if declared {
                response.headers_mut().insert(CONTENT_LENGTH, len.into());
            }
            response
        };
        let batch = origin
            .exchange(PATH, false, response(LIMIT), fetch())
            .await
            .unwrap();
        assert_eq!(batch.raw.len(), 256);
        for (event, expected) in batch.raw.iter().zip(bytes[..offset].as_chunks::<8861>().0) {
            assert_eq!(event.as_ref(), expected);
        }
        assert_eq!(batch.remaining, proof);
        let error = origin
            .exchange(PATH, false, response(LIMIT + 1), fetch())
            .await
            .err()
            .unwrap();
        if declared {
            assert_eq!(error.to_string(), "oversized log response");
        } else {
            assert!(
                error
                    .source()
                    .unwrap()
                    .is::<http_body_util::LengthLimitError>()
            );
        }
    }
    let mut reordered = bytes[..LIMIT].to_vec();
    reordered[offset..].as_chunks_mut::<64>().0.swap(0, 1);
    let error = origin
        .exchange(PATH, false, ok(reordered), fetch())
        .await
        .err()
        .unwrap();
    assert_eq!(error.downcast_ref::<Error>(), Some(&Error::InvalidProof));

    let last = origin
        .exchange(
            "/events/18446744073709551614/18446744073709551615",
            false,
            ok(EVENT.clone()),
            events(&session, &prior, &target, &[], false),
        )
        .await
        .unwrap();
    assert!(last.remaining.is_empty());
    assert_eq!(last.raw.len(), 1);
    prior.append(leaf_hash(&last.raw[0])).unwrap();
    assert_eq!(prior, full);
    assert_eq!(prior.append([0; 64]), Err(Error::TreeFull));
    assert_eq!(prior, full);
}

#[tokio::test]
async fn nonaligned_start_and_short_final_interval() {
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    for (start, end, count, proof) in [
        (255, 257, 2, 0),
        (255, 511, 256, 0),
        (255, 513, 1, 2),
        (10_000, 10_260, 240, 2),
        (10_240, 10_260, 20, 0),
    ] {
        let batch = origin
            .exchange(
                &format!("/events/{start}/{end}"),
                false,
                ok(interval(start, end)),
                events(&session, &frontier(start), &target(end), &[], false),
            )
            .await
            .unwrap();
        assert_eq!(batch.raw.len(), count);
        assert_eq!(batch.remaining.len(), proof);
    }
}

#[tokio::test]
async fn revalidation_preserves_cursor_and_checks_all_authenticated_bytes() {
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    let f = frontier(512);
    let target = target(1024);
    let cached = roots(512, 1024);
    let path = "/events/512/1024";
    for (i, fault) in ["tag", "event", "proof", "short", "extra", "oversize", "ok"]
        .into_iter()
        .enumerate()
    {
        let mut bytes = interval(512, 1024);
        match fault {
            "tag" => bytes[0] = 0xff,
            "event" => bytes[EVENT.len() - 1] ^= 1,
            "proof" => *bytes.last_mut().unwrap() ^= 1,
            "short" => bytes.truncate(bytes.len() - 1),
            "extra" => bytes.push(1),
            "oversize" => bytes.resize(256 * Event::MAX_SIZE + 65, 0),
            "ok" => (),
            _ => unreachable!(),
        }
        let retry = i != 0;
        let result = origin
            .exchange(
                path,
                retry,
                ok(bytes),
                events(&session, &f, &target, &cached, retry),
            )
            .await;
        assert_eq!(result.is_ok(), fault == "ok", "{fault}");
    }
    assert_eq!(f, frontier(512));
    assert_eq!(cached, roots(512, 1024));

    let mut bad_flag = publication(1, None);
    bad_flag[Event::SIZES[1] - size_of::<actual_trash_keys::certificate::Signature>() - 1] = 2;
    for malformed in [bad_flag, EVENT[..100].to_vec()] {
        let invalid = single(&malformed);
        let rejected = origin
            .exchange(
                "/events/0/1",
                false,
                ok(malformed),
                events(&session, &Frontier::default(), &invalid, &[], false),
            )
            .await;
        assert!(rejected.is_err());
    }

    // After byte authentication, an invalid signature must reach the
    // durable replay-halt path instead of becoming another HTTP retry.
    let mut bad = EVENT.clone();
    *bad.last_mut().unwrap() ^= 1;
    let invalid = single(&bad);
    let authenticated = origin
        .exchange(
            "/events/0/1",
            false,
            ok(bad),
            events(&session, &Frontier::default(), &invalid, &[], false),
        )
        .await
        .unwrap();
    assert!(
        Event::parse(&authenticated.raw[0])
            .unwrap()
            .verify()
            .is_err()
    );
}

fn replica_config(dir: &std::path::Path) -> crate::storage::directory::Config {
    crate::storage::directory::Config {
        db: dir.join("directory"),
        log: pins().log().clone(),
        witnesses: pins().witnesses().values().map(|k| (**k).clone()).collect(),
        threshold: 1,
        faults: 0,
    }
}

#[tokio::test]
async fn polling_restart_revalidates_the_interrupted_interval_before_resuming_cache_use() {
    use crate::storage::directory::{Replica, SCHEDULE};

    let dir = tempfile::tempdir().unwrap();
    let config = replica_config(dir.path());
    config.initialize().unwrap();
    let mut origin = Origin::new().await;
    let cert = certificate(&target(1024), 1);
    let mut bad_root = interval(512, 1024);
    *bad_root.last_mut().unwrap() ^= 1;
    // Interrupt backoff once before any private commit and once at 512.
    // At 512 the saved target must be used without a checkpoint request.
    let attempts = [
        vec![
            ("/checkpoint", false, cert.clone()),
            ("/events/0/1024", true, vec![0xff]),
        ],
        vec![
            ("/checkpoint", false, cert.clone()),
            ("/events/0/1024", true, interval(0, 1024)),
            ("/events/256/512", false, interval(256, 512)),
            ("/events/512/1024", false, bad_root),
        ],
        vec![
            ("/events/512/1024", true, interval(512, 1024)),
            ("/events/768/1024", false, interval(768, 1024)),
        ],
    ];
    let poll = Duration::from_secs(60);
    for (i, steps) in attempts.into_iter().enumerate() {
        let replica = Replica::open(config.clone()).unwrap();
        let mut jobs = JoinSet::new();
        let (tx, mut timers) = mpsc::unbounded_channel();
        jobs.spawn(SCHEDULE.scope(tx, replica.run(origin.endpoint.clone(), None, poll)));
        timeout(Duration::from_secs(10), async {
            for (path, retry, body) in steps {
                let (req, reply) = origin.requests.recv().await.unwrap();
                assert_eq!(req.uri().path(), format!("/origin{path}"));
                assert_eq!(
                    req.headers()
                        .get(CACHE_CONTROL)
                        .map(|v| v.to_str().unwrap()),
                    retry.then_some("no-cache"),
                    "attempt {i} {path}"
                );
                reply.send(ok(body)).unwrap();
            }
            let delay = if i < 2 { Duration::from_secs(1) } else { poll };
            assert_eq!(timers.recv().await.unwrap(), delay);
        })
        .await
        .unwrap();
        jobs.shutdown().await;
    }
    let replica = Replica::open(config).unwrap();
    assert_eq!(
        replica.reader().current().unwrap().unwrap().certificate(),
        cert
    );
}

#[tokio::test]
async fn replay_resumes_a_private_target_before_polling_and_preserves_renewals() {
    use crate::storage::{directory::Replica, replay::Mode};
    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    let dir = tempfile::tempdir().unwrap();
    let config = replica_config(dir.path());
    config.initialize().unwrap();
    let saved = certificate(&target(257), 1);
    {
        let replica = Replica::open(config.clone()).unwrap();
        let mut store = replica.store().unwrap();
        store
            .replay(&saved, 0, &[EVENT.as_slice(); 256], &roots(256, 257), 1)
            .unwrap();
        assert!(replica.reader().current().unwrap().is_none());
    }
    let mut replica = Replica::open(config).unwrap();
    origin
        .exchange(
            "/events/256/257",
            true,
            ok(interval(256, 257)),
            replica.sync(&session, Mode::Poll),
        )
        .await
        .unwrap();
    let prior = replica.reader().current().unwrap().unwrap();
    assert_eq!(prior.certificate(), saved);
    let fresh = certificate(&target(257), 900);
    origin
        .exchange(
            "/checkpoint",
            false,
            ok(fresh.clone()),
            replica.sync(&session, Mode::Poll),
        )
        .await
        .unwrap();
    let newer = replica.reader().current().unwrap().unwrap();
    assert_eq!(newer.certificate(), fresh);
    assert_eq!(newer.frontier(), prior.frontier());
    assert_eq!(prior.certificate(), saved);
}

#[tokio::test]
async fn equal_size_rejects_changed_body_and_missing_quorum_without_replacing_checkpoint() {
    use crate::storage::{
        directory::{Replica, SCHEDULE},
        replay::Mode,
    };
    use actual_trash_keys::certificate::{CosignResponse, Error};

    let dir = tempfile::tempdir().unwrap();
    let config = replica_config(dir.path());
    config.initialize().unwrap();
    let saved = certificate(&target(1), 1);
    let mut replica = Replica::open(config.clone()).unwrap();
    replica
        .store()
        .unwrap()
        .replay(&saved, 0, &[&EVENT], &[], 1)
        .unwrap();

    let (_, other) = replay(&[&publication(1, None)]);
    let changed = certificate(&other, 2);
    // Preserve the log signature and encode an empty signer bitmap.
    let mut no_quorum = saved.clone();
    no_quorum.truncate(no_quorum.len() - CosignResponse::SIZE);
    *no_quorum.last_mut().unwrap() = 0;
    assert!(matches!(
        pins().verify(&no_quorum),
        Err(Error::InsufficientWitnesses)
    ));

    let mut origin = Origin::new().await;
    let endpoint = origin.endpoint.clone();
    let session = endpoint.session(None);
    for rejected in [changed, no_quorum] {
        let (tx, mut timers) = mpsc::unbounded_channel();
        let retry = SCHEDULE.scope(tx, async {
            tokio::select! {
                result = replica.sync(&session, Mode::Poll) => panic!("poll ended: {result:?}"),
                delay = timers.recv() => Ok(delay.unwrap()),
            }
        });
        let delay = origin
            .exchange("/checkpoint", false, ok(rejected), retry)
            .await
            .unwrap();
        assert_eq!(delay, Duration::from_secs(1));
        drop(replica);
        replica = Replica::open(config.clone()).unwrap();
        let serving = replica.reader().current().unwrap().unwrap();
        assert_eq!(serving.certificate(), saved);
        assert_eq!(serving.frontier(), &frontier(1));
        assert_eq!(replica.halted().unwrap(), None);
    }
}

#[tokio::test]
async fn halted_replica_only_fetches_revalidated_events_on_operator_recovery() {
    use crate::{
        Error,
        storage::{directory::Replica, replay::Mode},
    };
    let mut origin = Origin::new().await;
    let session = origin.endpoint.session(None);
    let dir = tempfile::tempdir().unwrap();
    let config = replica_config(dir.path());
    config.initialize().unwrap();
    let prior = certificate(&Body::genesis(pins().log()), 0);
    let mut bad = EVENT.clone();
    *bad.last_mut().unwrap() ^= 1;
    let target = single(&bad);
    {
        let replica = Replica::open(config.clone()).unwrap();
        let mut store = replica.store().unwrap();
        store.replay(&prior, 0, &[], &[], 0).unwrap();
        let cert = certificate(&target, 1);
        assert!(matches!(
            store.replay(&cert, 0, &[&bad], &[], 1),
            Err(Error::Verification(
                actual_trash_keys::certificate::Error::InvalidEvent
            ))
        ));
        assert_eq!(replica.halted().unwrap(), Some((target.clone(), 0)));
    }
    let mut replica = Replica::open(config.clone()).unwrap();
    let poll = timeout(Duration::from_secs(6), replica.sync(&session, Mode::Poll));
    tokio::select! {
        result = poll => {
            let error = result.unwrap().unwrap_err();
            assert!(matches!(error.downcast_ref::<Error>(), Some(Error::ReplayHalted)));
        }
        _ = origin.requests.recv() => panic!("halted directory contacted the log"),
    }
    // Each invocation starts from disk. The preceding attempt may have
    // encountered malformed data or a valid event under the wrong root.
    for response in [vec![0], EVENT.clone(), bad] {
        let recover = replica.recover(origin.endpoint.clone(), None);
        origin
            .exchange("/events/0/1", true, ok(response), recover)
            .await
            .unwrap_err();
        replica = Replica::open(config.clone()).unwrap();
    }
    assert_eq!(replica.halted().unwrap(), Some((target, 0)));
    assert_eq!(
        replica.reader().current().unwrap().unwrap().certificate(),
        prior
    );
}

#[tokio::test(start_paused = true)]
async fn client_requests_cannot_trigger_or_reschedule_log_reads() {
    // Keep Tokio from advancing the clock while loopback or blocking
    // database work is pending. Bound the wait with a real clock.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    tokio::select! {
        () = compare_schedules() => (),
        () = async {
            while std::time::Instant::now() < deadline {
                tokio::task::yield_now().await;
            }
        } => panic!("replication missed its scheduled poll"),
    }
}

async fn compare_schedules() {
    use crate::storage::directory::{Replica, SCHEDULE, router};
    use tokio::time::{Instant, advance};
    use tower::ServiceExt;
    let mut traces = Vec::new();
    let mut origin = Origin::new().await;
    for busy in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let config = replica_config(dir.path());
        config.initialize().unwrap();
        let replica = Replica::open(config).unwrap();
        let api = router(replica.reader());
        let mut jobs = JoinSet::new();
        let interval_time = Duration::from_millis(100);
        let (tx, mut timers) = mpsc::unbounded_channel();
        jobs.spawn(SCHEDULE.scope(
            tx,
            replica.run(origin.endpoint.clone(), None, interval_time),
        ));
        let cert = certificate(&target(2), 2);
        let steps = [
            (
                "/checkpoint",
                false,
                certificate(&target(1), 1),
                Duration::ZERO,
            ),
            ("/events/0/1", true, interval(0, 1), Duration::ZERO),
            ("/checkpoint", false, cert.clone(), interval_time),
            ("/events/1/2", false, vec![0], Duration::ZERO),
            ("/events/1/2", true, interval(1, 2), Duration::from_secs(1)),
            ("/checkpoint", false, cert, interval_time),
        ];
        let start = Instant::now();
        let mut trace = Vec::new();
        for (path, revalidate, body, delay) in steps {
            if !delay.is_zero() {
                assert_eq!(timers.recv().await.unwrap(), delay);
                advance(delay / 2).await;
            }
            if busy {
                let digest = "0".repeat(128);
                for url in [
                    "/checkpoint".to_owned(),
                    "/extension/0/1".to_owned(),
                    format!("/proof/{digest}/-"),
                    format!("/bucket/-/{digest}/1"),
                    format!("/audit/{digest}/{digest}/{}", "1".repeat(128)),
                    "/bad".to_owned(),
                ] {
                    let res = api
                        .clone()
                        .oneshot(Request::get(url).body(HttpBody::empty()).unwrap())
                        .await
                        .unwrap();
                    assert!(matches!(res.status().as_u16(), 200 | 404));
                    to_bytes(res.into_body(), 1 << 20).await.unwrap();
                }
            }
            if !delay.is_zero() {
                assert!(origin.requests.try_recv().is_err());
                advance(delay / 2 + Duration::from_millis(1)).await;
            }
            let (req, reply) = origin.requests.recv().await.unwrap();
            assert_eq!(req.uri().path(), format!("/origin{path}"));
            assert_eq!(req.headers().get(CACHE_CONTROL).is_some(), revalidate);
            assert_eq!(req.headers()[ACCEPT_ENCODING], "identity");
            assert!(!req.headers().contains_key("range"));
            assert!(!req.headers().contains_key("if-none-match"));
            trace.push((start.elapsed(), req.uri().clone(), req.headers().clone()));
            assert!(origin.requests.try_recv().is_err());
            reply.send(ok(body)).unwrap();
        }
        traces.push(trace);
        jobs.shutdown().await;
    }
    assert_eq!(traces[0], traces[1]);
}
