use super::super::{Config, Limits, fixture, reply};
use super::*;
use crate::validating;
use actual_trash_keys::{Event, SigningRequest};
use axum::{Router, http::header::LOCATION};
use std::{future::pending, path::Path};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};
use tower::ServiceExt;

#[tokio::test]
async fn exact_binary_responses_and_retry_headers() {
    for (code, length) in [(200, CosignResponse::SIZE), (409, 8)] {
        for actual in [length - 1, length, length + 1] {
            let resp = Response::builder()
                .status(code)
                .header(CONTENT_TYPE, BINARY)
                .body(Body::from(vec![1; actual]))
                .unwrap();
            assert_eq!(
                matches!(read(resp).await, Reply::Failure(..)),
                actual != length
            );
        }
        for (name, value) in [
            (CONTENT_LENGTH, "7"),
            (axum::http::header::CONTENT_ENCODING, "gzip"),
        ] {
            let resp = Response::builder()
                .status(code)
                .header(CONTENT_TYPE, BINARY)
                .header(name, value)
                .body(Body::from(vec![1; length]))
                .unwrap();
            assert!(matches!(read(resp).await, Reply::Failure(..)));
        }
    }
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let hour = Duration::from_secs(3600);
    for value in ["3600".to_string(), httpdate::fmt_http_date(now + hour)] {
        let response = Response::builder()
            .status(503)
            .header(RETRY_AFTER, value)
            .body(Body::empty())
            .unwrap();
        assert_eq!(retry_after(response.headers(), now), Some(hour));
    }
}

fn admit(log: &Log, seed: u8) {
    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let request = SigningRequest::revoke(key.verifying_key());
    let signature = key.sign(request.message(), request.context()).unwrap();
    let raw = request.finish(&signature).unwrap();
    let event = Event::parse(&raw).unwrap().verify().unwrap();
    log.admit(&event, Limits::default(), 0).unwrap();
}

fn validator(dir: &Path, config: &Config, key: SigningKey87) -> Router {
    let state = validating::Config {
        log: config.log.clone(),
        witnesses: config.witnesses.clone(),
        threshold: config.threshold,
        faults: config.faults,
        primary: dir.join("validator-primary"),
        independent: dir.join("validator-independent"),
    };
    state.initialize(key.verifying_key()).unwrap();
    validating::Service::open(key, vec![state])
        .unwrap()
        .router()
}

struct Exchange {
    wire: Bytes,
    respond: oneshot::Sender<Response<Body>>,
}

async fn post(validator: &Router, wire: Bytes) -> Response<Body> {
    validator
        .clone()
        .oneshot(
            Request::post("/cosign")
                .header(CONTENT_TYPE, BINARY)
                .body(Body::from(wire))
                .unwrap(),
        )
        .await
        .unwrap()
}

impl Exchange {
    async fn validate(&self, validator: &Router) -> Response<Body> {
        post(validator, self.wire.clone()).await
    }

    async fn conflict(self, validator: &Router, size: u64) {
        let response = self.validate(validator).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let (parts, body) = response.into_parts();
        let hint = to_bytes(body, 8).await.unwrap();
        assert_eq!(hint.as_ref(), size.to_be_bytes());
        self.respond
            .send(Response::from_parts(parts, Body::from(hint)))
            .unwrap();
    }

    fn redirect(self) {
        self.respond
            .send(
                Response::builder()
                    .status(307)
                    .header(LOCATION, "/redirect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .unwrap();
    }

    fn header_only(&self, size: u64) {
        assert_eq!(self.wire.len(), 4852);
        assert_eq!(self.wire[..8], size.to_be_bytes());
        assert_eq!(self.wire[72..80], size.to_be_bytes());
        assert_eq!(self.wire[4851], 0);
    }
}

struct Server {
    endpoint: Endpoint,
    requests: mpsc::UnboundedReceiver<Exchange>,
    jobs: JoinSet<()>,
}

impl Server {
    async fn new() -> Self {
        let listener = https::Listener::bind("127.0.0.1:0".parse().unwrap(), None)
            .await
            .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        let recorder = Router::new().fallback(move |req: Request<Body>| {
            let tx = tx.clone();
            async move {
                assert_eq!(req.method(), axum::http::Method::POST);
                assert_eq!(req.uri().path(), "/cosign");
                assert!(binary(req.headers()));
                let wire = to_bytes(req.into_body(), 128 * 1024).await.unwrap();
                let (respond, result) = oneshot::channel();
                tx.send(Exchange { wire, respond }).unwrap();
                result.await.unwrap()
            }
        });
        let mut jobs = JoinSet::new();
        jobs.spawn(async move { listener.serve(recorder, pending()).await.unwrap() });
        Self {
            endpoint,
            requests,
            jobs,
        }
    }

    fn start(&mut self, log: Arc<Log>, key: SigningKey87) -> Arc<Peer> {
        let peers = log
            .pins()
            .witnesses()
            .keys()
            .map(|id| (*id, self.endpoint.clone()))
            .collect();
        let worker = Publisher::new(log, key, peers, None).unwrap();
        let witness = worker.peers[0].clone();
        self.jobs.spawn(worker.run(Duration::from_millis(30)));
        witness
    }

    async fn next(&mut self) -> Exchange {
        timeout(Duration::from_secs(6), self.requests.recv())
            .await
            .unwrap()
            .unwrap()
    }
}

async fn published(log: &Log, size: u64) {
    timeout(Duration::from_secs(5), async {
        while log
            .snapshot()
            .unwrap()
            .is_none_or(|s| s.body().tree_size() != size)
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn redirect_before_and_after_installation_probes_original_witness() {
    let dir = tempfile::tempdir().unwrap();
    let (config, key, witness) = fixture(dir.path());
    let validator = validator(dir.path(), &config, witness);
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config).unwrap());
    let mut server = Server::new().await;
    server.start(log.clone(), key);

    let genesis = server.next().await;
    genesis.header_only(0);
    let success = genesis.validate(&validator).await;
    genesis.respond.send(success).unwrap();
    published(&log, 0).await;
    admit(&log, 12);

    let original = server.next().await;
    let wire = original.wire.clone();
    assert!(wire.len() > 4852);
    original.redirect();
    let probe = server.next().await;
    probe.header_only(1);
    let behind = probe.validate(&validator).await;
    assert_eq!(behind.status(), StatusCode::CONFLICT);
    probe.respond.send(behind).unwrap();

    let retry = server.next().await;
    assert_eq!(retry.wire, wire);
    let installed = retry.validate(&validator).await;
    assert_eq!(installed.status(), StatusCode::OK);
    retry.redirect();
    let recovery = server.next().await;
    recovery.header_only(1);
    let cached = recovery.validate(&validator).await;
    assert_eq!(cached.status(), StatusCode::OK);
    recovery.respond.send(cached).unwrap();
    published(&log, 1).await;
}

#[tokio::test]
async fn durable_arrivals_start_one_deadline_and_quorum_releases_backlog() {
    let dir = tempfile::tempdir().unwrap();
    let (config, key, witness) = fixture(dir.path());
    config.initialize().unwrap();
    let log = Log::open(config).unwrap();
    let signers = std::slice::from_ref(&witness);
    expired(&log, &log.prepare(&key, false).unwrap().unwrap(), signers);
    let mut growth = log.growth.subscribe();
    admit(&log, 7);
    assert!(growth.has_changed().unwrap());
    assert!(growth.borrow_and_update().is_some());
    admit(&log, 8);
    assert!(!growth.has_changed().unwrap());
    let first = log.prepare(&key, false).unwrap().unwrap();
    admit(&log, 9);
    assert!(!growth.has_changed().unwrap());
    expired(&log, &first, signers);
    assert!(growth.has_changed().unwrap());
    assert!(growth.borrow_and_update().is_none());
    let second = log.prepare(&key, false).unwrap().unwrap();
    expired(&log, &second, signers);
    assert!(!growth.has_changed().unwrap());
    admit(&log, 10);
    assert!(growth.has_changed().unwrap());
    assert!(growth.borrow().is_some());
}

#[tokio::test]
async fn stalled_renewal_does_not_block_growth_or_retry_after_publication() {
    let dir = tempfile::tempdir().unwrap();
    let (config, key, witness) = fixture(dir.path());
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config.clone()).unwrap());
    let genesis = log.prepare(&key, false).unwrap().unwrap();
    let id = Identity::from(witness.verifying_key());
    log.collect(&genesis.body, id, &reply(&genesis.body, &witness, 1))
        .unwrap();
    let validator = validator(dir.path(), &config, witness);
    let mut server = Server::new().await;
    let peer = server.start(log.clone(), key);
    let stalled = server.next().await;
    stalled.header_only(0);
    admit(&log, 13);
    let advance = server.next().await;
    let response = advance.validate(&validator).await;
    assert_eq!(response.status(), StatusCode::OK);
    advance.respond.send(response).unwrap();
    published(&log, 1).await;
    stalled
        .respond
        .send(
            Response::builder()
                .status(409)
                .header(CONTENT_TYPE, BINARY)
                .body(Body::from(0u64.to_be_bytes().to_vec()))
                .unwrap(),
        )
        .unwrap();
    assert!(
        timeout(Duration::from_millis(100), server.requests.recv())
            .await
            .is_err()
    );
    assert_eq!(*peer.hint.lock().unwrap(), Some(1));

    // An exact 409 overrides the remembered size for this request only.
    admit(&log, 14);
    let next = server.next().await;
    assert_eq!(next.wire[4851], 0);
    next.respond
        .send(
            Response::builder()
                .status(409)
                .header(CONTENT_TYPE, BINARY)
                .body(Body::from(0u64.to_be_bytes().to_vec()))
                .unwrap(),
        )
        .unwrap();
    let with_proof = server.next().await;
    assert_eq!(with_proof.wire[4851], 1);
    assert_eq!(with_proof.wire[4852..4860], 0u64.to_be_bytes());
    assert_eq!(&with_proof.wire[..4851], &next.wire[..4851]);
    assert!(with_proof.wire.ends_with(&next.wire[4852..]));
    assert_eq!(*peer.hint.lock().unwrap(), Some(1));
    let success = with_proof.validate(&validator).await;
    with_proof.respond.send(success).unwrap();
    published(&log, 2).await;
}

fn four_witnesses(dir: &Path) -> (Config, SigningKey87, [SigningKey87; 3], SigningKey87) {
    let (mut config, key, late) = fixture(dir);
    let peers = [2, 3, 4].map(|seed| SigningKey87::from_seed(&[seed; 32]).unwrap());
    config
        .witnesses
        .extend(peers.iter().map(|p| p.verifying_key().clone()));
    config.threshold = 3;
    config.faults = 1;
    config.initialize().unwrap();
    (config, key, peers, late)
}

fn expired(log: &Log, round: &Round, signers: &[SigningKey87]) {
    for signer in signers {
        let id = Identity::from(signer.verifying_key());
        assert!(
            log.collect(&round.body, id, &reply(&round.body, signer, 1))
                .unwrap()
        );
    }
}

#[tokio::test]
async fn queued_witnesses_receive_the_initial_advance_when_the_first_wave_fails() {
    queued_advance(false, false).await;
}

#[tokio::test]
async fn early_quorum_publishes_without_cancelling_queued_initial_uploads() {
    queued_advance(true, false).await;
}

#[tokio::test]
async fn backlog_resumes_when_the_last_first_upload_starts() {
    queued_advance(true, true).await;
}

async fn queued_advance(early_quorum: bool, backlog: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, key, _) = fixture(dir.path());
    let witnesses: Vec<_> = (20..32)
        .map(|n| SigningKey87::from_seed(&[n; 32]).unwrap())
        .collect();
    config.witnesses = witnesses
        .iter()
        .map(|w| w.verifying_key().clone())
        .collect();
    config.threshold = 7;
    config.faults = 1;
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config).unwrap());
    expired(
        &log,
        &log.prepare(&key, false).unwrap().unwrap(),
        &witnesses[..7],
    );
    admit(&log, 12);
    let round = log.prepare(&key, false).unwrap().unwrap();
    let wire = log.request(&round, None, false).unwrap().unwrap();

    let mut endpoints = BTreeMap::new();
    let mut first = JoinSet::new();
    for witness in witnesses {
        let mut server = Server::new().await;
        endpoints.insert(
            Identity::from(witness.verifying_key()),
            server.endpoint.clone(),
        );
        let expected = wire.clone();
        first.spawn(async move {
            let request = server.next().await;
            assert_eq!(request.wire, expected);
            (server, witness, request)
        });
    }
    let worker = Publisher::new(log.clone(), key, endpoints, None).unwrap();
    let peers = worker.peers.clone();
    let mut jobs = JoinSet::new();
    jobs.spawn(worker.run(CADENCE));
    if backlog {
        admit(&log, 13);
    }
    let mut held = Vec::new();
    let mut servers = Vec::new();
    if early_quorum {
        // Leave just one upload permit free. At quorum at most eleven
        // uploads can have started, with another still queued.
        for _ in 0..3 {
            held.push(first.join_next().await.unwrap().unwrap());
        }
    } else {
        // More failures than the four simultaneous uploads. A retry cannot
        // substitute for an initial request to a distinct witness.
        for _ in 0..5 {
            let (server, _, request) = first.join_next().await.unwrap().unwrap();
            request
                .respond
                .send(
                    Response::builder()
                        .status(503)
                        .header(RETRY_AFTER, "3600")
                        .body(Body::empty())
                        .unwrap(),
                )
                .unwrap();
            servers.push(server);
        }
    }
    let sign = |witness: SigningKey87, request: Exchange| {
        request
            .respond
            .send(
                Response::builder()
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(reply(&round.body, &witness, 2)))
                    .unwrap(),
            )
            .unwrap();
    };
    let collected = async |n| {
        timeout(Duration::from_secs(5), async {
            while peers
                .iter()
                .filter(|p| *p.hint.lock().unwrap() == Some(1))
                .count()
                < n
            {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    };
    for n in 1..=7 {
        let (server, witness, request) = first.join_next().await.unwrap().unwrap();
        sign(witness, request);
        servers.push(server);
        // Pace successful replies by committed progress.
        collected(n).await;
    }
    published(&log, 1).await;
    if early_quorum {
        // A late conflict releases one permit. The queued peer still
        // gets its first request, but the conflict must not trigger a retry.
        let (mut server, _, request) = held.pop().unwrap();
        request
            .respond
            .send(
                Response::builder()
                    .status(409)
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(0u64.to_be_bytes().to_vec()))
                    .unwrap(),
            )
            .unwrap();
        while let Some(result) = first.join_next().await {
            held.push(result.unwrap());
        }
        if backlog {
            // All four upload permits are still occupied. Preparation must
            // resume without a reply, another admission or the 60 s tick.
            assert_eq!(held.len(), 4);
            timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(next) = &log.lock().unwrap().head.pending {
                        assert_eq!(next.body.tree_size(), 2);
                        break;
                    }
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            return;
        }
        for (late, witness, request) in held {
            sign(witness, request);
            servers.push(late);
        }
        collected(11).await;
        let snapshot = log.snapshot().unwrap().unwrap();
        assert_eq!(
            log.pins()
                .verify(snapshot.certificate())
                .unwrap()
                .replies()
                .len(),
            11
        );
        assert!(
            timeout(Duration::from_millis(100), server.requests.recv())
                .await
                .is_err()
        );
    }
    assert!(servers.iter().all(|s| s.requests.is_empty()));
}

#[tokio::test]
async fn late_conflict_selects_the_first_proof_on_the_next_advance() {
    let dir = tempfile::tempdir().unwrap();
    let (config, key, peers, late) = four_witnesses(dir.path());
    let id = Identity::from(late.verifying_key());
    let app = validator(dir.path(), &config, late);
    let log = Arc::new(Log::open(config).unwrap());
    expired(&log, &log.prepare(&key, false).unwrap().unwrap(), &peers);
    admit(&log, 21);
    let first = log.prepare(&key, false).unwrap().unwrap();
    let wire = log.request(&first, None, false).unwrap().unwrap();
    assert_eq!(post(&app, wire).await.status(), StatusCode::OK);
    expired(&log, &first, &peers);
    admit(&log, 22);
    expired(&log, &log.prepare(&key, false).unwrap().unwrap(), &peers);

    // D is at 1 with no hint at the log. Hold its response to [2, 3)
    // until the other three witnesses have certified size 3.
    admit(&log, 23);
    let round = log.prepare(&key, false).unwrap().unwrap();
    let mut d = Server::new().await;
    let mut endpoints = BTreeMap::from([(id, d.endpoint.clone())]);
    let mut others = Vec::new();
    for signer in peers {
        let server = Server::new().await;
        endpoints.insert(
            Identity::from(signer.verifying_key()),
            server.endpoint.clone(),
        );
        others.push((server, signer));
    }
    let worker = Publisher::new(log.clone(), key, endpoints, None).unwrap();
    let peer = worker.peers.iter().find(|p| p.id == id).unwrap().clone();
    d.jobs.spawn(worker.run(Duration::from_millis(30)));
    let stalled = d.next().await;
    assert_eq!(stalled.wire[4851], 0);
    for (server, signer) in &mut others {
        let upload = server.next().await;
        assert_eq!(upload.wire, stalled.wire);
        upload
            .respond
            .send(
                Response::builder()
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(reply(&round.body, signer, 1)))
                    .unwrap(),
            )
            .unwrap();
    }
    published(&log, 3).await;
    let base = log.snapshot().unwrap().unwrap();
    stalled.conflict(&app, 1).await;
    let wait_for_hint = async |size| {
        timeout(Duration::from_secs(5), async {
            while *peer.hint.lock().unwrap() != Some(size) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    };
    wait_for_hint(1).await;

    // The very next request must be [3, 4), with both missing leaves
    // and the certificate at 3. A retry of [2, 3) would arrive first.
    admit(&log, 24);
    let next = d.next().await;
    let bare = others[0].0.next().await;
    assert_eq!(bare.wire[..8], 3u64.to_be_bytes());
    assert_eq!(bare.wire[72..80], 4u64.to_be_bytes());
    assert_eq!(bare.wire[4851], 0);
    let mut expected = bare.wire[..4851].to_vec();
    expected.push(1);
    expected.extend(1u64.to_be_bytes());
    expected.extend_from_slice(base.certificate());
    for index in [1, 2] {
        expected.extend(actual_trash_keys::tlog::leaf_hash(
            &base.event(index).unwrap(),
        ));
    }
    expected.extend_from_slice(&bare.wire[4852..]);
    assert_eq!(next.wire.as_ref(), expected);
    let signed = next.validate(&app).await;
    assert_eq!(signed.status(), StatusCode::OK);
    next.respond.send(signed).unwrap();
    wait_for_hint(4).await;
}

#[tokio::test]
async fn idle_ticks_keep_the_queued_renewal_ahead_of_new_requests() {
    use std::task::{Context, Waker};

    let dir = tempfile::tempdir().unwrap();
    let (config, key, witness) = fixture(dir.path());
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config).unwrap());
    let genesis = log.prepare(&key, false).unwrap().unwrap();
    expired(&log, &genesis, std::slice::from_ref(&witness));
    let renewal = log.prepare(&key, true).unwrap().unwrap();
    let mut server = Server::new().await;
    let peer = Arc::new(Peer {
        id: Identity::from(witness.verifying_key()),
        endpoint: server.endpoint.clone(),
        hint: Mutex::new(None),
    });
    let permits = Arc::new(Semaphore::new(0));
    let (tick, ticks) = watch::channel(());
    let mut task =
        Box::pin(
            peer.clone()
                .attempt(log, Arc::new(renewal), None, permits.clone(), ticks, None),
        );
    // Queue the renewal, then a competing waiter. Drive cadence ticks
    // directly so no network or wall-clock timing decides queue order.
    let mut later = std::pin::pin!(permits.acquire());
    {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert!(later.as_mut().poll(&mut cx).is_pending());
        for _ in 0..2 {
            tick.send(()).unwrap();
            assert!(task.as_mut().poll(&mut cx).is_pending());
        }
    }
    let mut task = tokio::spawn(task);
    permits.add_permits(1);
    let request = tokio::select! {
        result = &mut task => panic!("renewal stopped {result:?}"),
        _ = &mut later => panic!("renewal lost its place"),
        request = server.next() => request,
    };
    request.header_only(0);
    request
        .respond
        .send(
            Response::builder()
                .header(CONTENT_TYPE, BINARY)
                .body(Body::from(reply(&genesis.body, &witness, 2)))
                .unwrap(),
        )
        .unwrap();
    let permit = timeout(Duration::from_secs(5), later)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(5), async {
        while peer.hint.lock().unwrap().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    // Another tick wakes the completed witness without replacing its task.
    tick.send(()).unwrap();
    drop(permit);
    let next = server.next().await;
    next.header_only(0);
    drop(tick);
    next.redirect();
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(server.requests.is_empty());
}

#[tokio::test]
async fn idle_renewal_restores_freshness_after_restart_with_a_new_quorum() {
    for remembered in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (config, key, mut peers, late) = four_witnesses(dir.path());
        let log = Log::open(config.clone()).unwrap();
        expired(&log, &log.prepare(&key, false).unwrap().unwrap(), &peers);
        admit(&log, 23);
        let advance = log.prepare(&key, false).unwrap().unwrap();
        let direct = log.request(&advance, None, false).unwrap().unwrap();
        expired(&log, &advance, &peers);
        let cert = log.snapshot().unwrap().unwrap().certificate().to_vec();
        let pins = config.pins().unwrap();
        let old = pins.verify(&cert).unwrap();
        let now = || {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs()
        };
        assert!(old.observed_at(now()).is_none());
        drop(log);

        // Rotate the unavailable member. Recreate the other two witnesses'
        // installed prefix by direct validation. Discard the replies, leaving
        // only the expired certificate at the log.
        if remembered {
            peers.rotate_left(1);
        }
        let [a, b, c] = peers;
        let [a_id, b_id, c_id, d_id] =
            [&a, &b, &c, &late].map(|w| Identity::from(w.verifying_key()));
        let mut earlier = Vec::new();
        for (name, signer) in [("a", a), ("b", b)] {
            let path = dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            let app = validator(&path, &config, signer);
            assert_eq!(post(&app, direct.clone()).await.status(), StatusCode::OK);
            earlier.push((Server::new().await, app));
        }
        let app = validator(dir.path(), &config, late);
        let mut d = Server::new().await;
        // Bind the offline address without accepting requests.
        let offline = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = format!("http://{}", offline.local_addr().unwrap())
            .parse()
            .unwrap();
        let endpoints = [
            (a_id, earlier[0].0.endpoint.clone()),
            (b_id, earlier[1].0.endpoint.clone()),
            (c_id, unreachable),
            (d_id, d.endpoint.clone()),
        ];
        let log = Arc::new(Log::open(config.clone()).unwrap());
        let renewal = log.prepare(&key, true).unwrap().unwrap();
        let bare = log.request(&renewal, None, false).unwrap().unwrap();
        let worker = Publisher::new(log.clone(), key, endpoints.into(), None).unwrap();
        let peer = |id| worker.peers.iter().find(|p| p.id == id).unwrap().clone();
        let active = [a_id, b_id, d_id].map(peer);
        if remembered {
            active[2].remember(0);
        }
        d.jobs.spawn(worker.run(Duration::from_millis(30)));
        if !remembered {
            let first = d.next().await;
            first.header_only(1);
            assert_eq!(first.wire, bare);
            first.conflict(&app, 0).await;
        }
        let proof = d.next().await;
        let mut expected = bare.to_vec();
        *expected.last_mut().unwrap() = 1;
        expected.extend(0u64.to_be_bytes());
        expected.extend_from_slice(&cert);
        expected.extend_from_slice(old.body().log_root());
        assert_eq!(proof.wire.as_ref(), expected);
        let signed = proof.validate(&app).await;
        assert_eq!(signed.status(), StatusCode::OK);
        for (server, validator) in &mut earlier {
            let request = server.next().await;
            assert_eq!(request.wire, bare);
            let response = request.validate(validator).await;
            assert_eq!(response.status(), StatusCode::OK);
            request.respond.send(response).unwrap();
        }
        let wait = async |count| {
            timeout(Duration::from_secs(5), async {
                while active[..count]
                    .iter()
                    .any(|p| *p.hint.lock().unwrap() != Some(1))
                {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        };
        wait(2).await;
        let partial = log.snapshot().unwrap().unwrap();
        assert!(
            pins.verify(partial.certificate())
                .unwrap()
                .observed_at(now())
                .is_none()
        );
        proof.respond.send(signed).unwrap();
        wait(3).await;
        let current = log.snapshot().unwrap().unwrap();
        let fresh = pins.verify(current.certificate()).unwrap();
        assert_eq!(fresh.body(), old.body());
        assert_eq!(fresh.signature(), old.signature());
        assert_eq!(fresh.replies()[&c_id], old.replies()[&c_id]);
        let times = [a_id, b_id, d_id].map(|id| fresh.replies()[&id].timestamp());
        assert_eq!(fresh.observed_at(now()), times.into_iter().min());
        assert!(d.requests.is_empty());
    }
}

#[tokio::test]
async fn missing_reply_after_restart_probes_then_catches_up_only_to_certified_base() {
    recover(false).await;
}

#[tokio::test]
async fn lost_contact_after_base_installation_retries_without_catchup() {
    recover(true).await;
}

async fn recover(interrupt: bool) {
    let dir = tempfile::tempdir().unwrap();
    let (config, key, peers, late) = four_witnesses(dir.path());
    let log = Log::open(config.clone()).unwrap();
    expired(&log, &log.prepare(&key, false).unwrap().unwrap(), &peers);
    admit(&log, 15);
    expired(&log, &log.prepare(&key, false).unwrap().unwrap(), &peers);
    let cert = log.snapshot().unwrap().unwrap().certificate().to_vec();
    admit(&log, 16);
    let pending = log.prepare(&key, false).unwrap().unwrap();
    let original = log.request(&pending, None, false).unwrap().unwrap();
    expired(&log, &pending, &peers[..2]);
    drop(log);

    let id = Identity::from(late.verifying_key());
    let validator = validator(dir.path(), &config, late);
    let log = Arc::new(Log::open(config).unwrap());
    let round = log.prepare(&key, false).unwrap().unwrap();
    let mut server = Server::new().await;
    let peer = Arc::new(Peer {
        id,
        endpoint: server.endpoint.clone(),
        hint: Mutex::new(None),
    });
    let (_cancel, stopped) = watch::channel(());
    let task = tokio::spawn(peer.attempt(
        log.clone(),
        Arc::new(round),
        None,
        Arc::new(Semaphore::new(1)),
        stopped,
        None,
    ));
    let probe = server.next().await;
    probe.header_only(2);
    let header = probe.wire.clone();
    probe.conflict(&validator, 0).await;

    let mut retry = server.next().await;
    assert_eq!(&retry.wire[..4851], &original[..4851]);
    assert_eq!(retry.wire[4851], 1);
    assert_eq!(retry.wire[4852..4860], 0u64.to_be_bytes());
    assert_eq!(retry.wire[4860..4860 + cert.len()], cert);
    assert_eq!(&retry.wire[4860 + cert.len() + 64..], &original[4852..]);
    if interrupt {
        // Transport stops after the final extension root. Hide the witness's
        // response so the log cannot infer which installation committed.
        retry.wire.truncate(4860 + cert.len() + 64);
        assert_eq!(
            retry.validate(&validator).await.status(),
            StatusCode::BAD_REQUEST
        );
        retry
            .respond
            .send(Response::builder().status(502).body(Body::empty()).unwrap())
            .unwrap();
        let probe = server.next().await;
        assert_eq!(probe.wire, header);
        probe.conflict(&validator, 1).await;
        retry = server.next().await;
        assert_eq!(retry.wire, original);
    }
    let success = retry.validate(&validator).await;
    assert_eq!(success.status(), StatusCode::OK);
    retry.respond.send(success).unwrap();
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    published(&log, 2).await;
}
