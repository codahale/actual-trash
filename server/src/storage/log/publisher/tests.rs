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

impl Exchange {
    async fn validate(&self, validator: &Router) -> Response<Body> {
        validator
            .clone()
            .oneshot(
                Request::post("/cosign")
                    .header(CONTENT_TYPE, BINARY)
                    .body(Body::from(self.wire.clone()))
                    .unwrap(),
            )
            .await
            .unwrap()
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

#[tokio::test]
async fn missing_reply_after_restart_probes_then_catches_up_only_to_certified_base() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, key, late) = fixture(dir.path());
    let peers = [2, 3, 4].map(|seed| SigningKey87::from_seed(&[seed; 32]).unwrap());
    config
        .witnesses
        .extend(peers.iter().map(|p| p.verifying_key().clone()));
    config.threshold = 3;
    config.faults = 1;
    config.initialize().unwrap();
    let log = Log::open(config.clone()).unwrap();
    let signatures = |round: &Round, count: usize| {
        for signer in &peers[..count] {
            let id = Identity::from(signer.verifying_key());
            assert!(
                log.collect(&round.body, id, &reply(&round.body, signer, 1))
                    .unwrap()
            );
        }
    };
    signatures(&log.prepare(&key, false).unwrap().unwrap(), 3);
    admit(&log, 15);
    signatures(&log.prepare(&key, false).unwrap().unwrap(), 3);
    let cert = log.snapshot().unwrap().unwrap().certificate().to_vec();
    admit(&log, 16);
    let pending = log.prepare(&key, false).unwrap().unwrap();
    let original = log.request(&pending, None, false).unwrap().unwrap();
    signatures(&pending, 2);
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
    ));
    let probe = server.next().await;
    probe.header_only(2);
    let behind = probe.validate(&validator).await;
    assert_eq!(behind.status(), StatusCode::CONFLICT);
    probe.respond.send(behind).unwrap();

    let retry = server.next().await;
    assert_eq!(&retry.wire[..4851], &original[..4851]);
    assert_eq!(retry.wire[4851], 1);
    assert_eq!(retry.wire[4852..4860], 0u64.to_be_bytes());
    assert_eq!(retry.wire[4860..4860 + cert.len()], cert);
    assert_eq!(&retry.wire[4860 + cert.len() + 64..], &original[4852..]);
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
