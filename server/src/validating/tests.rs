use super::*;
use actual_trash_keys::{Event, SigningRequest, directory::Directory, tlog::leaf_hash};
use axum::body::{Body as HttpBody, Bytes, to_bytes};
use std::{
    path::Path,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tower::ServiceExt;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[9; 32]).unwrap());

fn key() -> SigningKey87 {
    SigningKey87::from_seed(&[5; 32]).unwrap()
}

fn config(root: &Path) -> Config {
    Config {
        log: LOG.verifying_key().clone(),
        witnesses: vec![key().verifying_key().clone()],
        threshold: 1,
        faults: 0,
        primary: root.join("primary"),
        independent: root.join("independent"),
    }
}

fn setup(root: &Path) {
    config(root).initialize(key().verifying_key()).unwrap();
}

fn router(root: &Path, clock: fn() -> Option<u64>) -> Router {
    let mut service = Service::open(key(), vec![config(root)]).unwrap();
    service.clock = clock;
    service.router()
}

fn header(body: &Body, base: u64, catchup: bool) -> Vec<u8> {
    let mut out = base.to_be_bytes().to_vec();
    let bytes = body.encode();
    out.extend(&bytes);
    out.extend(LOG.sign(&bytes, Body::LOG_CONTEXT).unwrap());
    out.push(u8::from(catchup));
    out
}

fn advance(n: usize) -> (Body, Vec<u8>, Vec<u8>) {
    let sk = SigningKey87::from_seed(&[7; 32]).unwrap();
    let request = SigningRequest::revoke(sk.verifying_key());
    let sig = sk.sign(request.message(), request.context()).unwrap();
    let event = request.finish(&sig).unwrap();
    let id = Identity::from(sk.verifying_key());
    let mut map = Directory::default();
    let proof = map.witness_proof(&[id]).unwrap();
    let mut frontier = Frontier::default();
    let verified = Event::parse(&event).unwrap().verify().unwrap();
    let mut data = Vec::with_capacity(event.len() * n + proof.len());
    for _ in 0..n {
        data.extend(&event);
        map.append(&verified).unwrap();
        frontier.append(leaf_hash(&event)).unwrap();
    }
    data.extend(proof);
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, &map).unwrap();
    let wire = header(&body, 0, false);
    (body, wire, data)
}

async fn post_bytes(router: &Router, input: impl Into<HttpBody>, status: StatusCode) -> Bytes {
    let req = Request::post("/cosign")
        .header(CONTENT_TYPE, BINARY)
        .body(input.into())
        .unwrap();
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    to_bytes(response.into_body(), CosignResponse::SIZE)
        .await
        .unwrap()
}

#[tokio::test]
async fn clock_cache_and_unsigned_advance_survive_restart() {
    static NOW: AtomicU64 = AtomicU64::new(100);
    fn clock() -> Option<u64> {
        let time = NOW.load(Ordering::SeqCst);
        (time != 0).then_some(time)
    }
    let root = tempfile::tempdir().unwrap();
    setup(root.path());
    let genesis = Body::genesis(LOG.verifying_key());
    let req = header(&genesis, 0, false);
    let app = router(root.path(), clock);
    let first = post_bytes(&app, req.clone(), StatusCode::OK).await;
    assert_eq!(CosignResponse::parse(&first).unwrap().timestamp(), 100);
    drop(app);
    let app = router(root.path(), clock);
    for now in [0, 99] {
        NOW.store(now, Ordering::SeqCst);
        post_bytes(&app, req.clone(), UNAVAILABLE).await;
    }
    NOW.store(159, Ordering::SeqCst);
    assert_eq!(post_bytes(&app, req.clone(), StatusCode::OK).await, first);
    NOW.store(160, Ordering::SeqCst);
    let renewed = post_bytes(&app, req, StatusCode::OK).await;
    assert_eq!(CosignResponse::parse(&renewed).unwrap().timestamp(), 160);
    let (body, mut wire, data) = advance(1);
    wire.extend(data);
    NOW.store(159, Ordering::SeqCst);
    post_bytes(&app, wire.clone(), UNAVAILABLE).await;
    drop(app);
    let state = config(root.path()).open(key().verifying_key()).unwrap();
    assert_eq!(state.record().body, body);
    assert_eq!(state.record().last_signed, Some(160));
    assert!(state.record().reply.is_none());
    drop(state);
    let app = router(root.path(), clock);
    let renewal = header(&body, 1, false);
    post_bytes(&app, renewal.clone(), UNAVAILABLE).await;
    NOW.store(160, Ordering::SeqCst);
    let signed = post_bytes(&app, renewal, StatusCode::OK).await;
    body.verify_reply(
        key().verifying_key(),
        CosignResponse::parse(&signed).unwrap(),
    )
    .unwrap();
    assert_eq!(post_bytes(&app, wire, StatusCode::OK).await, signed);
}

#[tokio::test]
async fn renewal_during_direct_validation_preserves_signing_time_across_restart() {
    static NOW: AtomicU64 = AtomicU64::new(100);
    let root = tempfile::tempdir().unwrap();
    setup(root.path());
    let mut service = Service::open(key(), vec![config(root.path())]).unwrap();
    service.clock = || Some(NOW.load(Ordering::SeqCst));
    let (validated, paused) = tokio::sync::oneshot::channel();
    let (resume, wait) = std::sync::mpsc::channel();
    *service.before_direct_commit.get_mut().unwrap() = Some(Box::new(move || {
        validated.send(()).unwrap();
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
    }));
    let app = service.router();
    let genesis = header(&Body::genesis(LOG.verifying_key()), 0, false);
    let first = post_bytes(&app, genesis.clone(), StatusCode::OK).await;
    assert_eq!(CosignResponse::parse(&first).unwrap().timestamp(), 100);

    let (target, mut wire, data) = advance(1);
    wire.extend(data);
    let other = app.clone();
    let task = tokio::spawn(async move { post_bytes(&other, wire, UNAVAILABLE).await });
    tokio::time::timeout(Duration::from_secs(5), paused)
        .await
        .unwrap()
        .unwrap();
    NOW.store(160, Ordering::SeqCst);
    let renewed = post_bytes(&app, genesis, StatusCode::OK).await;
    assert_eq!(CosignResponse::parse(&renewed).unwrap().timestamp(), 160);

    // Only the renewed timestamp makes 159 a rollback. The advance must
    // still commit, carrying that timestamp but no signature for the new body.
    NOW.store(159, Ordering::SeqCst);
    resume.send(()).unwrap();
    task.await.unwrap();
    drop(app);
    let state = config(root.path()).open(key().verifying_key()).unwrap();
    assert_eq!(state.record().body, target);
    assert_eq!(state.record().last_signed, Some(160));
    assert!(state.record().reply.is_none());
    drop(state);
    let app = router(root.path(), || Some(159));
    post_bytes(&app, header(&target, 1, false), UNAVAILABLE).await;
}

#[tokio::test]
async fn more_than_4096_events_in_a_single_advance() {
    let root = tempfile::tempdir().unwrap();
    setup(root.path());
    let app = router(root.path(), || Some(1));
    let (body, mut wire, data) = advance(4097);
    wire.extend_from_slice(&data);
    let reply = post_bytes(&app, wire, StatusCode::OK).await;
    body.verify_reply(
        key().verifying_key(),
        CosignResponse::parse(&reply).unwrap(),
    )
    .unwrap();
}

async fn stalled(
    app: &Router,
    prefix: Vec<u8>,
    expected: StatusCode,
) -> (
    tokio::sync::oneshot::Sender<Bytes>,
    tokio::task::JoinHandle<Bytes>,
) {
    use hyper::body::Frame;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    struct Held {
        prefix: Option<Bytes>,
        waiting: Option<tokio::sync::oneshot::Sender<()>>,
        resume: tokio::sync::oneshot::Receiver<Bytes>,
        done: bool,
        expect_eof: bool,
    }
    impl hyper::body::Body for Held {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<std::result::Result<Frame<Bytes>, Self::Error>>> {
            if let Some(bytes) = self.prefix.take() {
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
            if self.done {
                assert!(self.expect_eof, "read past the certificate");
                return Poll::Ready(None);
            }
            if let Some(signal) = self.waiting.take() {
                signal.send(()).unwrap();
            }
            let tail = std::task::ready!(Pin::new(&mut self.resume).poll(cx)).unwrap();
            self.done = true;
            Poll::Ready(Some(Ok(Frame::data(tail))))
        }
    }
    let (waiting, started) = tokio::sync::oneshot::channel();
    let (resume, tail) = tokio::sync::oneshot::channel();
    let held = HttpBody::new(Held {
        prefix: Some(prefix.into()),
        waiting: Some(waiting),
        resume: tail,
        done: false,
        expect_eof: expected == StatusCode::OK,
    });
    let other = app.clone();
    let task = tokio::spawn(async move { post_bytes(&other, held, expected).await });
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();
    (resume, task)
}

#[tokio::test]
async fn renewal_installs_the_full_126_root_extension() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut signers = [1, 2, 3, 4].map(|s| SigningKey87::from_seed(&[s; 32]).unwrap());
    signers.sort_by_key(|k| Identity::from(k.verifying_key()));
    let witnesses = signers.each_ref().map(|k| k.verifying_key().clone());
    let configured = || Config {
        witnesses: witnesses.to_vec(),
        threshold: 3,
        faults: 1,
        ..config(dir.path())
    };
    let [a, b, c, own] = signers;
    configured().initialize(&witnesses[3])?;
    let mut service = Service::open(own, vec![configured()])?;
    service.clock = || Some(100);
    let app = service.router();
    let (first, mut request, data) = advance(1);
    request.extend(data);
    post_bytes(&app, request, StatusCode::OK).await;

    // Cover [1, 2^63) in ascending heights and [2^63, 2^64 - 1)
    // in descending heights. Distinct synthetic roots expose reordering.
    let mut expected = Frontier::restore(1, &[*first.log_root()])?;
    let mut roots = Vec::new();
    for (i, height) in (0..63).chain((0..63).rev()).enumerate() {
        let root = [i as u8; 64];
        expected.append_subtree(height, root)?;
        roots.extend(root);
    }
    assert_eq!(roots.len(), 8064);
    let target = Body::from_parts(
        first.log_id(),
        u64::MAX,
        expected.root(),
        first.directory_root(),
        first.population().clone(),
    )?;
    let mut renewal = header(&target, u64::MAX, true);
    let signed_end = renewal.len() - 1;
    renewal.extend(1u64.to_be_bytes());
    renewal.extend_from_within(8..signed_end);
    renewal.push(0xe0);
    for signer in [a, b, c] {
        renewal.extend(1u64.to_be_bytes());
        renewal.extend(
            signer
                .sign(&target.timestamped(1), Body::WITNESS_CONTEXT)
                .unwrap(),
        );
    }
    let last = roots.pop().unwrap();
    renewal.extend(roots);
    let (resume, task) = stalled(&app, renewal, StatusCode::OK).await;
    resume.send(Bytes::from(vec![last])).unwrap();
    let reply = task.await.unwrap();
    target.verify_reply(&witnesses[3], CosignResponse::parse(&reply)?)?;
    drop(app);
    let reopened = configured().open(&witnesses[3])?;
    assert_eq!(reopened.record().body, target);
    assert_eq!(reopened.record().frontier, expected);
    Ok(())
}

#[tokio::test]
async fn advance_during_a_stalled_request() {
    let root = tempfile::tempdir().unwrap();
    setup(root.path());
    let app = router(root.path(), || Some(100));
    let (_, mut header, data) = advance(2);
    let (resume, task) = stalled(&app, header.clone(), StatusCode::OK).await;
    header.extend(data);
    let reply = post_bytes(&app, header, StatusCode::OK).await;
    // The stale request is now an opaque duplicate, even though the
    // bytes remaining in it would never pass direct validation.
    resume.send(Bytes::from_static(b"bad")).unwrap();
    assert_eq!(task.await.unwrap(), reply);
}

#[tokio::test]
async fn partial_advance_supersedes_a_stalled_invalid_certificate() -> Result<()> {
    let mut signers = [key(), SigningKey87::from_seed(&[6; 32]).unwrap()];
    signers.sort_by_key(|k| Identity::from(k.verifying_key()));
    let (base, _, _) = advance(2);
    let mut proof = header(&base, 2, true);
    let end = proof.len() - 1;
    proof.extend(0u64.to_be_bytes());
    proof.extend_from_within(8..end);
    proof.push(0xc0);
    let replies = proof.len();
    for signer in &signers {
        proof.extend(100u64.to_be_bytes());
        proof.extend(
            signer
                .sign(&base.timestamped(100), Body::WITNESS_CONTEXT)
                .unwrap(),
        );
    }
    let (current, mut partial, data) = advance(1);
    partial.extend(data);
    for i in 0..2 {
        let root = tempfile::tempdir()?;
        let config = Config {
            witnesses: signers.iter().map(|k| k.verifying_key().clone()).collect(),
            threshold: 2,
            ..config(root.path())
        };
        config.initialize(key().verifying_key())?;
        let mut service = Service::open(key(), vec![config])?;
        service.clock = || Some(100);
        let app = service.router();
        // Exercise both the deferred local signature and a peer signature.
        let mut invalid = proof.clone();
        invalid[replies + i * CosignResponse::SIZE + 8] ^= 1;
        post_bytes(&app, invalid.clone(), INVALID).await;
        let last = invalid.pop().unwrap();
        let (resume, task) = stalled(&app, invalid, StatusCode::CONFLICT).await;
        let reply = post_bytes(&app, partial.clone(), StatusCode::OK).await;
        resume.send(Bytes::from(vec![last])).unwrap();
        assert_eq!(task.await.unwrap().as_ref(), &1u64.to_be_bytes());
        assert_eq!(
            post_bytes(&app, header(&current, 1, false), StatusCode::OK).await,
            reply
        );
    }
    Ok(())
}

#[tokio::test]
async fn self_signature_rechecks_durable_progress_after_a_stalled_certificate() {
    static NOW: AtomicU64 = AtomicU64::new(40);
    let genesis = header(&Body::genesis(LOG.verifying_key()), 0, false);
    let (base, mut direct, data) = advance(2);
    let mut proof = header(&base, 2, true);
    proof.extend(0u64.to_be_bytes());
    proof.extend(&direct[8..direct.len() - 1]); // signed base
    proof.push(0x80); // this witness is the single signer
    proof.extend(100u64.to_be_bytes());
    proof.extend(
        key()
            .sign(&base.timestamped(100), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let last = proof.pop().unwrap();
    direct.extend(data);

    let (intermediate, mut partial, data) = advance(1);
    partial.extend(data);
    for (current, request) in [
        (&base, direct),
        (&Body::genesis(LOG.verifying_key()), genesis.clone()),
        (&intermediate, partial),
    ] {
        let caught_up = current == &base;
        let root = tempfile::tempdir().unwrap();
        setup(root.path());
        NOW.store(40, Ordering::SeqCst);
        let app = router(root.path(), || Some(NOW.load(Ordering::SeqCst)));
        post_bytes(&app, genesis.clone(), StatusCode::OK).await;
        let expected = if caught_up {
            StatusCode::OK
        } else {
            UNAVAILABLE
        };
        // The initial assessment requires a proof from zero. Pause one byte
        // before the witness can process its own signature.
        let (resume, task) = stalled(&app, proof.clone(), expected).await;
        NOW.store(100, Ordering::SeqCst);
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            post_bytes(&app, request, StatusCode::OK),
        )
        .await
        .unwrap();
        assert_eq!(CosignResponse::parse(&reply).unwrap().timestamp(), 100);
        let mut suffix = vec![last];
        if caught_up {
            // The redundant proof still occupies one root for [0, 2).
            // Its contents must now be ignored.
            suffix.extend([0; 64]);
        }
        resume.send(suffix.into()).unwrap();
        let resumed = task.await.unwrap();
        if caught_up {
            assert_eq!(resumed, reply);
        }
        drop(app);
        let app = router(root.path(), || Some(100));
        if caught_up {
            assert_eq!(
                post_bytes(&app, header(&base, 2, false), StatusCode::OK).await,
                reply
            );
        } else {
            // Neither a renewal at zero nor an advance to one explains
            // our signature at two, even if the starting size is stale.
            // Halt before polling for roots and refuse even the cached reply.
            post_bytes(
                &app,
                header(current, current.tree_size(), false),
                UNAVAILABLE,
            )
            .await;
        }
    }
}

#[tokio::test]
async fn interrupted_self_check_and_operator_restore() {
    let dir = tempfile::tempdir().unwrap();
    setup(dir.path());
    let config_a = config(dir.path());
    let sk = key();
    let own = sk.verifying_key();
    let genesis = config_a.export(own).unwrap();

    // Independently retained state showing exactly what the missing
    // advance committed, including the cached response.
    let backup = tempfile::tempdir().unwrap();
    setup(backup.path());
    let (target, mut request, data) = advance(1);
    request.extend(data);
    let app = router(backup.path(), || Some(150));
    let reply = post_bytes(&app, request, StatusCode::OK).await;
    drop(app);
    let confirmed = config(backup.path()).export(own).unwrap();

    // Crash after writing the intent, before verifying our own signature.
    let mut storage = config_a.open(own).unwrap();
    let mut pending = storage.record().clone();
    pending.intent = Some((target.clone(), Box::new(*reply.first_chunk().unwrap())));
    storage.commit(pending).unwrap();
    drop(storage);
    let app = router(dir.path(), || Some(151));
    post_bytes(
        &app,
        header(&Body::genesis(LOG.verifying_key()), 0, false),
        UNAVAILABLE,
    )
    .await;
    drop(app);
    assert!(config_a.restore(own, &genesis).is_err());
    let mut wrong = confirmed.clone();
    wrong[0] ^= 1;
    assert!(config_a.restore(own, &wrong).is_err());
    assert!(config_a.open(own).unwrap().record().halted);
    config_a.restore(own, &confirmed).unwrap();
    assert!(config_a.restore(own, &confirmed).is_err());
    let app = router(dir.path(), || Some(151));
    assert_eq!(
        post_bytes(&app, header(&target, 1, false), StatusCode::OK).await,
        reply
    );
}
