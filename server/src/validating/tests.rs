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

#[tokio::test]
async fn advance_during_a_stalled_request() {
    use hyper::body::Frame;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    struct Held {
        header: Option<Bytes>,
        waiting: Option<tokio::sync::oneshot::Sender<()>>,
        resume: tokio::sync::oneshot::Receiver<Bytes>,
        done: bool,
    }
    impl hyper::body::Body for Held {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<std::result::Result<Frame<Bytes>, Self::Error>>> {
            if let Some(bytes) = self.header.take() {
                return Poll::Ready(Some(Ok(Frame::data(bytes))));
            }
            if self.done {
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
    let root = tempfile::tempdir().unwrap();
    setup(root.path());
    let app = router(root.path(), || Some(100));
    let (_, mut header, data) = advance(2);
    let (waiting, started) = tokio::sync::oneshot::channel();
    let (resume, tail) = tokio::sync::oneshot::channel();
    let held = HttpBody::new(Held {
        header: Some(header.clone().into()),
        waiting: Some(waiting),
        resume: tail,
        done: false,
    });
    let other = app.clone();
    let task = tokio::spawn(async move { post_bytes(&other, held, StatusCode::OK).await });
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();
    header.extend(data);
    let reply = post_bytes(&app, header, StatusCode::OK).await;
    // The stale request is now an opaque duplicate, even though the
    // bytes remaining in it would never pass direct validation.
    resume.send(Bytes::from_static(b"bad")).unwrap();
    assert_eq!(task.await.unwrap(), reply);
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
