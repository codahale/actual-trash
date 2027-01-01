use super::super::{fixture, reply};
use super::*;
use actual_trash_keys::{Identity, SigningRequest};
use axum::{
    body::Body,
    http::{Method, header::CONTENT_ENCODING},
};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

fn signed(seed: u8, revoke: bool) -> Vec<u8> {
    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let request = if revoke {
        SigningRequest::revoke(key.verifying_key())
    } else {
        SigningRequest::publish(key.verifying_key(), None, None).unwrap()
    };
    let signature = key.sign(request.message(), request.context()).unwrap();
    request.finish(&signature).unwrap()
}

fn submission(raw: &[u8]) -> Request {
    Request::post("/submit/event")
        .extension("127.0.0.1".parse::<IpAddr>().unwrap())
        .header(CONTENT_TYPE, BINARY)
        .body(Body::from(raw.to_vec()))
        .unwrap()
}

async fn send(router: &Router, request: Request, status: u16) -> Response {
    let reply = router.clone().oneshot(request).await.unwrap();
    assert_eq!(reply.status(), status);
    assert_eq!(reply.headers()[CACHE_CONTROL], "no-store");
    reply
}

async fn accepted(router: &Router, raw: &[u8]) {
    let reply = send(router, submission(raw), 200).await;
    assert!(to_bytes(reply.into_body(), 0).await.unwrap().is_empty());
}

#[test]
fn attempt_window_is_bounded_and_canonical() -> Result<()> {
    let limits = Limits {
        window_seconds: NonZeroU32::new(10).unwrap(),
        per_ip: NonZeroU32::new(1),
        ..Limits::default()
    };
    let mut attempts = Attempts::default();
    let ip = "127.0.0.1".parse().unwrap();
    let mapped = "::ffff:127.0.0.1".parse().unwrap();
    attempts.check(ip, limits, 11)?;
    assert!(matches!(
        attempts.check(mapped, limits, 0),
        Err(Error::RateLimited(20))
    ));
    attempts.check(mapped, limits, 20)?;
    for i in 0..=PEERS {
        attempts.check(std::net::Ipv4Addr::from(i as u32).into(), limits, 21)?;
    }
    assert_eq!(attempts.order.len(), PEERS);
    assert_eq!(attempts.counts.len(), PEERS);
    attempts.check(ip, limits, 21)?;
    Ok(())
}

#[test]
fn atomic_limits_survive_restart_and_clock_regression() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        window_seconds: NonZeroU32::new(10).unwrap(),
        per_identity: NonZeroU32::new(1),
        publications: NonZeroU32::new(2),
        revocations: NonZeroU32::new(1),
        ..Limits::default()
    };
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config.clone())?;
    let admit = |log: &Log, bytes: &[u8], now| {
        let verified = Event::parse(bytes).unwrap().verify().unwrap();
        log.admit(&verified, limits, now)
    };
    let first = signed(4, false);
    let second = signed(4, false);
    assert_ne!(first, second);
    assert_eq!(admit(&log, &first, 10)?, 0);
    assert_eq!(admit(&log, &signed(4, true), 10)?, 1);
    drop(log);
    let log = Log::open(config)?;
    assert_eq!(admit(&log, &first, 11)?, 0);
    assert!(matches!(
        admit(&log, &second, 0),
        Err(Error::RateLimited(20))
    ));
    assert_eq!(admit(&log, &signed(5, false), 18)?, 2);
    assert!(matches!(
        admit(&log, &signed(6, false), 19),
        Err(Error::RateLimited(1))
    ));
    assert!(matches!(
        admit(&log, &signed(7, true), 19),
        Err(Error::RateLimited(1))
    ));
    assert_eq!(admit(&log, &second, 20)?, 3);
    assert_eq!(admit(&log, &signed(7, true), 20)?, 4);
    Ok(())
}

#[tokio::test]
async fn direct_revocation_has_separate_capacity_and_budget() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config)?);
    let token = || SubmissionToken::read(&[b'a'; 64][..]).unwrap();
    let limits = Limits {
        window_seconds: NonZeroU32::MAX,
        per_ip: NonZeroU32::new(1),
        ..Limits::default()
    };
    let access = Arc::new(Access::new(
        log.clone(),
        Some(token()),
        limits,
        Queue::new(Log::DEFAULT_GROUP_SIZE, Log::DEFAULT_GROUP_DELAY)?,
    ));
    let app = access.clone().router();
    let publication = signed(7, false);
    let response = send(&app, submission(&publication), 401).await;
    assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
    let mut req = submission(&publication);
    token().attach(&mut req);
    let response = send(&app, req, 429).await;
    assert!(
        response.headers()[RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    let _busy = access.publish.workers.try_acquire_many(16).unwrap();
    send(&app, submission(&publication), 503).await;
    let direct = signed(9, true);
    accepted(&app, &direct).await;
    send(&app, submission(&direct), 429).await;
    let app = router(
        log,
        Some(token()),
        Limits {
            window_seconds: NonZeroU32::MAX,
            revocations: NonZeroU32::new(1),
            ..Limits::default()
        },
    );
    let mut req = submission(&publication);
    token().attach(&mut req);
    send(&app, req, 200).await;
    let first = signed(8, true);
    accepted(&app, &first).await;
    accepted(&app, &first).await;
    send(&app, submission(&signed(10, true)), 429).await;
    Ok(())
}

#[tokio::test]
async fn early_rejections_charge_only_peer_attempts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let token = || SubmissionToken::read(&[b'a'; 64][..]).unwrap();
    let app = router(
        log,
        Some(token()),
        Limits {
            window_seconds: NonZeroU32::MAX,
            per_ip: NonZeroU32::new(1),
            per_identity: NonZeroU32::new(1),
            publications: NonZeroU32::new(1),
            ..Limits::default()
        },
    );
    let authorized = |raw: &[u8], peer: u8| {
        let mut request = submission(raw);
        request
            .extensions_mut()
            .insert(IpAddr::from([127, 0, 0, peer]));
        token().attach(&mut request);
        request
    };
    let valid = signed(7, false);
    let mut invalid = valid.clone();
    *invalid.last_mut().unwrap() ^= 1;
    send(&app, submission(&invalid), 401).await;
    send(&app, authorized(&invalid, 1), 429).await;
    send(&app, authorized(&invalid, 2), 400).await;
    send(&app, authorized(&valid, 3), 200).await;
    drop(app);
    assert_eq!(config.audit(None)?.admitted, 1);
    Ok(())
}

#[tokio::test]
async fn malformed_requests_do_not_charge_identity_limits() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config)?);
    let app = router(
        log,
        None,
        Limits {
            per_identity: NonZeroU32::new(1),
            ..Limits::default()
        },
    );
    let raw = signed(9, false);
    let mut bad = raw.clone();
    *bad.last_mut().unwrap() ^= 1;
    send(&app, submission(&bad), 400).await;
    bad[0] = 0;
    send(&app, submission(&bad), 400).await;
    send(&app, submission(&raw[1..]), 400).await;
    send(&app, submission(&[raw.as_slice(), &[1]].concat()), 400).await;
    send(&app, submission(&vec![0; Event::MAX_SIZE + 1]), 400).await;
    for (header, value) in [
        (CONTENT_TYPE, "text/plain"),
        (CONTENT_ENCODING, "gzip"),
        (CONTENT_LENGTH, "0"),
    ] {
        let mut request = submission(&raw);
        request
            .headers_mut()
            .insert(header, HeaderValue::from_static(value));
        send(&app, request, 400).await;
    }
    accepted(&app, &raw).await;
    for path in [
        "/events",
        "/events/",
        "/events/0/",
        "/events/3/2",
        "/events/3/3",
        "/events/0/1/2",
        "/events/+1/2",
        "/events/-0/1",
        "/events/%30/1",
        "/events/0/01",
        "/events/00/1",
        "/events/0/1?q",
        "/events/0/18446744073709551616",
        "/checkpoint?bad",
    ] {
        send(&app, Request::get(path).body(Body::empty()).unwrap(), 400).await;
    }
    send(
        &app,
        Request::get("/checkpoint").body(Body::from("x")).unwrap(),
        400,
    )
    .await;
    send(
        &app,
        Request::get("/events/0/18446744073709551615")
            .body(Body::empty())
            .unwrap(),
        404,
    )
    .await;
    send(
        &app,
        Request::post("/checkpoint").body(Body::empty()).unwrap(),
        405,
    )
    .await;
    send(
        &app,
        Request::get("/unrecognized").body(Body::empty()).unwrap(),
        404,
    )
    .await;
    Ok(())
}

async fn representation(router: &Router, path: &str, cache: &str, expected: &[u8]) {
    for method in [Method::GET, Method::HEAD] {
        let request = Request::builder()
            .method(method.clone())
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()[CACHE_CONTROL], cache);
        assert_eq!(response.headers()[CONTENT_TYPE], BINARY);
        assert_eq!(
            response.headers()[CONTENT_LENGTH],
            expected.len().to_string()
        );
        let body = to_bytes(response.into_body(), expected.len())
            .await
            .unwrap();
        if method == Method::HEAD {
            assert!(body.is_empty());
        } else {
            assert_eq!(&body[..], expected);
        }
    }
}

#[tokio::test]
async fn buffered_responses_hold_reader_capacity_until_the_last_slice_drops() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config)?);
    let mut access = Access::new(
        log.clone(),
        None,
        Limits::default(),
        Queue::new(Log::DEFAULT_GROUP_SIZE, Log::DEFAULT_GROUP_DELAY)?,
    );
    access.readers = Arc::new(Semaphore::new(1));
    let app = Arc::new(access).router();
    accepted(&app, &signed(8, false)).await;
    for _ in 0..2 {
        let body = log.prepare(&key, false)?.unwrap().body;
        assert!(log.collect(
            &body,
            Identity::from(witness.verifying_key()),
            &reply(&body, &witness, 2),
        )?);
    }

    for path in ["/events/0/1", "/checkpoint"] {
        let get = || Request::get(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(get()).await.unwrap();
        assert_eq!(response.status(), 200);
        send(&app, get(), 503).await;
        // A transport may retain just a slice after consuming the entire body.
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let last = bytes.slice(bytes.len() - 1..);
        drop(bytes);
        send(&app, get(), 503).await;
        drop(last);
        // Dropping an unread response also returns its permit.
        let unread = app.clone().oneshot(get()).await.unwrap();
        assert_eq!(unread.status(), 200);
    }
    Ok(())
}

#[tokio::test]
async fn published_prefix_only_and_exact_concurrent_retries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let app = router(log.clone(), None, Limits::default());
    let vote = |body| {
        log.collect(
            body,
            Identity::from(witness.verifying_key()),
            &reply(body, &witness, 2),
        )
    };
    let get = |path: &'static str| Request::get(path).body(Body::empty()).unwrap();
    let one = signed(8, false);
    let two = signed(8, false);
    assert_ne!(one, two);
    tokio::join!(accepted(&app, &one), accepted(&app, &one));
    let genesis = log.prepare(&key, false)?.unwrap();
    assert_eq!(genesis.body.tree_size(), 0);
    send(&app, get("/checkpoint"), 404).await;
    send(&app, get("/events/0/1"), 404).await;
    vote(&genesis.body)?;
    let first = log.prepare(&key, false)?.unwrap();
    assert_eq!(first.body.tree_size(), 1);
    accepted(&app, &two).await;
    send(&app, get("/events/0/1"), 404).await;
    vote(&first.body)?;
    let cert = log.snapshot()?.unwrap().certificate().to_vec();
    config.pins()?.verify(&cert)?;
    representation(&app, "/checkpoint", CHECKPOINT, &cert).await;
    representation(&app, "/events/0/1", EVENTS, &one).await;
    send(&app, get("/events/0/2"), 404).await;
    let revoke = signed(8, true);
    accepted(&app, &revoke).await;
    accepted(&app, &two).await;
    let next = log.prepare(&key, false)?.unwrap();
    assert_eq!(next.body.tree_size(), 3);
    vote(&next.body)?;
    representation(&app, "/events/0/1", EVENTS, &one).await;
    representation(&app, "/events/1/2", EVENTS, &two).await;
    representation(&app, "/events/1/3", EVENTS, &[two, revoke].concat()).await;
    drop(app);
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 3);
    Ok(())
}

#[tokio::test]
async fn published_intervals_stay_immutable_across_the_replay_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config)?);
    let app = router(log.clone(), None, Limits::default());
    let publish = |size| -> Result<()> {
        let body = log.prepare(&key, false)?.unwrap().body;
        assert_eq!(body.tree_size(), size);
        assert!(log.collect(
            &body,
            Identity::from(witness.verifying_key()),
            &reply(&body, &witness, 2),
        )?);
        Ok(())
    };
    // Batch the fixture writes around the one admission under test.
    let append = |batch: &[Vec<u8>]| -> Result<()> {
        let mut writer = log.lock()?;
        let mut next = writer.head.clone();
        let tx = log.owned.write()?;
        for raw in batch {
            super::super::events::append(&tx, &mut next.admitted, raw)?;
        }
        writer.commit(tx, next)
    };
    let events: Vec<_> = (0..513).map(|_| signed(8, false)).collect();
    let prefix = events[..255].concat();
    publish(0)?;
    append(&events[..255])?;
    publish(255)?;
    accepted(&app, &events[255]).await;
    representation(&app, "/events/0/255", EVENTS, &prefix).await;
    let request = Request::get("/events/0/256").body(Body::empty()).unwrap();
    send(&app, request, 404).await;

    append(&events[256..])?;
    publish(513)?;
    representation(&app, "/events/0/255", EVENTS, &prefix).await;
    representation(&app, "/events/0/256", EVENTS, &events[..256].concat()).await;
    representation(&app, "/events/255/257", EVENTS, &events[255..257].concat()).await;
    Ok(())
}

#[tokio::test]
async fn uncertain_log_state_rejects_retries_and_new_events() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let app = router(log.clone(), None, Limits::default());
    let first = signed(7, false);
    accepted(&app, &first).await;
    let old = std::fs::read(&config.independent)?;
    let mut altered = old.clone();
    altered[0] ^= 1;
    std::fs::write(&config.independent, altered)?;
    send(&app, submission(&first), 503).await;
    std::fs::write(&config.independent, old)?;
    send(&app, submission(&signed(8, true)), 503).await;
    drop(app);
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 1);
    Ok(())
}

#[tokio::test]
async fn queued_retries_are_bounded_and_leave_room_for_revocations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let queue = Queue::new(2, Duration::from_secs(60))?;
    let publish = signed(7, false);
    let publish = Event::parse(&publish).unwrap().verify().unwrap();
    let revoke = signed(8, true);
    let revoke = Event::parse(&revoke).unwrap().verify().unwrap();
    let push = |event| queue.push(log.clone(), Admission::new(event, Limits::default(), 10));
    let first = push(&publish).unwrap();
    // Cancellation releases the HTTP task, but each queued channel still
    // counts against the bound until the group's outcome is known.
    for _ in 1..queue::PER_LANE {
        drop(push(&publish).unwrap());
    }
    assert!(push(&publish).is_none());
    let direct = push(&revoke).unwrap();
    tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap()?;
    direct.await.unwrap()?;
    let (groups, entries, _) = queue.stats.totals();
    assert_eq!((groups, entries), (1, 2));
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 2);
    Ok(())
}

#[tokio::test]
async fn grouped_retries_preserve_each_window_and_retry_after() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, _, _) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let queue = Queue::new(4, Duration::ZERO)?;
    let limits = Limits {
        publications: NonZeroU32::new(1),
        window_seconds: NonZeroU32::new(10).unwrap(),
        ..Limits::default()
    };
    let first = signed(6, false);
    let first = Event::parse(&first).unwrap().verify().unwrap();
    let next = signed(7, false);
    let next = Event::parse(&next).unwrap().verify().unwrap();
    let push = |event, now| {
        queue
            .push(log.clone(), Admission::new(event, limits, now))
            .unwrap()
    };
    drop(push(&first, 10));
    let denied = push(&next, 10);
    let retry = push(&next, 10);
    let later = push(&next, 11);
    let new_window = push(&next, 20);
    for result in [denied, retry] {
        assert!(matches!(result.await.unwrap(), Err(Error::RateLimited(10))));
    }
    assert!(matches!(later.await.unwrap(), Err(Error::RateLimited(9))));
    new_window.await.unwrap()?;
    let (groups, entries, _) = queue.stats.totals();
    assert_eq!((groups, entries), (1, 4));
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 2);
    Ok(())
}
