use super::*;
use crate::{
    storage::log::{self, Limits, Log, Publisher},
    validating,
};
use actual_trash_keys::{Identity, SigningRequest, certificate::CosignResponse};
use axum::{
    Extension,
    body::{Bytes, to_bytes},
    http::Version,
    routing::get,
};
use hyper_util::rt::TokioExecutor;
use rustls::{NamedGroup, ProtocolVersion};
use tokio::{sync::oneshot, time::sleep};
use verified_garbage::mldsa87::SigningKey87;

fn fixture(name: &str) -> Vec<u8> {
    let data = include_str!("../../../vectors/https.txt")
        .lines()
        .find_map(|s| s.strip_prefix(&format!("{name} = ")))
        .unwrap();
    (0..data.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&data[i..i + 2], 16).unwrap())
        .collect()
}

async fn listener(version: Version) -> (Listener, Endpoint, Option<TcpListener>) {
    let mut config = acceptor(&fixture("chain"), &fixture("key"))
        .unwrap()
        .config()
        .as_ref()
        .clone();
    if version == Version::HTTP_11 {
        config.alpn_protocols.remove(0);
    }
    let address = "127.0.0.1:0".parse().unwrap();
    let mut listener = Listener::bind(address, Some(TlsAcceptor::from(Arc::new(config))))
        .await
        .unwrap();
    let url: Endpoint = format!("https://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    // Make only the selected transport reachable at the original port.
    let guard = if version == Version::HTTP_3 {
        Some(std::mem::replace(
            &mut listener.tcp,
            TcpListener::bind(address).await.unwrap(),
        ))
    } else {
        listener.quic = None;
        None
    };
    (listener, url, guard)
}

#[tokio::test]
async fn reuse_is_scoped_to_a_session_and_shutdown_closes_idle_connections() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let client = connector(&fixture("ca")).unwrap();
        let router = Router::new().route(
            "/",
            get(|Extension(peer): Extension<SocketAddr>| async move { peer.to_string() }),
        );
        let (stop, wait) = oneshot::channel();
        let (listener, url, _tcp) = listener(version).await;
        let task = tokio::spawn(listener.serve(router, async { wait.await.unwrap() }));
        let session = url.session(Some(&client));
        let read = |r: Response<actual_trash_https::Incoming>| async move {
            assert_eq!(r.version(), version);
            to_bytes(Body::new(r.into_body()), 100).await.unwrap()
        };
        let request = Request::<Bytes>::default;
        let first = session.request(request(), read).await.unwrap();
        assert_eq!(first, session.request(request(), read).await.unwrap());
        assert_ne!(
            first,
            url.request(Some(&client), request(), read).await.unwrap()
        );
        stop.send(()).unwrap();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn verified_tls13_and_hostname_checks() {
    let server = acceptor(&fixture("chain"), &fixture("key")).unwrap();
    let client = connector(&fixture("ca")).unwrap();
    for host in ["localhost", "other.test"] {
        let (a, b) = tokio::io::duplex(32768);
        let (server, client) = tokio::join!(
            server.accept(a),
            client.connect(host.try_into().unwrap(), b)
        );
        if host == "localhost" {
            assert_eq!(
                client.unwrap().get_ref().1.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            let stream = server.unwrap();
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            assert_eq!(
                stream
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                NamedGroup::X25519MLKEM768
            );
        } else {
            assert!(client.is_err());
        }
    }
}

fn services(
    path: &std::path::Path,
    publish_genesis: bool,
) -> (Arc<Log>, SigningKey87, Identity, Router) {
    let (config, key, witness) = log::fixture(path);
    let pair = validating::Config {
        log: config.log.clone(),
        witnesses: config.witnesses.clone(),
        threshold: config.threshold,
        faults: config.faults,
        primary: path.join("witness"),
        independent: path.join("witness.guard"),
    };
    pair.initialize(witness.verifying_key()).unwrap();
    config.initialize().unwrap();
    let log = Arc::new(Log::open(config).unwrap());
    let id = Identity::from(witness.verifying_key());
    if publish_genesis {
        let genesis = log.prepare(&key, false).unwrap().unwrap();
        assert!(
            log.collect(&genesis.body, id, &log::reply(&genesis.body, &witness, 1))
                .unwrap()
        );
    }
    let router = validating::Service::open(witness, vec![pair])
        .unwrap()
        .router();
    (log, key, id, router)
}

#[tokio::test]
async fn slow_renewal_survives_idle_checks() {
    let dir = tempfile::tempdir().unwrap();
    let (log, key, id, router) = services(dir.path(), true);
    let before = log.snapshot().unwrap().unwrap();
    let router = router.layer(axum::middleware::from_fn(
        |req: Request, next: axum::middleware::Next| async move {
            sleep(Duration::from_millis(75)).await;
            next.run(req).await
        },
    ));
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let publisher = Publisher::new(log.clone(), key, [(id, url)].into(), None).unwrap();
    let worker = tokio::spawn(publisher.run(Duration::from_millis(10)));
    timeout(Duration::from_secs(5), async {
        loop {
            let latest = log.snapshot().unwrap().unwrap();
            assert_eq!(latest.body(), before.body());
            if latest.certificate() != before.certificate() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    server.abort();
}

#[tokio::test]
async fn http3_log_and_witness_routes() {
    let dir = tempfile::tempdir().unwrap();
    let (log, key, id, router) = services(dir.path(), false);
    let router = Router::new()
        .nest("/log", log::router(log.clone(), None, Limits::default()))
        .nest("/witness", router);
    let (listener, url, _tcp) = listener(Version::HTTP_3).await;
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let tls = connector(&fixture("ca")).unwrap();
    let session = url.session(Some(&tls));
    let send = |request| {
        session.request(request, |r| async {
            assert_eq!(r.version(), Version::HTTP_3);
            let date = r.headers().get("date").expect("HTTP/3 origin date");
            httpdate::parse_http_date(date.to_str().unwrap()).unwrap();
            let (parts, body) = r.into_parts();
            Response::from_parts(parts, to_bytes(Body::new(body), 100_000).await.unwrap())
        })
    };
    let post = |path: &'static str, data: Vec<u8>| {
        send(
            Request::post(path)
                .header("content-type", "application/octet-stream")
                .body(Bytes::from(data))
                .unwrap(),
        )
    };
    let read = |req: axum::http::request::Builder| send(req.body(Bytes::new()).unwrap());

    let owner = SigningKey87::from_seed(&[13; 32]).unwrap();
    let req = SigningRequest::publish(owner.verifying_key(), None, None).unwrap();
    let signature = owner.sign(req.message(), req.context()).unwrap();
    let event = req.finish(&signature).unwrap();
    let submitted = post("/log/submit/event", event.clone()).await.unwrap();
    assert_eq!(submitted.status(), 200);
    assert!(submitted.body().is_empty());
    assert_eq!(submitted.headers()["cache-control"], "no-store");
    let interval = "/log/events/0/1";
    let checkpoint = "/log/checkpoint";
    assert_eq!(read(Request::get(checkpoint)).await.unwrap().status(), 404);
    for size in 0..=1 {
        assert_eq!(read(Request::get(interval)).await.unwrap().status(), 404);
        let round = log.prepare(&key, false).unwrap().unwrap();
        assert_eq!(round.body.tree_size(), size);
        let cosign = |probe| {
            let request = log.request(&round, None, probe).unwrap().unwrap();
            post("/witness/cosign", request.to_vec())
        };
        if size == 1 {
            let stale = cosign(true).await.unwrap();
            assert_eq!(stale.status(), 409);
            assert_eq!(stale.body().as_ref(), &0u64.to_be_bytes());
        }
        let signed = cosign(false).await.unwrap();
        assert_eq!(signed.status(), 200);
        assert_eq!(signed.headers()["cache-control"], "no-store");
        assert_eq!(signed.body().len(), CosignResponse::SIZE);
        let retry = cosign(true).await.unwrap();
        assert_eq!(retry.status(), 200);
        assert_eq!(retry.body(), signed.body());
        assert!(log.collect(&round.body, id, signed.body()).unwrap());
        let latest = read(Request::get(checkpoint)).await.unwrap();
        assert_eq!(latest.status(), 200);
        assert_eq!(
            latest.body().as_ref(),
            log.snapshot().unwrap().unwrap().certificate()
        );
    }
    let full = read(Request::get(interval)).await.unwrap();
    assert_eq!(full.status(), 200);
    assert_eq!(full.body().as_ref(), event);
    assert!(
        full.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    let head = read(Request::head(interval)).await.unwrap();
    assert_eq!(
        head.headers()["content-length"],
        full.body().len().to_string()
    );
    assert!(head.body().is_empty());
    let range = read(Request::get(interval).header("range", "bytes=7-"))
        .await
        .unwrap();
    assert_eq!(range.status(), 200);
    assert_eq!(range.body(), full.body());
    assert_eq!(
        read(Request::get("/witness/checkpoint"))
            .await
            .unwrap()
            .status(),
        404
    );
    server.abort();
}

#[tokio::test]
async fn http3_delivers_early_errors_during_large_uploads() {
    use axum::routing::post;
    use http_body_util::BodyExt;

    const HINT: [u8; 8] = 10_000u64.to_be_bytes();
    const SIZE: usize = 256 * 1024;
    let (calls, mut received) = tokio::sync::mpsc::unbounded_channel();
    let router = Router::new().route(
        "/{path}",
        post(
            move |Extension(peer): Extension<SocketAddr>, request: Request| async move {
                let (parts, mut body) = request.into_parts();
                let (held, response) = match parts.uri.path() {
                    "/conflict" => {
                        // Keep the unread tail open until the response has been sent.
                        // The upload cannot fit in the server's 64 KiB stream window.
                        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
                        assert!(!first.is_empty() && first.len() < SIZE);
                        (
                            Some(body),
                            (StatusCode::CONFLICT, HINT.to_vec()).into_response(),
                        )
                    }
                    "/reject" => (None, StatusCode::PAYLOAD_TOO_LARGE.into_response()),
                    "/accept" => {
                        assert_eq!(to_bytes(body, SIZE).await.unwrap().len(), SIZE);
                        (None, StatusCode::OK.into_response())
                    }
                    _ => unreachable!(),
                };
                calls.send((peer, held)).unwrap();
                response
            },
        ),
    );
    let (listener, url, _tcp) = listener(Version::HTTP_3).await;
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let tls = connector(&fixture("ca")).unwrap();
    let session = url.session(Some(&tls));
    let mut peer = None;
    for (path, status, expected) in [
        ("/conflict", StatusCode::CONFLICT, HINT.as_slice()),
        ("/reject", StatusCode::PAYLOAD_TOO_LARGE, &[]),
        ("/accept", StatusCode::OK, &[]),
    ] {
        let request = Request::post(path)
            .header("content-length", SIZE)
            .body(Bytes::from(vec![1; SIZE]))
            .unwrap();
        let send = session.request(request, |response| async move {
            assert_eq!(response.version(), Version::HTTP_3);
            assert_eq!(response.status(), status);
            to_bytes(Body::new(response.into_body()), 8).await.unwrap()
        });
        let reply = timeout(Duration::from_secs(3), send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.as_ref(), expected);
        let (source, _held) = received.try_recv().unwrap();
        assert_eq!(*peer.get_or_insert(source), source);
        assert!(received.is_empty());
    }
    server.abort();
}

#[tokio::test]
async fn http3_rejects_wrong_lengths_and_enforces_reader_limits() {
    let router = Router::new()
        .route(
            "/short",
            get(|| async { ([("content-length", "4")], "abc") }),
        )
        .route(
            "/long",
            get(|| async { ([("content-length", "2")], "abc") }),
        )
        .route("/valid", get(|| async { "abc" }));
    let (listener, url, _tcp) = listener(Version::HTTP_3).await;
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let tls = connector(&fixture("ca")).unwrap();
    let get = |path: &'static str, limit| {
        url.exchange(&tls, Request::get(path).body(Bytes::new()).unwrap(), limit)
    };
    assert_eq!(get("/valid", 3).await.unwrap().body(), "abc");
    assert!(get("/short", 4).await.is_err());
    assert!(get("/long", 4).await.is_err());
    assert!(
        get("/valid", 2)
            .await
            .unwrap_err()
            .is::<http_body_util::LengthLimitError>()
    );
    server.abort();
}

#[tokio::test]
async fn racing_transports_dispatches_a_post_only_once() {
    use axum::routing::post;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let router = Router::new().route(
        "/",
        post(move |body: Bytes| async move {
            count.fetch_add(1, Ordering::Relaxed);
            body
        }),
    );
    let tls = acceptor(&fixture("chain"), &fixture("key")).unwrap();
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), Some(tls))
        .await
        .unwrap();
    let url: Endpoint = format!("https://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let (stop, wait) = oneshot::channel();
    let task = tokio::spawn(listener.serve(router, async { wait.await.unwrap() }));
    let untrusted = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let untrusted = tokio_rustls::TlsConnector::from(Arc::new(untrusted));
    let rejected = Request::post("/")
        .body(Bytes::from_static(b"private"))
        .unwrap();
    assert!(url.exchange(&untrusted, rejected, 10).await.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);

    let tls = connector(&fixture("ca")).unwrap();
    let request = Request::post("/")
        .body(Bytes::from_static(b"event"))
        .unwrap();
    // Fail after the server received the POST. The other transport must not retry it.
    let error = url.exchange(&tls, request, 4).await.unwrap_err();
    assert!(error.is::<http_body_util::LengthLimitError>());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn plaintext_leaves_udp_free_and_tls_requires_both_ports() {
    let address = "127.0.0.1:0".parse().unwrap();
    let listener = Listener::bind(address, None).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _udp = tokio::net::UdpSocket::bind(addr).await.unwrap();
    drop(listener);
    let tls = acceptor(&fixture("chain"), &fixture("key")).unwrap();
    let err = Listener::bind(addr, Some(tls)).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
}

#[tokio::test(start_paused = true)]
async fn stalled_http2_response_releases_its_permit_while_another_stream_progresses() {
    use http_body_util::BodyExt;
    use hyper::client::conn::http2;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    const CHUNK: usize = 65536;
    struct Buffer {
        data: Vec<u8>,
        _permit: OwnedSemaphorePermit,
    }
    impl AsRef<[u8]> for Buffer {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }

    // Stop one byte short of the last frame, then in the middle of a body.
    for size in [CHUNK, 4 * CHUNK] {
        let slots = Arc::new(Semaphore::new(1));
        let pool = slots.clone();
        let router = Router::new()
            .route(
                "/stalled",
                get(move || async move {
                    Bytes::from_owner(Buffer {
                        data: vec![1; size],
                        _permit: pool.try_acquire_owned().unwrap(),
                    })
                }),
            )
            .route("/active", get(|| async { vec![2u8; 4 * CHUNK] }));
        let (server, peer) = tokio::io::duplex(8192);
        let (_stop, wait) = watch::channel(());
        let task = tokio::spawn(serve_tcp(
            auto::Builder::new(StreamExecutor).http2_only(),
            server,
            "127.0.0.1:80".parse().unwrap(),
            router,
            wait,
        ));
        let (mut client, connection) = http2::Builder::new(TokioExecutor::new())
            .initial_stream_window_size(65535)
            .initial_connection_window_size(1024 * 1024)
            .handshake(TokioIo::new(peer))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);
        let request = |uri: &'static str| Request::get(uri).body(Body::empty()).unwrap();
        let stalled = client
            .send_request(request("http://localhost/stalled"))
            .await
            .unwrap();
        assert_eq!(stalled.status(), 200);
        assert_eq!(slots.available_permits(), 0);
        let mut active = client
            .send_request(request("http://localhost/active"))
            .await
            .unwrap()
            .into_body();
        // Read 64 KiB every 12 s and never read the other response.
        let mut received = 0;
        for window in 1..=4 {
            sleep(Duration::from_secs(12)).await;
            assert_eq!(slots.available_permits(), usize::from(window >= 3));
            while received < window * CHUNK {
                let data = active.frame().await.unwrap().unwrap().into_data().unwrap();
                assert!(data.iter().all(|&n| n == 2));
                received += data.len();
            }
        }
        assert!(active.collect().await.unwrap().to_bytes().is_empty());
        drop(stalled);
        driver.abort();
        task.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn slow_upload_extends_both_stream_and_connection_deadlines() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let chunk = vec![42; 65536];
    for stalled in [false, true] {
        let (server, mut peer) = tokio::io::duplex(8192);
        let (_stop, wait) = watch::channel(());
        let task = tokio::spawn(serve_tcp(
            auto::Builder::new(StreamExecutor).http1_only(),
            server,
            "127.0.0.1:80".parse().unwrap(),
            Router::new().route("/", axum::routing::post(|body: Bytes| async move { body })),
            wait,
        ));
        peer.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 196608\r\nConnection: close\r\n\r\n").await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(12)).await;
            if stalled {
                let _ = peer.write_all(&[42]).await;
            } else {
                peer.write_all(&chunk).await.unwrap();
            }
        }
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        task.await.unwrap();
        if stalled {
            assert!(reply.is_empty() || reply.starts_with(b"HTTP/1.1 408"));
        } else {
            assert!(reply.starts_with(b"HTTP/1.1 200"));
            assert!(reply.ends_with(&chunk.repeat(3)));
        }
    }
}
