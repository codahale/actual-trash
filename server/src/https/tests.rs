use super::*;
use axum::{
    Extension,
    body::{Bytes, to_bytes},
    http::Version,
    routing::get,
};
use rustls::{NamedGroup, ProtocolVersion};
use tokio::sync::oneshot;

fn fixture(name: &str) -> Vec<u8> {
    let data = include_str!("../../../vectors/https.txt")
        .lines()
        .chain(include_str!("../../../vectors/checkpoints.txt").lines())
        .chain(include_str!("../../../vectors/key-events.txt").lines())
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

#[tokio::test]
async fn slow_renewal_survives_idle_checks_but_yields_to_growth() {
    use crate::{LogService, WitnessService, provision, publication::Publisher};
    use actual_trash_keys::Identity;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _workers = crate::service::TEST_WORKERS.read().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let signer = |name| provision::signing_key(fixture(name).as_slice(), None).unwrap();
    let log_key = signer("log_seed");
    let key = signer("w0_seed");
    let pin = key.verifying_key().clone();
    let witness = WitnessService::new(
        key,
        vec![(log_key.verifying_key().clone(), path.join("witness"))],
        path.to_owned(),
    )
    .unwrap();
    witness.initialize().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let stalled = Arc::new(Notify::new());
    let signal = stalled.clone();
    let router = witness.router().unwrap().layer(axum::middleware::from_fn(
        move |req: Request, next: axum::middleware::Next| {
            let attempt = requests.fetch_add(1, Ordering::Relaxed);
            let signal = signal.clone();
            async move {
                match attempt {
                    0 => sleep(Duration::from_millis(75)).await,
                    1 => {
                        signal.notify_one();
                        std::future::pending::<()>().await;
                    }
                    _ => (),
                }
                next.run(req).await
            }
        },
    ));
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let log = Arc::new(
        LogService::new(path.join("log"), log_key, vec![(pin.clone(), url)], 1, 0).unwrap(),
    );
    log.initialize().unwrap();
    let mut store = log.connect().unwrap();
    store
        .begin(|_, _| fixture("log_0").try_into().ok())
        .unwrap();
    assert!(
        store
            .accept(Identity::from(&pin), &fixture("w0_0"))
            .unwrap()
    );
    let before = store.get("/checkpoint").unwrap();
    let run = || {
        tokio::spawn(
            Publisher::new(log.clone(), None)
                .unwrap()
                .run(Duration::from_millis(10)),
        )
    };
    timeout(Duration::from_secs(5), async {
        let idle = run();
        while store.get("/checkpoint").unwrap() == before {
            sleep(Duration::from_millis(10)).await;
        }
        idle.abort();
        let _ = idle.await;
        let active = run();
        stalled.notified().await;
        store.submit(&fixture("initial")).unwrap();
        while store.publisher().unwrap().published().unwrap().tree_size() == 0 {
            sleep(Duration::from_millis(10)).await;
        }
        active.abort();
    })
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn http3_log_and_witness_routes() {
    use crate::{LogService, WitnessService, provision};
    let _workers = crate::service::TEST_WORKERS.read().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let signer = |name| provision::signing_key(fixture(name).as_slice(), None).unwrap();
    let log =
        Arc::new(LogService::new(path.join("log"), signer("log_seed"), vec![], 0, 0).unwrap());
    log.initialize().unwrap();
    let witness = WitnessService::new(
        signer("w0_seed"),
        vec![(
            provision::verifying_key(fixture("log_vk").as_slice()).unwrap(),
            path.join("witness"),
        )],
        path.to_owned(),
    )
    .unwrap();
    witness.initialize().unwrap();
    let router = Router::new()
        .nest("/log", log.router().unwrap())
        .nest("/witness", witness.router().unwrap());
    let (listener, url, _tcp) = listener(Version::HTTP_3).await;
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let tls = connector(&fixture("ca")).unwrap();
    let session = url.session(Some(&tls));
    let send = |request| {
        session.request(request, |r| async {
            assert_eq!(r.version(), Version::HTTP_3);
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

    let event = fixture("initial");
    let submitted = post("/log/submit/event", event.clone()).await.unwrap();
    assert_eq!(submitted.status(), 200);
    assert_eq!(submitted.headers()["cache-control"], "no-store");
    let tile = "/log/tile/entries/0.p/1";
    let full = read(Request::get(tile)).await.unwrap();
    assert_eq!(full.status(), 200);
    assert!(full.body().ends_with(&event));
    let head = read(Request::head(tile)).await.unwrap();
    assert_eq!(
        head.headers()["content-length"],
        full.body().len().to_string()
    );
    assert!(head.body().is_empty());
    let conditional = read(Request::get(tile).header("if-none-match", &full.headers()["etag"]))
        .await
        .unwrap();
    assert_eq!(conditional.status(), 304);
    assert!(conditional.body().is_empty());
    let range = read(Request::get(tile).header("range", "bytes=7-"))
        .await
        .unwrap();
    assert_eq!(range.status(), 206);
    assert_eq!(range.body(), &full.body().slice(7..));

    let cosign = |name| post("/witness/cosign", fixture(name));
    assert_eq!(cosign("cosign_request").await.unwrap().status(), 200);
    let stale = cosign("cosign_request").await.unwrap();
    assert_eq!(stale.status(), 409);
    assert_eq!(stale.body().as_ref(), fixture("stale_reply"));
    let retry = cosign("retry_request").await.unwrap();
    assert_eq!(retry.status(), 200);
    let checkpoint = format!(
        "/witness{}",
        String::from_utf8(fixture("witness_path")).unwrap()
    );
    let latest = url
        .exchange(
            &tls,
            Request::get(checkpoint)
                .header("cache-control", "no-store")
                .body(Bytes::new())
                .unwrap(),
            0,
        )
        .await
        .unwrap();
    assert_eq!(latest.version(), Version::HTTP_3);
    assert_eq!(latest.headers()["cache-control"], "no-store");
    assert_eq!(latest.status(), 404);
    assert_eq!(retry.body().len(), 4635);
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
