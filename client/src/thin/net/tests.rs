use super::*;
use futures_util::stream::{self, StreamExt};
use http_body_util::{Full, StreamBody};
use hyper::{
    Method,
    body::{Frame, Incoming as HttpIncoming},
    header::{AUTHORIZATION, ETAG, LAST_MODIFIED, LOCATION},
    server::conn::http2,
    service::service_fn,
};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{
    convert::Infallible,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{Notify, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());

pub(in crate::thin) fn deployment<'a>(log: &'a str, directory: &'a str) -> Deployment<'a> {
    Deployment {
        log: (LOG.verifying_key(), log),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec![directory],
    }
}

#[test]
fn deployment_and_endpoint_validation() {
    let mut config = deployment("http://log.test", "http://dir.test");
    let network = Network::new(&config, &[]).unwrap();
    assert!(network.directory(&config, 0).is_ok());
    assert!(matches!(
        network.directory(&config, 1),
        Err(Error::Configuration)
    ));
    config.log.1 = "http://other-log.test";
    assert!(matches!(
        network.directory(&config, 0),
        Err(Error::Configuration)
    ));
    config.log.1 = "http://log.test";
    config.directories[0] = "http://other-dir.test";
    assert!(matches!(
        network.directory(&config, 0),
        Err(Error::Configuration)
    ));
    config.directories[0] = "http://dir.test";
    let other = SigningKey87::from_seed(&[8; 32]).unwrap();
    config.witnesses[0] = other.verifying_key();
    assert!(matches!(
        network.directory(&config, 0),
        Err(Error::Configuration)
    ));
    config.witnesses[0] = WITNESS.verifying_key();
    config.directories.push("http://other-dir.test");
    assert!(matches!(
        network.directory(&config, 0),
        Err(Error::Configuration)
    ));
    config.directories.pop();
    config.directories[0] = "https://dir.test";
    assert!(Network::new(&config, &[]).is_err());
    config.directories[0] = "http://dir.test/";
    assert!(Network::new(&config, &[]).is_err());
    config.directories.clear();
    assert!(Network::new(&config, &[]).is_err());
}

pub(in crate::thin) fn binary_response(bytes: impl Into<Bytes>) -> Response<Incoming> {
    let body = Full::new(bytes.into()).map_err(Into::into).boxed_unsync();
    Response::builder()
        .header(CONTENT_TYPE, BINARY)
        .header(ETAG, "\"opaque\"")
        .header(LAST_MODIFIED, "Sun, 01 Jan 2023 00:00:00 GMT")
        .header("set-cookie", "tracking=123")
        .body(body)
        .unwrap()
}

#[tokio::test]
async fn declared_lengths_and_incremental_eof() {
    for (name, value) in [
        (CONTENT_LENGTH, "+3"),
        (CONTENT_LENGTH, "18446744073709551616"),
        (CONTENT_TYPE, "text/html"),
        (CONTENT_ENCODING, "gzip"),
        (CONTENT_RANGE, "bytes 0-2/10"),
    ] {
        let mut response = binary_response("abc");
        response.headers_mut().insert(name, value.parse().unwrap());
        assert!(Input::new(response, true).is_err());
    }
    let mut duplicate = binary_response("abc");
    for _ in 0..2 {
        duplicate
            .headers_mut()
            .append(CONTENT_LENGTH, "3".parse().unwrap());
    }
    assert!(Input::new(duplicate, true).is_err());

    for n in [2, 3, 4] {
        let mut response = binary_response("abc");
        response.headers_mut().insert(CONTENT_LENGTH, n.into());
        let mut input = Input::new(response, true).unwrap();
        assert!(!input.eof().await.unwrap());
        assert!(!input.eof().await.unwrap());
        assert_eq!(input.take(1).await.unwrap(), b"a");
        assert_eq!(input.take(0).await.unwrap(), b"");
        assert_eq!(input.take(2).await.unwrap(), b"bc");
        for _ in 0..2 {
            assert_eq!(input.eof().await.ok(), (n == 3).then_some(true));
        }
    }
    let mut input = Input::new(binary_response("short"), true).unwrap();
    assert!(input.take(6).await.is_err());
    assert!(
        Input::new(binary_response("extra"), true)
            .unwrap()
            .bounded(4)
            .await
            .is_err()
    );
}

type Exchange = (Request<Bytes>, oneshot::Sender<Response<Incoming>>);

pub(in crate::thin) struct Origin {
    pub(in crate::thin) url: String,
    requests: mpsc::UnboundedReceiver<Exchange>,
    _jobs: JoinSet<()>,
}

impl Origin {
    pub(in crate::thin) async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let tx = tx.clone();
                connections.spawn(async move {
                    let service = service_fn(move |req: Request<HttpIncoming>| {
                        let tx = tx.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let req = Request::from_parts(
                                parts,
                                body.collect().await.unwrap().to_bytes(),
                            );
                            let (sender, receiver) = oneshot::channel();
                            tx.send((req, sender)).unwrap();
                            Ok::<_, Infallible>(receiver.await.unwrap())
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), service)
                        .await;
                });
            }
        });
        Self {
            url,
            requests,
            _jobs: jobs,
        }
    }

    pub(in crate::thin) async fn respond(&mut self, path: &str, response: Response<Incoming>) {
        let (req, sender) = self.requests.recv().await.unwrap();
        assert_eq!(req.uri().path_and_query().unwrap().as_str(), path);
        if path.starts_with("/log/") {
            assert_eq!(req.method(), Method::POST);
            assert!(binary(req.headers()));
            assert!(token().accepts(req.headers()));
            assert_eq!(req.body(), &Bytes::from_static(b"signed event"));
        } else {
            assert_eq!(req.method(), Method::GET);
            assert_eq!(req.headers()[ACCEPT_ENCODING], "identity");
            assert!(!req.headers().contains_key(AUTHORIZATION));
            assert!(req.body().is_empty());
        }
        for header in [
            "cookie",
            "range",
            "if-range",
            "if-none-match",
            "if-match",
            "if-modified-since",
            "if-unmodified-since",
            "referer",
            "user-agent",
        ] {
            assert!(!req.headers().contains_key(header));
        }
        sender.send(response).unwrap();
    }

    pub(in crate::thin) async fn exchange<T>(
        &mut self,
        path: &str,
        response: Response<Incoming>,
        request: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        timeout(Duration::from_secs(5), async {
            let (result, ()) = tokio::join!(request, self.respond(path, response));
            result
        })
        .await
        .unwrap()
    }
}

fn token() -> SubmissionToken {
    SubmissionToken::read(&[b'a'; 64][..]).unwrap()
}

#[tokio::test]
async fn directory_reads_and_log_only_submissions() {
    let mut origin = Origin::new().await;
    let log = format!("{}/log", origin.url);
    let dir = format!("{}/directory", origin.url);
    let config = deployment(&log, &dir);
    let network = Network::new(&config, &[])
        .unwrap()
        .with_submission_token(token());
    let session = network.directory(&config, 0).unwrap();
    for status in [200, 206, 304, 307, 429, 503, 200] {
        let mut response = binary_response(if status == 304 { "" } else { "abc" });
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response
            .headers_mut()
            .insert(LOCATION, "/log/checkpoint".parse().unwrap());
        let result = origin
            .exchange(
                "/directory/checkpoint",
                response,
                get(&session, "/checkpoint", 3),
            )
            .await;
        if status == 200 {
            assert_eq!(result.unwrap(), b"abc");
        } else {
            assert!(matches!(result, Err(Error::Http(s)) if s == status));
        }
    }
    for (status, body) in [
        (200, ""),
        (200, "extra"),
        (202, ""),
        (204, ""),
        (307, ""),
        (400, "diagnostic"),
    ] {
        let mut response = binary_response(body);
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response.headers_mut().remove(CONTENT_TYPE);
        response
            .headers_mut()
            .insert(LOCATION, "/directory/checkpoint".parse().unwrap());
        let result = origin
            .exchange(
                "/log/submit/event",
                response,
                network.submit(&config, b"signed event"),
            )
            .await;
        assert_eq!(result.is_ok(), status == 200 && body.is_empty());
    }
}

#[tokio::test]
async fn complete_evidence_is_available_before_a_trailing_error() {
    let mut origin = Origin::new().await;
    let log = format!("{}/log", origin.url);
    let dir = format!("{}/directory", origin.url);
    let config = deployment(&log, &dir);
    let network = Network::new(&config, &[]).unwrap();
    let session = network.directory(&config, 0).unwrap();

    let event = actual_trash_keys::SigningRequest::revoke(LOG.verifying_key());
    let sig = LOG.sign(event.message(), event.context()).unwrap();
    let raw = Bytes::from(event.finish(&sig).unwrap());
    let gate = Arc::new(Notify::new());
    let wait = gate.clone();
    let frames = stream::iter([raw.slice(..1), Bytes::new(), raw.slice(1..)])
        .chain(stream::once(async move {
            wait.notified().await;
            Bytes::from_static(b"!")
        }))
        .map(|bytes| Ok(Frame::data(bytes)));
    let mut response = binary_response("");
    *response.body_mut() = StreamBody::new(frames).boxed_unsync();

    let mut verified = false;
    let result = origin
        .exchange(
            "/directory/bucket",
            response,
            stream(&session, "/bucket", async |input| {
                let bytes = input.take(raw.len()).await?;
                let event = actual_trash_keys::Event::parse(&bytes)?.verify()?;
                verified = event.event().is_revoke();
                gate.notify_one();
                Ok(())
            }),
        )
        .await;
    assert!(verified);
    assert!(matches!(result, Err(Error::InvalidResponse)));
}
