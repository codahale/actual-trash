use super::*;
use crate::thin::{proptest_config as config, vector::Vector};
use actual_trash_keys::{
    Identity,
    certificate::{Body, CosignResponse},
    directory::{Population, Summary},
    tlog::Frontier,
};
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
use proptest::prelude::*;
use scenarios::{CLIENT, check_damage, check_freshening, check_submission, check_sync};
use std::{
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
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

pub(in crate::thin) fn sign_checkpoint(body: &Body) -> Result<Vec<u8>> {
    let signature = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 1u64.to_be_bytes().to_vec();
    reply.extend(
        WITNESS
            .sign(&body.timestamped(1), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let id = Identity::from(WITNESS.verifying_key());
    Ok(deployment("http://log.test", "http://dir.test")
        .pins()?
        .assemble(
            body,
            &signature,
            &[(id, CosignResponse::parse(&reply)?)].into(),
        )?)
}

pub(in crate::thin) const MAP: Vector = Vector(include_str!("../../../../vectors/directory.txt"));

pub(in crate::thin) fn split_checkpoint(name: &str, depth: u16) -> Result<(Vec<u8>, Frontier)> {
    // Pin an independent directory at a split with a synthetic log frontier.
    let root = MAP.bytes::<88>(name);
    let size = 800u64 << (depth - 1);
    let frontier = Frontier::restore(size, &[[1; 64], [2; 64], [3; 64]])?;
    let body = Body::from_parts(
        Identity::from(LOG.verifying_key()),
        frontier.size(),
        frontier.root(),
        Summary::decode(&mut root.as_slice())?,
        Population::new(size, size)?,
    )?;
    Ok((sign_checkpoint(&body)?, frontier))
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

#[tokio::test]
async fn group_response_limits() -> Result<()> {
    use actual_trash_keys::directory::group_proof_limit;
    for (depth, size) in [
        (0, 88),
        (1, 177),
        (5, 2_847),
        (6, 2_937),
        (14, 3_657),
        (18, 4_017),
        (55, 7_347),
    ] {
        let limit = group_proof_limit(depth)?;
        let exact = Input::new(binary_response(vec![0; size]), true)?;
        assert_eq!(exact.bounded(limit).await?.len(), size);
        let extra = Input::new(binary_response(vec![0; size + 1]), true)?;
        assert!(matches!(
            extra.bounded(limit).await,
            Err(Error::InvalidResponse)
        ));
    }
    Ok(())
}

#[tokio::test]
async fn opening_framing_preserves_record_boundaries() -> Result<()> {
    use crate::thin::bucket::read_opening;

    // Empty bitmap at depth 512, then a maximal opening and the next tag.
    let mut full = vec![2, 0];
    full.extend([0xff; 64]);
    full.resize(45_122, 42);
    let bytes = [&[2, 0][..], &full, &[1]].concat();
    let mut input = Input::new(binary_response(bytes), true)?;
    assert_eq!(read_opening(&mut input, 512).await?, [2, 0]);
    assert_eq!(read_opening(&mut input, 0).await?, full);
    assert_eq!(input.take(1).await?, [1]);
    assert!(input.eof().await?);

    for len in [0, 1, 2, 65, 66, full.len() - 1] {
        let mut input = Input::new(binary_response(full[..len].to_vec()), true)?;
        assert!(matches!(
            read_opening(&mut input, 0).await,
            Err(Error::InvalidResponse)
        ));
    }
    // Reject bad depths before the bitmap and bad padding before any siblings.
    for (start, bytes) in [
        (2, vec![0, 1, 42]),
        (0, vec![2, 1, 42]),
        (0, vec![0, 1, 0x81, 42]),
    ] {
        let mut input = Input::new(binary_response(bytes), true)?;
        assert!(matches!(
            read_opening(&mut input, start).await,
            Err(Error::InvalidProof)
        ));
        assert_eq!(input.take(1).await?, [42]);
    }
    Ok(())
}

type Exchange = (Request<Bytes>, oneshot::Sender<Response<Incoming>>);

pub(in crate::thin) struct Origin {
    pub(in crate::thin) url: String,
    requests: mpsc::UnboundedReceiver<Exchange>,
    connections: Arc<AtomicUsize>,
    _jobs: JoinSet<()>,
}

impl Origin {
    pub(in crate::thin) async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, requests) = mpsc::unbounded_channel();
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = connections.clone();
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                accepted.fetch_add(1, Ordering::Relaxed);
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
                            receiver.await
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
            connections,
            _jobs: jobs,
        }
    }

    pub(in crate::thin) fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    pub(in crate::thin) async fn expect_idle(&mut self) {
        assert!(
            timeout(Duration::from_millis(10), self.requests.recv())
                .await
                .is_err()
        );
    }

    async fn receive(&mut self) -> (String, oneshot::Sender<Response<Incoming>>) {
        let (req, sender) = self.requests.recv().await.unwrap();
        let path = req.uri().path_and_query().unwrap().as_str();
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
        (path.to_owned(), sender)
    }

    pub(in crate::thin) async fn respond(&mut self, path: &str, response: Response<Incoming>) {
        let (actual, sender) = self.receive().await;
        assert_eq!(actual, path);
        sender.send(response).unwrap();
    }

    // Withhold all headers until every request in the round has arrived.
    pub(in crate::thin) async fn first_round(
        &mut self,
        base: &str,
        count: usize,
    ) -> Vec<oneshot::Sender<Response<Incoming>>> {
        let mut received = Vec::new();
        for _ in 0..count {
            received.push(self.receive().await);
        }
        received.sort_by(|a, b| a.0.cmp(&b.0));
        received
            .into_iter()
            .enumerate()
            .map(|(i, (path, reply))| {
                assert_eq!(path, format!("{base}/{}", 1 << i));
                reply
            })
            .collect()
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

    async fn acknowledge(&mut self, certificate: &[u8], status: u16) {
        let (request, reply) = timeout(Duration::from_secs(5), self.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request.uri().path(), "/log/submit/event");
        assert_eq!(request.method(), Method::POST);
        assert!(token().accepts(request.headers()));
        assert_eq!(request.body().as_ref(), certificate);
        let mut response = binary_response("");
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        reply.send(response).unwrap();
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
        .exchange("/directory/bucket", response, async {
            stream(start(&session, "/bucket").await?, async |input| {
                let bytes = input.take(raw.len()).await?;
                let event = actual_trash_keys::Event::parse(&bytes)?.verify()?;
                verified = event.event().is_revoke();
                gate.notify_one();
                Ok(())
            })
            .await
        })
        .await;
    assert!(verified);
    assert!(matches!(result, Err(Error::InvalidResponse)));
}

proptest! {
    #![proptest_config(config::proptest_config(32, file!()))]

    #[test]
    fn sync_transcripts(input: [u8; 9]) {
        check_sync(input);
    }

    #[test]
    fn submission_replies(input in prop::collection::vec(any::<u8>(), 0..512)) {
        check_submission(&input);
    }

    #[test]
    fn freshness_model(input: [u8; 6]) {
        check_freshening(input);
    }

    #[test]
    fn damaged_responses_preserve_protections(
        mode in 0u8..32, position in any::<usize>(), bit in 0u8..8, chunk in 1usize..=1024
    ) {
        check_damage(mode, position, bit, chunk);
    }
}

#[test]
fn sync_failure_boundaries() {
    for stage in 0..3 {
        for fault in 0..13 {
            check_sync([2, stage, fault, 7, 5, 2, 0, 32, 1]);
        }
    }
    for status in 0..10 {
        for control in [0, 1, 2, 4, 8, 16, 32] {
            check_submission(&[control, status]);
        }
    }
    for start in 0..7 {
        for end in 0..7 {
            check_freshening([1, 90, 10, start, end, 5]);
        }
    }
    let len = actual_trash_keys::Event::SIZES[0];
    for mode in 0..8 {
        for position in [len - 1, len, len + 79, len + 80, len + 81] {
            check_damage(24 | mode, position, 3, 33);
        }
    }
}

#[tokio::test]
async fn cancellation_keeps_authorization_and_stale_retries_never_send() -> Result<()> {
    use crate::thin::{ClientStore, Publication};

    let mut origin = Origin::new().await;
    let log = format!("{}/log", origin.url);
    let config = deployment(&log, "http://directory.test");
    let network = Network::new(&config, &[])?.with_submission_token(token());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("profile");
    let mut store = ClientStore::create(&path, config.clone())?;
    let id = store.generate_identity()?;
    let key = store.signer(id)?;
    let raw = store.prepare_publish(key.software()?, Publication::Rotate)?;
    let hash = actual_trash_keys::leaf_hash(&raw);
    assert!(matches!(
        store.submit_revocation(&network, id, hash).await,
        Err(Error::InvalidEvent)
    ));
    assert!(matches!(
        store.submit_publish(&network, id, [0; 64]).await,
        Err(Error::NoPendingPublication)
    ));
    let wrong = Network::new(&deployment(&log, "http://other.test"), &[])?;
    assert!(matches!(
        store.submit_publish(&wrong, id, hash).await,
        Err(Error::Configuration)
    ));
    assert!(origin.requests.is_empty());

    // Cancel after dispatch, before any acknowledgement from the log.
    let (request, reply) = tokio::select! {
        result = store.submit_publish(&network, id, hash) => panic!("{result:?}"),
        received = timeout(Duration::from_secs(5), origin.requests.recv()) => received.unwrap().unwrap(),
    };
    assert_eq!(request.uri().path(), "/log/submit/event");
    assert_eq!(request.method(), Method::POST);
    assert!(token().accepts(request.headers()));
    assert_eq!(request.body().as_ref(), raw);
    drop(reply);
    let mut reopened = ClientStore::open(&path, config.clone())?;
    assert_eq!(reopened.retry(id, hash)?, raw);
    let state = reopened.publication(id, hash)?;
    assert!(state.flags.authorized && !state.flags.included && !state.confirmed);

    let certificate = reopened.revoke(key.software()?)?;
    assert!(matches!(
        store.submit_publish(&network, id, hash).await,
        Err(Error::Stale)
    ));
    assert!(matches!(
        reopened.submit_publish(&network, id, hash).await,
        Err(Error::Revoked)
    ));
    assert!(origin.requests.is_empty());
    for status in [503, 200] {
        let (result, ()) = tokio::join!(
            reopened.submit_revocation(&network, id, actual_trash_keys::leaf_hash(&certificate)),
            origin.acknowledge(&certificate, status)
        );
        assert_eq!(result.is_ok(), status == 200);
        assert_eq!(
            ClientStore::open(&path, config.clone())?.revocation(id),
            Some(certificate.as_slice())
        );
        assert!(origin.requests.is_empty());
    }
    Ok(())
}

// The independent vectors have a single bucket with one singleton opening.
async fn directory_transcript(
    origin: &mut Origin,
    store: &mut crate::thin::ClientStore<'_>,
    network: &Network,
    interval: std::ops::Range<usize>,
    now: u64,
    invalid_bucket: Option<Vec<u8>>,
) -> Result<crate::thin::Report> {
    use actual_trash_keys::{Identity, directory::Leaf};
    let (start, n) = (interval.start, interval.end);
    let id = Identity::from_bytes(CLIENT.bytes("owner"));
    let certificate = CLIENT.bytes_vec(&format!("checkpoint_{n}"));
    let root = store
        .deployment
        .pins()?
        .verify(&certificate)?
        .body()
        .directory_root();
    let proof = format!("/proof/{}/-", Identity::from(root.digest));
    let group = CLIENT.bytes_vec(&format!("group_{n}"));
    let bucket = format!("/bucket/-/{}/1", Identity::from(root.digest));
    let record = CLIENT.bytes_vec(&format!("bucket_{n}"));
    let leaf = record.strip_suffix(&[0, 0]).unwrap();
    let head = Identity::from_bytes(*leaf.last_chunk().unwrap());
    let previous = store.owners()[&id]
        .audit
        .entry
        .as_ref()
        .map_or_else(|| Leaf::empty(id).head, |e| e.leaf.head);
    let audit = format!("/audit/{id}/{}/{head}", Identity::from(previous));
    let suffix = if start == 0 && n > 1 {
        format!("0_{n}")
    } else {
        n.to_string()
    };
    let extend = store.profile.pin.highest != Some(n as u64);
    let serve = async {
        origin
            .respond("/checkpoint", binary_response(certificate))
            .await;
        if extend {
            origin
                .respond(
                    &format!("/extension/{start}/{n}"),
                    binary_response(CLIENT.bytes_vec(&format!("extension_{suffix}"))),
                )
                .await;
        }
        origin.respond(&proof, binary_response(group)).await;
        if let Some(invalid) = invalid_bucket {
            origin.respond(&bucket, binary_response(invalid)).await;
            return;
        }
        origin.respond(&bucket, binary_response(record)).await;
        origin
            .respond(
                &audit,
                binary_response(CLIENT.bytes_vec(&format!("audit_{suffix}"))),
            )
            .await;
    };
    let refresh = store.refresh(
        network,
        0,
        crate::thin::Selection::All,
        || Some(now),
        |_| {},
    );
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(refresh, serve)
    })
    .await
    .unwrap();
    assert!(origin.requests.is_empty());
    result
}

#[tokio::test]
async fn empty_group_still_authenticates_an_outside_owner() -> Result<()> {
    use crate::thin::{ClientStore, Selection};

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let config = deployment("http://log.test", &url);
    let network = Network::new(&config, &[])?;
    let (checkpoint, frontier) = split_checkpoint("owners_root", 7)?;
    let digest = Identity::from(
        config
            .pins()?
            .verify(&checkpoint)?
            .body()
            .directory_root()
            .digest,
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut client = ClientStore::create(&path, config.clone())?;
    let owner = Identity::from_bytes([0; 64]);
    let contact = Identity::from_bytes([0x40; 64]);
    client.register_own(owner)?;
    client.pin_contact("other", contact)?;
    client.restore_pin(&checkpoint, Some(frontier))?;
    let refresh = client.refresh(&network, 0, Selection::Contacts, || Some(1), |_| {});
    let serve = async {
        origin
            .respond("/checkpoint", binary_response(checkpoint))
            .await;
        origin
            .respond(
                &format!("/proof/{digest}/01"),
                binary_response(MAP.bytes_vec("owners_outside")),
            )
            .await;
    };
    let (result, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(refresh, serve)
    })
    .await
    .unwrap();
    result?;
    assert!(origin.requests.is_empty());
    let saved = ClientStore::open(&path, config)?;
    assert_eq!(saved.owners()[&owner].pending, 1);
    assert_eq!(saved.owners()[&owner].audit.size, None);
    assert_eq!(saved.contact(contact).unwrap().size, Some(51_200));
    Ok(())
}

#[tokio::test]
async fn projected_singleton_preserves_requests_and_owner_evidence() -> Result<()> {
    use crate::thin::{ClientStore, Selection};
    use actual_trash_keys::directory::{Prefix, verify_group};
    use verified_garbage::hashes::sha512::Sha512;

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let config = deployment("http://log.test", &url);
    let network = Network::new(&config, &[])?;
    let (checkpoint, frontier) = split_checkpoint("split_root", 2)?;
    let certificate = config.pins()?.verify(&checkpoint)?;
    let body = certificate.body();
    let root = body.directory_root();
    let group = MAP.bytes_vec("split_group");
    // The singleton at 0 projects into 00. Bucket 01 is empty.
    let owner = Identity::from_bytes([0; 64]);
    let neighbor = Identity::from_bytes([1; 64]);
    let other = Identity::from_bytes([0x40; 64]);
    let buckets = verify_group(
        body.tree_size(),
        root,
        body.population(),
        Prefix::new(owner, 0)?,
        &group,
    )?;
    let proof = format!("/proof/{}/-", Identity::from(root.digest));
    let bucket = format!(
        "/bucket/00/{}/1",
        Identity::from(buckets[0].summary().digest)
    );
    let mut record = vec![0];
    record.extend(owner.as_bytes());
    record.extend(Sha512::digest(&1u64.to_be_bytes()));
    record.extend(MAP.bytes_vec("split_first"));

    for (selected, missing) in [
        (owner, false),
        (neighbor, false),
        (other, false),
        (neighbor, true),
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("client");
        let mut client = ClientStore::create(&path, config.clone())?;
        client.register_own(owner)?;
        client.pin_contact("owner", owner)?;
        client.pin_contact("neighbor", neighbor)?;
        client.pin_contact("other", other)?;
        client.restore_pin(&checkpoint, Some(frontier.clone()))?;
        let serve = async {
            origin
                .respond("/checkpoint", binary_response(checkpoint.clone()))
                .await;
            origin.respond(&proof, binary_response(group.clone())).await;
            if missing {
                // The group alone has already authenticated (owner, 1).
                // Check durable state before sending any bucket bytes.
                let (request, reply) = origin.requests.recv().await.unwrap();
                assert_eq!(request.uri().path(), bucket);
                let saved = ClientStore::open(&path, config.clone()).unwrap();
                assert_eq!(saved.owners()[&owner].pending, 1);
                reply.send(binary_response("")).unwrap();
            } else if selected != other {
                origin
                    .respond(&bucket, binary_response(record.clone()))
                    .await;
            }
        };
        let refresh = client.refresh(
            &network,
            0,
            Selection::Contact(selected),
            || Some(1),
            |_| {},
        );
        let (result, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(refresh, serve)
        })
        .await
        .unwrap();
        assert!(origin.requests.is_empty());
        if missing {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        } else {
            result?;
        }
        let saved = ClientStore::open(&path, config.clone())?;
        assert_eq!(saved.owners()[&owner].pending, 1, "selected {selected}");
        assert_eq!(saved.owners()[&owner].audit.size, None);
        let covered = (!missing && selected != other).then_some(1600);
        for id in [owner, neighbor] {
            assert_eq!(saved.contact(id).unwrap().size, covered);
        }
        assert_eq!(
            saved.contact(other).unwrap().size,
            (selected == other).then_some(1600)
        );
    }
    Ok(())
}

#[tokio::test]
async fn contact_selection_preserves_bucket_checks_and_independent_clocks() -> Result<()> {
    use crate::thin::{ClientStore, Entry, Freshness, Selection, Status};
    use actual_trash_keys::{Event, Identity, tlog::Frontier};

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let config = scenarios::deployment(&url);
    let network = Network::new(&config, &[])?;
    let checkpoint = CLIENT.bytes_vec("checkpoint_1");
    let root = config.pins()?.verify(&checkpoint)?.body().directory_root();
    let digest = Identity::from(root.digest);
    let a = Identity::from_bytes(CLIENT.bytes("owner"));
    let b = Identity::from_bytes(CLIENT.bytes("contact"));
    let mut frontier = Frontier::default();
    frontier.append(CLIENT.bytes("extension_1"))?;
    for selected in [a, b] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("client");
        let mut client = ClientStore::create(&path, config.clone())?;
        client.pin_contact("a", a)?;
        client.pin_contact("b", b)?;
        client.restore_pin(&checkpoint, Some(frontier.clone()))?;
        client.update(|p| {
            // A still needs the opening. Only B has seen the clock past 200.
            for (id, size, observed, local) in [(a, 0, 50, 90), (b, 1, 80, 201)] {
                let prior = p.contacts.get_mut(&id).unwrap();
                prior.size = Some(size);
                prior.entry = Some(Entry::empty(id));
                prior.freshness = Freshness {
                    status: Some(Status::Verified),
                    observed: Some(observed),
                    local: Some(local),
                };
            }
            Ok(())
        })?;
        let before = client.profile.contacts.clone();
        for damaged in [true, false] {
            let mut record = CLIENT.bytes_vec("bucket_1");
            if damaged {
                record[Event::SIZES[2] - 1] ^= 1;
            }
            let serve = async {
                origin
                    .respond("/checkpoint", binary_response(checkpoint.clone()))
                    .await;
                origin
                    .respond(
                        &format!("/proof/{digest}/-"),
                        binary_response(CLIENT.bytes_vec("group_1")),
                    )
                    .await;
                origin
                    .respond(&format!("/bucket/-/{digest}/1"), binary_response(record))
                    .await;
            };
            let refresh = client.refresh(
                &network,
                0,
                Selection::Contact(selected),
                || Some(200),
                |_| {},
            );
            let (result, ()) = timeout(Duration::from_secs(5), async {
                tokio::join!(refresh, serve)
            })
            .await
            .unwrap();
            assert!(origin.requests.is_empty());
            client = ClientStore::open(&path, config.clone())?;
            if damaged {
                assert!(matches!(result, Err(Error::InvalidEvent)));
                assert_eq!(client.profile.contacts, before);
                continue;
            }
            let report = result?;
            for (id, status, observed, local) in [
                (a, Status::Verified, 100, 200),
                (b, Status::ClockError, 80, 201),
            ] {
                assert_eq!(report.contacts[&id], status);
                let saved = client.contact(id).unwrap();
                assert_eq!(saved.size, Some(1));
                assert_eq!(
                    saved.freshness,
                    Freshness {
                        status: Some(status),
                        observed: Some(observed),
                        local: Some(local),
                    }
                );
            }
            let first = client.contact(a).unwrap();
            let second = client.contact(b).unwrap();
            assert_eq!(first.entry.as_ref().unwrap().leaf.value.index(), Some(0));
            assert_eq!(second.entry, Some(Entry::empty(b)));
            assert!(!first.freshness.stale(Some(202), 110));
            assert!(second.freshness.stale(Some(202), 110));
        }
    }
    Ok(())
}

#[tokio::test]
async fn incremental_and_cold_refresh_agree_after_a_damaged_response() -> Result<()> {
    use crate::thin::{ClientStore, Selection, Status};
    use actual_trash_keys::Identity;

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let config = scenarios::deployment(&url);
    let network = Network::new(&config, &[])?.with_submission_token(token());
    let dir = tempfile::tempdir()?;
    let id = Identity::from_bytes(CLIENT.bytes("owner"));
    let create = |name: &str| -> Result<_> {
        let mut client = ClientStore::create(dir.path().join(name), config.clone())?;
        client.pin_contact("me", id)?;
        client.register_own(id)?;
        Ok(client)
    };
    let mut client = create("incremental")?;
    for n in 1..=3 {
        let report =
            directory_transcript(&mut origin, &mut client, &network, n - 1..n, 400, None).await?;
        assert_eq!(report.contacts[&id], Status::Verified);
        assert_eq!(report.audits[0].unknown.len(), 1);
        assert_eq!(client.owners()[&id].unresolved.len(), n);
    }
    let prior = client.contact(id).cloned();
    let audit = client.owners()[&id].audit.clone();
    let mut damaged = CLIENT.bytes_vec("bucket_4");
    damaged.push(42);
    assert!(matches!(
        directory_transcript(&mut origin, &mut client, &network, 3..4, 400, Some(damaged)).await,
        Err(Error::InvalidResponse)
    ));
    let mut client = ClientStore::open(dir.path().join("incremental"), config.clone())?;
    assert_eq!(
        client.checkpoint().unwrap(),
        CLIENT.bytes_vec("checkpoint_4")
    );
    assert_eq!(client.contact(id), prior.as_ref());
    assert_eq!(client.owners()[&id].audit, audit);
    assert_eq!(client.owners()[&id].pending, 4);
    assert!(client.revocation(id).is_some());
    // A rollback must fail before sampling the clock or reading an extension.
    let rejected = origin
        .exchange(
            "/checkpoint",
            binary_response(CLIENT.bytes_vec("checkpoint_3")),
            client.refresh(
                &network,
                0,
                Selection::All,
                || panic!("accepted rollback"),
                |_| {},
            ),
        )
        .await;
    assert!(matches!(rejected, Err(Error::InvalidProof)));
    directory_transcript(&mut origin, &mut client, &network, 3..4, 400, None).await?;
    let mut cold = create("cold")?;
    let report = directory_transcript(&mut origin, &mut cold, &network, 0..4, 400, None).await?;
    assert_eq!(report.audits[0].unknown.len(), 3);
    assert_eq!(client.owners()[&id].pending, 0);
    assert_eq!(client.contact(id).unwrap().size, Some(4));
    assert_eq!(client.revocation(id), cold.revocation(id));
    assert_eq!(client.contact(id), cold.contact(id));
    let (incremental, cold) = (&client.owners()[&id], &cold.owners()[&id]);
    assert_eq!(incremental.audit, cold.audit);
    assert_eq!(incremental.publications, cold.publications);
    assert_eq!(incremental.unresolved, cold.unresolved);
    Ok(())
}

#[tokio::test]
async fn submitted_and_logged_revocations_keep_distinct_evidence() -> Result<()> {
    use crate::{
        Sender,
        thin::{ClientStore, Freshness, Status, offline},
    };
    use actual_trash_keys::{Identity, directory::Value, leaf_hash};

    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let log = format!("{url}/log");
    let mut config = scenarios::deployment(&url);
    config.log.1 = &log;
    let network = Network::new(&config, &[])?.with_submission_token(token());
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("profile");
    let mut client = ClientStore::create(&path, config.clone())?;
    let id = Identity::from_bytes(CLIENT.bytes("owner"));
    client.pin_contact("me", id)?;
    client.register_own(id)?;
    directory_transcript(&mut origin, &mut client, &network, 0..3, 400, None).await?;
    let contact = client.contact(id).unwrap().clone();
    let audit = client.owners()[&id].audit.clone();
    assert_eq!(client.resolve_sender(id), Sender::Valid);

    let local = client.revoke_certificate(offline::signer())?;
    let raw = local.as_bytes();
    assert_eq!(client.import_revoke(raw)?, id);
    assert_eq!(client.resolve_sender(id), Sender::Revoked);
    let other = client.revoke_certificate(offline::signer())?;
    assert_ne!(raw, other.as_bytes());
    client.activate_revoke(id, other.as_bytes())?;
    client.import_revoke(raw)?;
    client = ClientStore::open(&path, config.clone())?;
    assert_eq!(
        client.revocation_hashes(id).collect::<Vec<_>>(),
        [leaf_hash(raw), leaf_hash(other.as_bytes())]
    );
    assert!(matches!(
        client.submit_revocation(&network, id, [0; 64]).await,
        Err(Error::InvalidEvent)
    ));
    assert!(origin.requests.is_empty());
    for cert in [other.as_bytes(), raw] {
        let (submitted, ()) = tokio::join!(
            client.submit_revocation(&network, id, leaf_hash(cert)),
            origin.acknowledge(cert, 200)
        );
        submitted?;
    }
    assert_eq!(client.logged_revocation(id), None);

    // Both certificates are valid for this owner. Only the logged bytes
    // authenticate against the checkpoint's directory root.
    let mut substituted = CLIENT.bytes_vec("bucket_4");
    let logged = leaf_hash(&substituted[..raw.len()]);
    assert_ne!(logged, leaf_hash(raw));
    substituted[..raw.len()].copy_from_slice(raw);
    assert!(matches!(
        directory_transcript(
            &mut origin,
            &mut client,
            &network,
            3..4,
            401,
            Some(substituted)
        )
        .await,
        Err(Error::InvalidProof)
    ));
    let mut client = ClientStore::open(&path, config.clone())?;
    assert_eq!(client.revocation(id), Some(raw));
    assert_eq!(client.logged_revocation(id), None);
    assert_eq!(client.contact(id), Some(&contact));
    assert_eq!(client.owners()[&id].audit, audit);
    assert_eq!(client.owners()[&id].pending, 0);

    // The original checkpoint is now stale, but terminal revocation is
    // confirmed independently of the last verified observation.
    let report = directory_transcript(&mut origin, &mut client, &network, 3..4, 401, None).await?;
    assert_eq!(report.contacts[&id], Status::StaleCheckpoint);
    assert_eq!(report.audits[0].status, Status::StaleCheckpoint);
    let client = ClientStore::open(&path, config)?;
    assert_eq!(client.revocation(id), Some(raw));
    assert_eq!(client.logged_revocation(id), Some(logged));
    for record in [client.contact(id).unwrap(), &client.owners()[&id].audit] {
        assert_eq!(record.size, Some(4));
        assert!(matches!(
            record.entry.as_ref().unwrap().leaf.value,
            Value::Revoked { hash, .. } if hash == logged
        ));
        assert_eq!(
            record.freshness,
            Freshness {
                status: Some(Status::StaleCheckpoint),
                observed: Some(100),
                local: Some(400),
            }
        );
    }
    Ok(())
}
