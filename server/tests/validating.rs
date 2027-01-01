//! Witness protocol through the HTTP router and independent durable files.
#![forbid(unsafe_code)]

use actual_trash_https::BINARY;
use actual_trash_keys::{
    Event, Identity, SigningRequest, VerifyingKey87,
    certificate::{Body, CosignResponse, Signature},
    directory::Directory,
    tlog::{Frontier, leaf_hash},
};
use actual_trash_server::validating::{Config, Service};
use axum::{
    Router,
    body::{Body as HttpBody, Bytes, to_bytes},
    http::{
        Request,
        header::{CACHE_CONTROL, CONTENT_TYPE},
    },
};
use hyper::body::Frame;
use std::{
    path::Path,
    pin::Pin,
    sync::LazyLock,
    task::{Context, Poll},
};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

fn key(seed: u8) -> SigningKey87 {
    SigningKey87::from_seed(&[seed; 32]).unwrap()
}

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| key(5));
static SEEDS: LazyLock<[u8; 4]> = LazyLock::new(|| {
    let mut seeds = [1, 2, 3, 4];
    seeds.sort_by_key(|&s| Identity::from(key(s).verifying_key()));
    seeds
});

fn router(dir: &Path, init: bool) -> Router {
    let own = key(SEEDS[3]);
    let config = Config {
        primary: dir.join("primary"),
        independent: dir.join("independent"),
        log: VerifyingKey87::from_bytes(LOG.verifying_key().as_bytes()),
        witnesses: SEEDS
            .iter()
            .rev()
            .map(|&s| VerifyingKey87::from_bytes(key(s).verifying_key().as_bytes()))
            .collect(),
        threshold: 3,
        faults: 1,
    };
    if init {
        config.initialize(own.verifying_key()).unwrap();
    }
    Service::open(own, vec![config]).unwrap().router()
}

// Two occurrences of the same signed publication, then a direct advance
// that revokes the identity. Size two needs just one catch-up root from zero.
fn history(owner_seed: u8) -> (Body, Body, Vec<u8>) {
    let owner = key(owner_seed);
    let sign = |req: SigningRequest<'_>| {
        let sig = owner.sign(req.message(), req.context()).unwrap();
        req.finish(&sig).unwrap()
    };
    let raw = sign(SigningRequest::publish(owner.verifying_key(), None, None).unwrap());
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    let log = Identity::from(LOG.verifying_key());
    for _ in 0..2 {
        tree.append(&Event::parse(&raw).unwrap().verify().unwrap())
            .unwrap();
        frontier.append(leaf_hash(&raw)).unwrap();
    }
    let base = Body::from_replay(log, &frontier, &tree).unwrap();
    let mut data = sign(SigningRequest::revoke(owner.verifying_key()));
    let proof = tree
        .witness_proof(&[Identity::from(owner.verifying_key())])
        .unwrap();
    tree.append(&Event::parse(&data).unwrap().verify().unwrap())
        .unwrap();
    frontier.append(leaf_hash(&data)).unwrap();
    data.extend(proof);
    (
        base,
        Body::from_replay(log, &frontier, &tree).unwrap(),
        data,
    )
}

fn signed(body: &Body) -> Vec<u8> {
    let mut wire = body.encode();
    wire.extend_from_slice(&LOG.sign(&wire, Body::LOG_CONTEXT).unwrap());
    wire
}

fn header(base: u64, target: &Body, catchup: bool) -> Vec<u8> {
    let mut wire = base.to_be_bytes().to_vec();
    wire.extend(signed(target));
    wire.push(u8::from(catchup));
    wire
}

// The fourth witness is the one under test. No qualifying time is
// available in the embedded certificate.
fn through_certificate(base: &Body, target: &Body, include_own: bool) -> Vec<u8> {
    let mut wire = header(base.tree_size(), target, true);
    wire.extend(0u64.to_be_bytes());
    wire.extend(signed(base));
    wire.push(if include_own { 0xf0 } else { 0xe0 });
    for (&seed, time) in SEEDS
        .iter()
        .zip([1u64, u64::MAX, 2, 3])
        .take(if include_own { 4 } else { 3 })
    {
        wire.extend(time.to_be_bytes());
        wire.extend_from_slice(
            &key(seed)
                .sign(&base.timestamped(time), Body::WITNESS_CONTEXT)
                .unwrap(),
        );
    }
    wire
}

// An early response must never wait for a subsequent HTTP frame.
struct Withheld(Option<Bytes>);

impl hyper::body::Body for Withheld {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        Poll::Ready(Some(Ok(Frame::data(
            self.0.take().expect("read beyond decision point"),
        ))))
    }
}

fn withhold(wire: Vec<u8>) -> HttpBody {
    HttpBody::new(Withheld(Some(wire.into())))
}

async fn post(app: &Router, wire: impl Into<HttpBody>, status: u16) -> Bytes {
    let request = Request::post("/cosign")
        .header(CONTENT_TYPE, BINARY)
        .body(wire.into())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    if matches!(status, 200 | 409) {
        assert_eq!(response.headers()[CONTENT_TYPE], BINARY);
    }
    to_bytes(response.into_body(), CosignResponse::SIZE)
        .await
        .unwrap()
}

fn verify(target: &Body, wire: &[u8]) {
    let reply = CosignResponse::parse(wire).unwrap();
    target
        .verify_reply(key(SEEDS[3]).verifying_key(), reply)
        .unwrap();
}

#[tokio::test]
async fn catch_up_commits_before_a_failed_direct_advance() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(dir.path(), true);
    let (base, target, tail) = history(6);
    let retry = header(2, &target, false);
    assert_eq!(
        post(&app, withhold(retry.clone()), 409).await.as_ref(),
        0u64.to_be_bytes()
    );
    let mut stale = header(2, &target, true);
    stale.extend(1u64.to_be_bytes());
    assert_eq!(
        post(&app, withhold(stale), 409).await.as_ref(),
        0u64.to_be_bytes()
    );

    let mut proof = through_certificate(&base, &target, false);
    proof.extend(base.log_root());
    *proof.last_mut().unwrap() ^= 1;
    post(&app, proof.clone(), 422).await;
    assert_eq!(
        post(&app, withhold(retry.clone()), 409).await.as_ref(),
        0u64.to_be_bytes()
    );
    *proof.last_mut().unwrap() ^= 1;
    proof.extend(&tail[..tail.len() - 1]);
    post(&app, proof, 400).await;
    drop(app);

    let app = router(dir.path(), false);
    let renew = header(3, &target, false);
    // The installed base is behind a header-only renewal and inside an
    // advance from size 1. Neither request can wait for a proof or tail.
    for wire in [renew.clone(), header(1, &target, true)] {
        assert_eq!(
            post(&app, withhold(wire), 409).await.as_ref(),
            2u64.to_be_bytes()
        );
    }
    let mut advance = [retry.as_slice(), &tail].concat();
    // The sole owner's proof ends in BRANCH, MATCH and EMPTY (in bit
    // order), then the root's rank pair. A rejected advance is retryable.
    let root = advance.len() - 16 - 3;
    let tags = &advance[root..root + 3];
    assert!(matches!(tags, [2, 0, 3] | [2, 3, 0]));
    let matched = root + if tags[1] == 3 { 1 } else { 2 };
    for (offset, tag, status) in [
        (root, 0xff, 400), // unknown
        (root, 1, 400),    // OPAQUE on a target path
        (root, 3, 422),    // MATCH above the singleton cut
        (matched, 0, 422), // EMPTY contradicts the present prior
    ] {
        let mut invalid = advance.clone();
        invalid[offset] = tag;
        post(&app, invalid, status).await;
    }
    *advance.last_mut().unwrap() ^= 1;
    post(&app, advance.clone(), 422).await;
    *advance.last_mut().unwrap() ^= 1;
    let reply = post(&app, advance.clone(), 200).await;
    verify(&target, &reply);
    // A conflicting target takes precedence over the different base.
    // Reject it before reading the proof and retain the cached reply.
    let (_, conflict, _) = history(7);
    assert_eq!(conflict.tree_size(), target.tree_size());
    assert_ne!(conflict, target);
    post(&app, withhold(header(1, &conflict, true)), 422).await;
    assert_eq!(post(&app, advance, 200).await, reply);
    drop(app);

    let app = router(dir.path(), false);
    assert_eq!(post(&app, renew.clone(), 200).await, reply);
    assert_eq!(post(&app, retry.clone(), 200).await, reply);
    assert_eq!(
        post(&app, [retry.as_slice(), b"opaque"].concat(), 200).await,
        reply
    );
    post(&app, [renew.as_slice(), b"x"].concat(), 400).await;
    post(&app, withhold(header(2, &base, false)), 422).await;
}

#[tokio::test]
async fn redundant_catch_up_checks_framing_only() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(dir.path(), true);
    let (base, target, tail) = history(6);
    let mut renewal = through_certificate(&base, &base, false);
    renewal.extend(base.log_root());
    let reply = post(&app, renewal, 200).await;
    verify(&base, &reply);

    // Zero signatures, bogus log signature and root. The one bitmap byte
    // still has to be canonical, and the root still occupies 64 bytes.
    let mut proof = header(2, &target, true);
    proof.extend(0u64.to_be_bytes());
    proof.extend(base.encode());
    proof.extend([0; size_of::<Signature>()]);
    proof.push(1);
    post(&app, withhold(proof.clone()), 400).await;
    *proof.last_mut().unwrap() = 0;
    proof.extend([7; 63]);
    post(&app, proof.clone(), 400).await;
    proof.push(7);
    proof.extend(tail);
    verify(&target, &post(&app, proof, 200).await);
}

#[tokio::test]
async fn self_signature_ahead_halts_before_roots_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let app = router(dir.path(), true);
    let genesis = Body::genesis(LOG.verifying_key());
    let cached = header(0, &genesis, false);
    verify(&genesis, &post(&app, cached.clone(), 200).await);
    let (base, target, _) = history(6);
    let mut request = through_certificate(&base, &target, true);
    *request.last_mut().unwrap() ^= 1;
    post(&app, withhold(request.clone()), 422).await;
    verify(&genesis, &post(&app, cached.clone(), 200).await);
    *request.last_mut().unwrap() ^= 1;
    post(&app, withhold(request), 503).await;
    post(&app, withhold(cached.clone()), 503).await;
    drop(app);

    let app = router(dir.path(), false);
    post(&app, withhold(cached.clone()), 503).await;
    let mut bad = cached;
    bad[8 + genesis.encoded_len()] ^= 1;
    post(&app, withhold(bad.clone()), 400).await;
    bad[8] ^= 1;
    post(&app, withhold(bad), 404).await;
}

#[test]
fn witness_provisioning_requires_complete_pins() {
    use std::{fs, process::Command};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let own = key(1);
    fs::write(root.join("seed"), [1; 32]).unwrap();
    fs::write(root.join("own"), own.verifying_key().as_bytes()).unwrap();
    fs::write(root.join("other"), key(2).verifying_key().as_bytes()).unwrap();
    fs::write(root.join("log"), LOG.verifying_key().as_bytes()).unwrap();
    fs::create_dir(root.join("records")).unwrap();
    let run = |witness: &str, k: &str, command: &str| {
        Command::new(env!("CARGO_BIN_EXE_actual-trash-witness"))
            .current_dir(root)
            .args([
                "--signing-seed",
                "seed",
                "--checkpoint-dir",
                "records",
                "--log",
                "log=primary",
                "--witness",
                witness,
                "--threshold",
                k,
                command,
            ])
            .output()
            .unwrap()
    };
    assert!(!run("own", "0", "init").status.success());
    assert!(!run("other", "1", "init").status.success());
    assert!(run("own", "1", "init").status.success());
    assert!(!run("own", "1", "init").status.success());
    let record = run("own", "1", "export");
    assert!(record.status.success());
    assert!(record.stdout.len() > Body::PREFIX);
    fs::remove_file(root.join("primary")).unwrap();
    assert!(!run("own", "1", "init").status.success());
}
