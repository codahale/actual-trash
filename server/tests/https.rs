//! Exercise the production log, validating witnesses, directory and thin clients over HTTPS.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_client::{
    KeyUse, Messages, Mode,
    thin::{ClientStore, Deployment, Network, Publication, Selection, Status},
};
use actual_trash_https::BINARY;
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, CosignResponse},
    leaf_hash,
};
use actual_trash_server::{
    https::{Endpoint, connector},
    storage::log::{Config, Limits, Log},
};
use axum::{
    body::Bytes,
    http::{Request, Response},
};
use key_events::{
    HISTORY, REVOKE,
    certificates::{DATA, KEYS, LOG as LOG_KEY, pins},
    vector::Vector,
};
use std::{
    assert_matches, fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, SystemTime},
};
use tokio::time::{sleep, timeout};
use verified_garbage::mldsa87::SigningKey87;

const TLS: Vector = Vector(include_str!("../../vectors/https.txt"));
const LOG: &str = env!("CARGO_BIN_EXE_actual-trash-log");
const WITNESS: &str = env!("CARGO_BIN_EXE_actual-trash-witness");
const DIRECTORY: &str = env!("CARGO_BIN_EXE_actual-trash-directory");
const IMMUTABLE: &str = "public, max-age=31536000, immutable, no-transform";
const CHECKPOINT_CACHE: &str = "public, max-age=5, must-revalidate, no-transform";

struct Process {
    child: Child,
    url: String,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn run(command: &mut Command, extra: &[&str]) -> Process {
    let mut child = command
        .args([
            "serve",
            "--listen",
            "127.0.0.1:0",
            "--tls-cert",
            "chain",
            "--tls-key",
            "key",
            "--base-path",
            "/keys",
        ])
        .args(extra)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr)
            .lines()
            .map_while(std::result::Result::ok)
        {
            if let Some(url) = line.strip_prefix("listening on ") {
                let _ = sender.send(url.to_owned());
            } else {
                eprintln!("{line}");
            }
        }
    });
    let mut process = Process {
        child,
        url: String::new(),
    };
    process.url = receiver
        .recv_timeout(Duration::from_secs(10))
        .expect("service startup");
    process
}

fn init(cmd: &mut Command) {
    assert!(cmd.arg("init").status().unwrap().success());
}

fn files(dir: &Path) {
    for name in ["ca", "chain", "key"] {
        fs::write(dir.join(name), TLS.bytes_vec(name)).unwrap();
    }
    for name in ["log", "w0", "w1", "w2", "w3"] {
        for kind in ["seed", "vk"] {
            let key = format!("{name}_{kind}");
            fs::write(dir.join(&key), DATA.bytes_vec(&key)).unwrap();
        }
    }
}

fn config(root: &Path) -> Config {
    Config {
        db: root.join("log.db"),
        independent: root.join("log.record"),
        log: LOG_KEY.clone(),
        witnesses: KEYS.to_vec(),
        threshold: 3,
        faults: 1,
    }
}

fn command(root: &Path, bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(root)
        .args(["--threshold", "3", "--faults", "1"]);
    if bin != LOG {
        for i in 0..4 {
            cmd.args(["--witness", &format!("w{i}_vk")]);
        }
    }
    cmd
}

fn witness_cmd(root: &Path, i: usize) -> Command {
    let mut cmd = command(root, WITNESS);
    cmd.args([
        "--checkpoint-dir",
        &format!("records-{i}"),
        "--signing-seed",
        &format!("w{i}_seed"),
        "--log",
        &format!("log_vk=w{i}.db"),
    ]);
    cmd
}

fn start_witnesses(root: &Path, initialize: bool) -> [Process; 4] {
    std::array::from_fn(|i| {
        if initialize {
            fs::create_dir(root.join(format!("records-{i}"))).unwrap();
            init(&mut witness_cmd(root, i));
        }
        run(&mut witness_cmd(root, i), &[])
    })
}

fn log_cmd(root: &Path, witnesses: &[Process; 4]) -> Command {
    let mut cmd = command(root, LOG);
    cmd.args([
        "--signing-seed",
        "log_seed",
        "--db",
        "log.db",
        "--independent",
        "log.record",
    ]);
    for (i, process) in witnesses.iter().enumerate() {
        cmd.args(["--witness", &format!("w{i}_vk={}", process.url)]);
    }
    cmd
}

fn start_log(root: &Path, witnesses: &[Process; 4]) -> Process {
    run(
        &mut log_cmd(root, witnesses),
        &["--ca", "ca", "--batch-delay-ms", "50"],
    )
}

fn start_directory(root: &Path, log: &Process) -> Process {
    let cmd = || {
        let mut cmd = command(root, DIRECTORY);
        cmd.args(["--db", "directory.db", "--log-key", "log_vk"]);
        cmd
    };
    init(&mut cmd());
    run(
        &mut cmd(),
        &[
            "--ca",
            "ca",
            "--interval-seconds",
            "1",
            "--log-url",
            &log.url,
        ],
    )
}

async fn exchange(url: &str, request: Request<Bytes>) -> Response<Bytes> {
    let url: Endpoint = url.parse().unwrap();
    let tls = connector(&TLS.bytes_vec("ca")).unwrap();
    let target = format!("{} {}", request.method(), request.uri().path());
    url.exchange(&tls, request, 100_000)
        .await
        .unwrap_or_else(|e| panic!("{target} failed: {e:?}"))
}

async fn get(process: &Process, path: &str) -> Response<Bytes> {
    exchange(
        &process.url,
        Request::get(path)
            .header("cache-control", "no-cache")
            .body(Bytes::new())
            .unwrap(),
    )
    .await
}

async fn post(process: &Process, path: &str, bytes: &[u8]) -> Response<Bytes> {
    exchange(
        &process.url,
        Request::post(path)
            .header("content-type", BINARY)
            .body(Bytes::copy_from_slice(bytes))
            .unwrap(),
    )
    .await
}

fn clock() -> Option<u64> {
    Some(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

async fn fresh_checkpoint(process: &Process, size: u64) -> Bytes {
    timeout(Duration::from_secs(30), async {
        loop {
            let reply = get(process, "/checkpoint").await;
            if reply.status() == 200 {
                assert_eq!(reply.headers()["content-type"], BINARY);
                let certificate = pins().verify(reply.body()).unwrap();
                assert!(certificate.body().tree_size() <= size);
                if certificate.body().tree_size() == size
                    && certificate.observed_at(clock().unwrap()).is_some()
                {
                    return reply.into_body();
                }
            } else {
                assert_eq!(reply.status(), 404);
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("checkpoint failed to advance to {size}"))
}

#[tokio::test]
async fn renew_stale_quorum_and_restart_partial_round() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    let witnesses = start_witnesses(root, true);
    init(&mut log_cmd(root, &witnesses));
    let key = SigningKey87::from_seed(&DATA.bytes("log_seed")).unwrap();
    let cfg = config(root);
    let storage = Log::open(cfg.clone()).unwrap();
    let genesis = storage.prepare(&key, false).unwrap().unwrap();
    let saved = DATA.bytes_vec("quorum_0");
    let cert = pins().verify(&saved).unwrap();
    for (&id, reply) in cert.replies() {
        assert!(
            storage
                .collect(&genesis.body, id, reply.as_bytes())
                .unwrap()
        );
    }
    let stale = storage.snapshot().unwrap().unwrap();
    assert!(
        pins()
            .verify(stale.certificate())
            .unwrap()
            .observed_at(clock().unwrap())
            .is_none()
    );
    drop(stale);
    drop(storage);
    let server = start_log(root, &witnesses);
    assert!(Log::open(cfg.clone()).is_err());
    let current = fresh_checkpoint(&server, 0).await;
    assert_eq!(pins().verify(&current).unwrap().body(), &genesis.body);
    assert_eq!(get(&server, "/events/0/1").await.status(), 404);
    drop(server);

    // Stop at an exact durable boundary, with a signed reservation and
    // one witness response. The log's recovery probe omits validation.
    let storage = Log::open(cfg.clone()).unwrap();
    let event = Event::parse(&HISTORY[1]).unwrap().verify().unwrap();
    storage.admit(&event, Limits::default(), 0).unwrap();
    let round = storage.prepare(&key, false).unwrap().unwrap();
    let probe = storage.request(&round, None, true).unwrap().unwrap();
    let behind = post(&witnesses[0], "/cosign", &probe).await;
    assert_eq!(behind.status(), 409);
    assert_eq!(behind.headers()["content-type"], BINARY);
    assert_eq!(behind.headers()["cache-control"], "no-store");
    assert_eq!(behind.body().as_ref(), 0u64.to_be_bytes());
    let request = storage.request(&round, None, false).unwrap().unwrap();
    let signed = post(&witnesses[0], "/cosign", &request).await;
    assert_eq!(signed.status(), 200);
    assert_eq!(signed.body().len(), CosignResponse::SIZE);
    let id = Identity::from(&KEYS[0]);
    assert!(storage.collect(&round.body, id, signed.body()).unwrap());
    assert_eq!(storage.snapshot().unwrap().unwrap().body(), &genesis.body);
    drop(storage);
    drop(witnesses);

    let witnesses = start_witnesses(root, false);
    let retry = post(&witnesses[0], "/cosign", &probe).await;
    assert_eq!(retry.status(), 200);
    assert_eq!(retry.body(), signed.body());
    let server = start_log(root, &witnesses);
    let next = fresh_checkpoint(&server, 1).await;
    let verified = pins().verify(&next).unwrap();
    assert_eq!(verified.body(), &round.body);
    assert_eq!(
        &next[..Body::SIZE + verified.signature().len()],
        &probe[8..probe.len() - 1]
    );
    assert_eq!(
        verified.replies()[&id].as_bytes().as_slice(),
        signed.body().as_ref()
    );
    assert_eq!(
        get(&server, "/events/0/1").await.body().as_ref(),
        HISTORY[1]
    );
    drop(server);
    let report = cfg.audit(Some(&next)).unwrap();
    assert_eq!(report.published, Some(1));
    assert!(report.pending.is_none());
}

#[tokio::test]
async fn witness_rechecks_the_independent_record_before_each_cache_hit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    fs::create_dir(root.join("records-0")).unwrap();
    init(&mut witness_cmd(root, 0));
    let server = run(&mut witness_cmd(root, 0), &[]);
    let mut wire = 0u64.to_be_bytes().to_vec();
    let genesis = DATA.bytes_vec("all_0");
    let cert = pins().verify(&genesis).unwrap();
    wire.extend(cert.body().encode());
    wire.extend(cert.signature());
    wire.push(0);
    let signed = post(&server, "/cosign", &wire).await;
    assert_eq!(signed.status(), 200);
    cert.body()
        .verify_reply(&KEYS[0], CosignResponse::parse(signed.body()).unwrap())
        .unwrap();
    let record = root
        .join("records-0")
        .join(Identity::from(&*LOG_KEY).to_string());
    fs::rename(&record, root.join("saved")).unwrap();
    let failure = post(&server, "/cosign", &wire).await;
    assert_eq!(failure.status(), 503);
    assert!(failure.body().is_empty());
    fs::rename(root.join("saved"), &record).unwrap();
    assert_eq!(post(&server, "/cosign", &wire).await.status(), 503);
    drop(server);
    let server = run(&mut witness_cmd(root, 0), &[]);
    assert_eq!(post(&server, "/cosign", &wire).await.body(), signed.body());
}

#[tokio::test]
async fn two_local_identities_rotate_restart_and_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    let witnesses = start_witnesses(root, true);
    init(&mut log_cmd(root, &witnesses));
    let log = start_log(root, &witnesses);
    let directory = start_directory(root, &log);
    fresh_checkpoint(&directory, 0).await;
    let deployment = Deployment {
        log: (&LOG_KEY, &log.url),
        witnesses: KEYS.iter().collect(),
        threshold: 3,
        faults: 1,
        directories: vec![&directory.url],
    };
    let network = Network::new(&deployment, &TLS.bytes_vec("ca")).unwrap();
    let mut alice = ClientStore::create(root.join("alice"), deployment.clone()).unwrap();
    let mut bob = ClientStore::create(root.join("bob"), deployment.clone()).unwrap();
    let a = alice.generate_identity().unwrap();
    let b = bob.generate_identity().unwrap();
    let revoke = alice
        .revoke_certificate(alice.signer(a).unwrap().software().unwrap())
        .unwrap();
    alice.pin_contact("Bob", b).unwrap();
    bob.pin_contact("Alice", a).unwrap();
    let first = alice
        .prepare_publish(
            alice.signer(a).unwrap().software().unwrap(),
            Publication::SigningOnly,
        )
        .unwrap();
    let other = bob
        .prepare_publish(
            bob.signer(b).unwrap().software().unwrap(),
            Publication::Rotate,
        )
        .unwrap();
    let (admission, duplicate) = tokio::join!(
        alice.submit_publish(&network, a, leaf_hash(&first)),
        post(&log, "/submit/event", &first)
    );
    admission.unwrap();
    assert_eq!(duplicate.status(), 200);
    assert!(duplicate.body().is_empty());
    assert_eq!(duplicate.headers()["cache-control"], "no-store");
    bob.submit_publish(&network, b, leaf_hash(&other))
        .await
        .unwrap();
    fresh_checkpoint(&directory, 2).await;
    assert_eq!(
        get(&log, "/checkpoint").await.headers()["cache-control"],
        CHECKPOINT_CACHE
    );
    assert_eq!(
        get(&directory, "/checkpoint").await.headers()["cache-control"],
        "max-age=5, must-revalidate, no-transform"
    );
    let events = get(&log, "/events/0/2").await;
    assert_eq!(events.headers()["cache-control"], IMMUTABLE);
    assert_eq!(events.body().as_ref(), [&first[..], &other].concat());
    assert_eq!(
        get(&directory, "/extension/0/2").await.headers()["cache-control"],
        IMMUTABLE
    );
    for (client, id, raw) in [(&mut alice, a, &first), (&mut bob, b, &other)] {
        let report = client
            .refresh(&network, 0, Selection::All, clock, |_| {})
            .await
            .unwrap();
        assert_eq!(report.audits[0].status, Status::Verified);
        assert!(client.publication(id, leaf_hash(raw)).unwrap().confirmed);
    }
    let send = |store: &ClientStore<'_>| {
        let mut frame = Vec::new();
        let sent = Messages::new(store, Mode::Interactive, clock, 300)
            .encrypt(
                store.signer(a).unwrap().software().unwrap(),
                &[store.contacts()["Bob"]],
                b"hello".as_slice(),
                &mut frame,
            )
            .unwrap();
        assert_eq!(sent.report.signer, a);
        frame
    };
    let receive = |store: &ClientStore<'_>, frame: &[u8], usage: Option<KeyUse>| {
        let mut output = Vec::new();
        let outcome =
            Messages::new(store, Mode::Automated, clock, 300)
                .decrypt(None, frame, |_| Ok(&mut output));
        if let Some(usage) = usage {
            let report = outcome.unwrap().report;
            assert_eq!(report.signer, store.contacts()["Alice"]);
            assert_eq!(report.receiver, Some((b, usage)));
            assert_eq!(output, b"hello");
        } else {
            assert_matches!(outcome, Err(actual_trash_client::Error::Rejected));
            assert!(output.is_empty());
        }
    };
    let old = send(&alice);
    let rotation = bob
        .prepare_publish(
            bob.signer(b).unwrap().software().unwrap(),
            Publication::Rotate,
        )
        .unwrap();
    let hash = leaf_hash(&rotation);
    drop(bob);
    let reopen = || ClientStore::open(root.join("bob"), deployment.clone()).unwrap();
    let bob = reopen();
    assert_eq!(bob.retry(b, hash).unwrap(), rotation);
    let observer = reopen();
    bob.submit_publish(&network, b, hash).await.unwrap();
    assert_eq!(observer.retry(b, hash).unwrap(), rotation);
    drop((observer, bob));
    fresh_checkpoint(&directory, 3).await;
    assert_eq!(get(&log, "/events/0/2").await.body(), events.body());
    drop(alice);
    let mut alice = ClientStore::open(root.join("alice"), deployment.clone()).unwrap();
    alice
        .refresh(&network, 0, Selection::All, clock, |_| {})
        .await
        .unwrap();
    let new = send(&alice);
    let mut bob = reopen();
    receive(&bob, &new, Some(KeyUse::Pending));
    receive(&bob, &old, Some(KeyUse::Current));
    bob.refresh(&network, 0, Selection::All, clock, |_| {})
        .await
        .unwrap();
    assert!(bob.publication(b, hash).unwrap().confirmed);
    assert!(bob.retry_hashes(b).unwrap().is_empty());
    drop(bob);
    let mut bob = reopen();
    receive(&bob, &old, Some(KeyUse::Retired));
    receive(&bob, &new, Some(KeyUse::Current));
    assert_eq!(bob.prune_retired(b).unwrap(), 1);
    receive(&reopen(), &old, None);

    alice.import_certificate(&revoke).unwrap();
    alice
        .submit_revocation(&network, a, leaf_hash(revoke.as_bytes()))
        .await
        .unwrap();
    fresh_checkpoint(&directory, 4).await;
    let prior = bob.contact(a).unwrap().freshness;
    let stale = bob
        .refresh(
            &network,
            0,
            Selection::All,
            || Some(clock().unwrap() + 301),
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(stale.contacts[&a], Status::StaleCheckpoint);
    assert_eq!(stale.audits[0].status, Status::StaleCheckpoint);
    let current = bob.contact(a).unwrap().freshness;
    assert_eq!(
        (current.observed, current.local),
        (prior.observed, prior.local)
    );
    drop(bob);
    let bob = reopen();
    assert_eq!(bob.revocation(a), Some(revoke.as_bytes()));
    receive(&bob, &new, None);
}

#[tokio::test]
async fn peer_limit_uses_socket_address_and_separates_direct_revocations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    let witnesses = start_witnesses(root, true);
    init(&mut log_cmd(root, &witnesses));
    let log = run(
        &mut log_cmd(root, &witnesses),
        &[
            "--ca",
            "ca",
            "--max-per-ip",
            "1",
            "--window-seconds",
            "4294967295",
        ],
    );
    let path = "/submit/event";
    assert_eq!(post(&log, path, &HISTORY[1]).await.status(), 200);
    for i in [1, 4] {
        let blocked = exchange(
            &log.url,
            Request::post(path)
                .header("content-type", BINARY)
                .header("x-forwarded-for", format!("192.0.2.{i}"))
                .body(Bytes::copy_from_slice(&HISTORY[i]))
                .unwrap(),
        )
        .await;
        assert_eq!(blocked.status(), 429);
        assert!(
            blocked.headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert_eq!(blocked.headers()["cache-control"], "no-store");
        assert!(blocked.body().is_empty());
    }
    assert_eq!(post(&log, path, &HISTORY[REVOKE]).await.status(), 200);
}
