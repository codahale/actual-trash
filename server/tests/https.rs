//! A log, three witnesses and two clients, all protocol I/O over HTTPS.
#![forbid(unsafe_code)]

#[path = "../../test-support/client_store.rs"]
mod client_store;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/slots.rs"]
mod slots;

use actual_trash_client::{
    KeyUse, Messages, Mode,
    store::{ClientStore, Deployment, Error as StoreError, Publication},
    sync::{Admission, Change, Error, Network, SyncReport},
};
use actual_trash_keys::{
    DecapsulationKey1024, Identity,
    checkpoint::WitnessedCheckpoint,
    client::{Client, Freshness, Reason, Report, Sender},
};
use actual_trash_server::{
    LogService, LogStore,
    https::{self, Endpoint, connector},
    provision,
    publication::{Outcome, Publisher},
};
use axum::{
    body::Bytes,
    http::{Request, Response},
};
use key_events::{
    KEYS,
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, new_client},
    server::policy,
    vector::Vector,
};
use std::{
    assert_matches, fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, mpsc},
    time::Duration,
};
use tokio::{
    task::JoinHandle,
    time::{sleep, timeout},
};

const TLS: Vector = Vector(include_str!("../../vectors/https.txt"));
const LOG: &str = env!("CARGO_BIN_EXE_actual-trash-log");
const WITNESS: &str = env!("CARGO_BIN_EXE_actual-trash-witness");
const TILE_CACHE: &str = "public, max-age=31536000, immutable, no-transform";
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

fn files(dir: &Path) {
    for i in 0..3 {
        fs::create_dir(dir.join(format!("records-{i}"))).unwrap();
    }
    for name in ["ca", "chain", "key"] {
        fs::write(dir.join(name), TLS.bytes_vec(name)).unwrap();
    }
    for name in ["log", "w0", "w1", "w2"] {
        for kind in ["seed", "vk"] {
            let key = format!("{name}_{kind}");
            fs::write(dir.join(&key), VECTORS.bytes_vec(&key)).unwrap();
        }
    }
}

fn witness_cmd(dir: &Path, i: usize) -> Command {
    let mut cmd = Command::new(WITNESS);
    cmd.current_dir(dir).args([
        "--checkpoint-dir",
        &format!("records-{i}"),
        "--signing-seed",
        &format!("w{i}_seed"),
        "--log",
        &format!("log_vk=w{i}.db"),
    ]);
    cmd
}

fn start_witnesses(dir: &Path) -> [Process; 3] {
    std::array::from_fn(|i| run(&mut witness_cmd(dir, i), &[]))
}

fn log_cmd(dir: &Path, witnesses: &[Process; 3]) -> Command {
    let mut cmd = Command::new(LOG);
    cmd.current_dir(dir).args([
        "--signing-seed",
        "log_seed",
        "--db",
        "log.db",
        "--threshold",
        "2",
    ]);
    for (i, process) in witnesses.iter().enumerate() {
        cmd.args(["--witness", &format!("w{i}_vk={}", process.url)]);
    }
    cmd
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
    get_url(&process.url, path).await
}

async fn get_url(url: &str, path: &str) -> Response<Bytes> {
    exchange(
        url,
        Request::get(path)
            .header(
                "cache-control",
                if path.starts_with("/checkpoint/") {
                    "no-store"
                } else {
                    "no-cache"
                },
            )
            .body(Bytes::new())
            .unwrap(),
    )
    .await
}

async fn ranged_get(process: &Process, path: &str, range: &str) -> Response<Bytes> {
    exchange(
        &process.url,
        Request::get(path)
            .header("accept-encoding", "identity")
            .header("range", range)
            .body(Bytes::new())
            .unwrap(),
    )
    .await
}

async fn post(process: &Process, path: &str, bytes: &[u8]) -> Response<Bytes> {
    exchange(
        &process.url,
        Request::post(path)
            .header("content-type", "application/octet-stream")
            .body(Bytes::copy_from_slice(bytes))
            .unwrap(),
    )
    .await
}

fn witness_path() -> String {
    String::from_utf8(TLS.bytes_vec("witness_path")).unwrap()
}

async fn wait_for(process: &Process, path: &str, size: u64) -> Bytes {
    timeout(Duration::from_secs(15), async {
        loop {
            let reply = get(process, path).await;
            if reply.status() == 200 && reply.body()[64..72] == size.to_be_bytes() {
                assert_eq!(reply.headers()["content-type"], "application/octet-stream");
                return reply.into_body();
            }
            assert_matches!(reply.status().as_u16(), 200 | 404);
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect("checkpoint failed to advance")
}

fn network(log: &Process) -> Network {
    Network::new(
        (Identity::from(&DATA.log), log.url.parse().unwrap()),
        &TLS.bytes_vec("ca"),
    )
    .unwrap()
}

fn clock() -> Option<u64> {
    Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

#[track_caller]
fn assert_freshness(sync: &SyncReport, expected: Freshness) {
    assert_eq!(sync.freshness, expected);
}

async fn freshen(client: &mut Client<'_>, net: &Network, n: u64) -> Report {
    let mut budget = u64::MAX;
    let result = net
        .freshen(client, &mut budget, clock, |change| {
            let Change::Commit(_, update) = change else {
                panic!("unexpected deferral")
            };
            assert_eq!(update.frontier.size(), n);
            true
        })
        .await
        .unwrap();
    assert_freshness(&result, Freshness::Verified);
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
    result.report
}

#[tokio::test]
async fn restart_partial_round_and_converge() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    for i in 0..3 {
        assert!(witness_cmd(root, i).arg("init").status().unwrap().success());
    }
    let mut witnesses = start_witnesses(root);
    assert!(
        log_cmd(root, &witnesses)
            .arg("init")
            .status()
            .unwrap()
            .success()
    );
    let start = |peers: &[Process; 3]| {
        run(
            &mut log_cmd(root, peers),
            &["--ca", "ca", "--interval-seconds", "1"],
        )
    };
    let log = start(&witnesses);
    wait_for(&log, "/checkpoint", 0).await;
    // The serving process owns the writer lock even between appends.
    assert!(LogStore::open(root.join("log.db"), &DATA.log, policy()).is_err());
    let net = network(&log);
    let h = &*HISTORY;
    let mut alice = new_client();
    alice.register_own(h.owner, None);
    let mut bob = new_client();
    bob.register_own(h.peer, None);
    let publish = |id, pending: &actual_trash_keys::client::Pending| {
        assert_eq!(id, h.owner);
        assert_eq!(
            pending.leaf_hash,
            actual_trash_keys::leaf_hash(&h.entries[0])
        );
        true
    };
    let (a, b) = tokio::join!(biased;
        net.publish(&mut alice, &h.entries[0], publish),
        post(&log, "/submit/event", &h.entries[0])
    );
    assert_matches!(
        (a, b.status().as_u16()),
        (Ok(Admission::Admitted), 409) | (Err(Error::Http { status: 409, .. }), 200)
    );
    assert!(b.body().is_empty());
    assert_eq!(b.headers()["cache-control"], "no-store");
    assert!(alice.snapshot().own[&h.owner].pending.is_some());
    assert_eq!(
        net.publish(&mut bob, &h.entries[1], |_, _| true)
            .await
            .unwrap(),
        Admission::Admitted
    );
    wait_for(&log, "/checkpoint", 2).await;
    // A metered download must leave the pending publication intact.
    let mut allowance = 100;
    let deferred = net
        .freshen(&mut alice, &mut allowance, clock, |change| {
            matches!(
                change,
                Change::Deferred(Freshness::NotFresh(Reason::BudgetDeferred))
            )
        })
        .await
        .unwrap();
    assert_freshness(&deferred, Freshness::NotFresh(Reason::BudgetDeferred));
    assert!(alice.snapshot().checkpoint.is_none());
    assert!(alice.snapshot().own[&h.owner].pending.is_some());
    assert!(
        freshen(&mut alice, &net, 2)
            .await
            .confirmed
            .contains(&h.owner)
    );
    let tile = get(&log, "/tile/entries/0.p/2").await;
    assert_eq!(tile.headers()["accept-ranges"], "bytes");
    assert_eq!(tile.headers()["cache-control"], TILE_CACHE);
    let old = get(&log, "/checkpoint").await;
    assert_eq!(old.headers()["cache-control"], CHECKPOINT_CACHE);
    for w in &mut witnesses[1..] {
        w.child.kill().unwrap();
        w.child.wait().unwrap();
    }
    assert_eq!(
        net.publish(&mut alice, &h.entries[5], |_, _| true)
            .await
            .unwrap(),
        Admission::Admitted
    );
    let pending = || {
        // Inspect a consistent copy without acquiring a second writer.
        let mut input = fs::File::open(root.join("log.db")).unwrap();
        input.lock_shared().unwrap();
        let copy = root.join("inspection");
        std::io::copy(&mut input, &mut fs::File::create(&copy).unwrap()).unwrap();
        drop(input);
        LogStore::open(copy, &DATA.log, policy())
            .unwrap()
            .publisher()
            .unwrap()
    };
    timeout(Duration::from_secs(5), async {
        while pending().outstanding().count() != 2 {
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .unwrap();
    let frozen = pending().snapshot().pending.unwrap().to_vec();
    assert_eq!(
        &get(&log, "/checkpoint").await.body()[..4763],
        &old.body()[..4763]
    );
    let mut budget = u64::MAX;
    let replay = net
        .freshen(&mut alice, &mut budget, clock, |_| true)
        .await
        .unwrap();
    assert_freshness(&replay, Freshness::Verified);
    let previous = alice.snapshot().last_verified_sync_time.unwrap();
    let expired = net
        .freshen(&mut alice, &mut budget, || Some(previous + 301), |_| true)
        .await
        .unwrap();
    assert_freshness(&expired, Freshness::NotFresh(Reason::StaleCheckpoint));
    assert_eq!(alice.snapshot().last_verified_sync_time, Some(previous));
    assert!(alice.snapshot().own[&h.owner].pending.is_some());
    drop(log);
    drop(witnesses);

    let witnesses = start_witnesses(root);
    let log = start(&witnesses);
    let cp = wait_for(&log, "/checkpoint", 3).await;
    assert_eq!(cp[..4763], frozen[..4763]);
    assert_eq!(cp[4765..frozen.len()], frozen[4765..]);
    let net = network(&log);
    assert!(
        freshen(&mut alice, &net, 3)
            .await
            .confirmed
            .contains(&h.owner)
    );
    assert!(freshen(&mut bob, &net, 3).await.confirmed.contains(&h.peer));
    assert_eq!(alice.snapshot().identities, bob.snapshot().identities);
    // Additional cosignatures can arrive between reads of the same body.
    assert_eq!(
        &alice.snapshot().checkpoint.as_ref().unwrap()[..4763],
        &bob.snapshot().checkpoint.as_ref().unwrap()[..4763]
    );
    assert_eq!(alice.snapshot().frontier, bob.snapshot().frontier);

    // Resolve the old width before slicing, even though a third entry exists.
    let path = "/tile/entries/0.p/2";
    let start = h.entries[0].len() + 4;
    let len = tile.body().len();
    let suffix = ranged_get(&log, path, &format!("bytes={start}-")).await;
    assert_eq!(suffix.status(), 206);
    assert_eq!(suffix.headers()["etag"], tile.headers()["etag"]);
    assert_eq!(
        suffix.headers()["content-range"],
        format!("bytes {start}-{}/{len}", len - 1)
    );
    assert_eq!(
        suffix.headers()["content-length"],
        (len - start).to_string()
    );
    assert_eq!(
        suffix.headers()["cache-control"],
        tile.headers()["cache-control"]
    );
    assert_eq!(suffix.body(), &tile.body().slice(start..));
    let past = ranged_get(&log, path, &format!("bytes={len}-")).await;
    assert_eq!(past.status(), 416);
    assert_eq!(past.headers()["cache-control"], "no-store");
    assert_eq!(past.headers()["content-range"], format!("bytes */{len}"));
    assert_eq!(
        ranged_get(&log, "/tile/entries/0", "bytes=1-")
            .await
            .status(),
        404
    );
    assert_eq!(
        ranged_get(&log, "/tile/0/0.p/2", "bytes=1-").await.status(),
        200
    );
    assert_eq!(
        ranged_get(&log, path, "bytes=1-2,4-").await.body(),
        tile.body()
    );

    let signer =
        verified_garbage::mldsa87::SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    let messages = Vector(include_str!("../../vectors/client-messages.txt"));
    let dk = DecapsulationKey1024::from_seed(&messages.bytes("peer_kem_seed")).unwrap();
    let mut ciphertext = Vec::new();
    let sent = Messages::new(&alice, [h.peer], [], Mode::Interactive, 100, 30)
        .encrypt(
            &signer,
            &[h.peer],
            b"offline delivery".as_slice(),
            &mut ciphertext,
        )
        .unwrap();
    assert_eq!(sent.report.signer, h.owner);
    let mut clear = Vec::new();
    let received = Messages::new(&bob, [h.owner], [(h.peer, &dk)], Mode::Interactive, 100, 30)
        .decrypt(ciphertext.as_slice(), &mut clear)
        .unwrap();
    assert_eq!(received.report.receiver, Some((h.peer, KeyUse::Active)));
    assert_eq!(clear, b"offline delivery");

    assert_eq!(
        net.revoke(&h.entries[8]).await.unwrap(),
        Admission::Admitted
    );
    assert_eq!(bob.resolve_sender(h.owner), Sender::Valid);
    wait_for(&log, "/checkpoint", 4).await;
    assert!(
        freshen(&mut alice, &net, 4)
            .await
            .own_alerts
            .contains(&h.owner)
    );
    freshen(&mut bob, &net, 4).await;
    assert_eq!(bob.resolve_sender(h.owner), Sender::Revoked);
    drop(log);
    drop(witnesses);
    let mut blocked = Vec::new();
    let result = Messages::new(&bob, [h.owner], [(h.peer, &dk)], Mode::Interactive, 100, 30)
        .decrypt(ciphertext.as_slice(), &mut blocked);
    assert_matches!(result, Err(actual_trash_client::Error::Revoked(id)) if id == h.owner);
    assert!(blocked.is_empty());
}

#[tokio::test]
async fn signing_record_failure_requires_retry_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    assert!(witness_cmd(root, 0).arg("init").status().unwrap().success());
    let id = actual_trash_keys::Identity::from(&DATA.log);
    let record = root.join("records-0").join(id.to_string());
    let genesis = fs::read(&record).unwrap();
    let server = run(&mut witness_cmd(root, 0), &[]);
    fs::rename(&record, root.join("saved")).unwrap();
    let wire = TLS.bytes_vec("cosign_request");
    let failed = post(&server, "/cosign", &wire).await;
    assert_eq!(failed.status(), 500);
    assert!(failed.body().is_empty());
    assert_eq!(get(&server, &witness_path()).await.status(), 404);
    fs::rename(root.join("saved"), &record).unwrap();
    assert_eq!(post(&server, "/cosign", &wire).await.status(), 500);
    drop(server);

    // Simulate interruption after the advance reached the primary file.
    let store = actual_trash_server::WitnessStore::open(
        root.join("w0.db"),
        &record,
        &DATA.log,
        &DATA.keys[0],
    )
    .unwrap();
    assert_matches!(
        store.cosign(&wire, || Some(100), |_, _| None),
        Err(actual_trash_server::Error::Signing)
    );
    drop(store);
    fs::write(&record, genesis).unwrap();
    let server = run(&mut witness_cmd(root, 0), &[]);
    let stale = post(&server, "/cosign", &wire).await;
    assert_eq!(stale.status(), 409);
    assert_eq!(stale.body().as_ref(), TLS.bytes_vec("stale_reply"));
    let retry = [stale.body().as_ref(), &wire[8..]].concat();
    let signed = post(&server, "/cosign", &retry).await;
    assert_eq!(signed.status(), 200);
    assert_eq!(post(&server, "/cosign", &retry).await.body(), signed.body());
    assert_eq!(get(&server, &witness_path()).await.status(), 404);
}

#[tokio::test]
async fn exact_cosign_wire_and_cached_response() {
    let dir = tempfile::tempdir().unwrap();
    files(dir.path());
    assert!(
        witness_cmd(dir.path(), 0)
            .arg("init")
            .status()
            .unwrap()
            .success()
    );
    let root = dir.path();
    fs::copy(root.join("w0.db"), root.join("old.db")).unwrap();
    let server = run(&mut witness_cmd(root, 0), &[]);
    let path = witness_path();
    let unsigned = get(&server, &path).await;
    assert_eq!(unsigned.status(), 404);
    assert_eq!(unsigned.headers()["cache-control"], "no-store");
    let wire = TLS.bytes_vec("cosign_request");
    let reply = post(&server, "/cosign", &wire).await;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.body().len(), 4635);
    let stale = post(&server, "/cosign", &wire).await;
    assert_eq!(stale.status(), 409);
    assert_eq!(stale.headers()["content-type"], "application/octet-stream");
    assert_eq!(stale.body().as_ref(), TLS.bytes_vec("stale_reply"));
    let mut retry = TLS.bytes_vec("retry_request");
    retry[9] ^= 1;
    assert_eq!(post(&server, "/cosign", &retry).await.status(), 422);
    retry[9] ^= 1;
    let signature = post(&server, "/cosign", &retry).await;
    assert_eq!(signature.status(), 200);
    assert_eq!(post(&server, "/cosign", &wire).await.status(), 422);
    assert_eq!(get(&server, &path).await.status(), 404);
    let duplicate = [&5u64.to_be_bytes()[..], &[0], &retry[retry.len() - 4763..]].concat();
    assert_eq!(
        post(&server, "/cosign", &duplicate).await.body(),
        signature.body()
    );
    retry.push(0);
    assert_eq!(post(&server, "/cosign", &retry).await.status(), 400);
    // A conflicting record after startup must block a cache hit.
    let record = root
        .join("records-0")
        .join(actual_trash_keys::Identity::from(&DATA.log).to_string());
    let valid = fs::read(&record).unwrap();
    let mut conflicting = valid.clone();
    // Two advances and responses put the latest checkpoint in the first slot.
    slots::conflict_first_record(&mut conflicting);
    fs::write(&record, conflicting).unwrap();
    assert_eq!(post(&server, "/cosign", &duplicate).await.status(), 500);
    fs::write(&record, valid).unwrap();
    drop(server);
    // A properly bound, formerly valid state file is still unsafe after a restore.
    let old = actual_trash_server::WitnessService::new(
        verified_garbage::mldsa87::SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap(),
        vec![(
            actual_trash_keys::VerifyingKey87::from_bytes(DATA.log.as_bytes()),
            root.join("old.db"),
        )],
        root.join("records-0"),
    )
    .unwrap();
    assert_matches!(old.router(), Err(actual_trash_server::Error::Rollback));
}

// Recovery tests control when the log publishes. The process restart test
// above exercises the production timer and retries independently.
struct Cluster {
    url: String,
    _witnesses: [Process; 3],
    server: JoinHandle<std::io::Result<()>>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Cluster {
    fn pins(&self) -> Deployment<'_> {
        Deployment {
            log: (&DATA.log, &self.url),
            witnesses: DATA.keys.iter().collect(),
            threshold: 2,
            faults: 0,
        }
    }

    async fn publish(&self, publisher: &mut Publisher, size: u64) {
        let mut phase = "publishing";
        timeout(Duration::from_secs(15), async {
            let outcome = publisher
                .step()
                .await
                .unwrap_or_else(|e| panic!("publishing checkpoint {size} failed: {e}"));
            assert_eq!(outcome, Outcome::Published, "checkpoint {size}");

            // Publication has committed. The first HTTPS read must see it.
            phase = "reading";
            let reply = get_url(&self.url, "/checkpoint").await;
            assert_eq!(reply.status(), 200, "checkpoint {size}");
            assert_eq!(reply.headers()["content-type"], "application/octet-stream");
            let cp = WitnessedCheckpoint::parse(reply.body())
                .unwrap()
                .verify(&DATA.log, &policy(), None)
                .unwrap();
            assert_eq!(cp.body().tree_size(), size);
        })
        .await
        .unwrap_or_else(|_| panic!("timed out {phase} checkpoint {size}"));
    }
}

async fn start_cluster(root: &Path, saved_replies: usize) -> (Cluster, Publisher) {
    files(root);
    for i in 0..3 {
        assert!(witness_cmd(root, i).arg("init").status().unwrap().success());
    }
    let witnesses = start_witnesses(root);
    let peers = witnesses
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let key =
                provision::verifying_key(fs::File::open(root.join(format!("w{i}_vk"))).unwrap())
                    .unwrap();
            (key, w.url.parse().unwrap())
        })
        .collect();
    let key = provision::signing_key(
        fs::File::open(root.join("log_seed")).unwrap(),
        Some(&DATA.log),
    )
    .unwrap();
    let log = Arc::new(LogService::new(root.join("log.db"), key, peers, 2, 0).unwrap());
    log.initialize().unwrap();
    if saved_replies > 0 {
        // Resume a genesis round whose durable observations have expired.
        let mut store = LogStore::open(root.join("log.db"), &DATA.log, policy()).unwrap();
        let cp = &HISTORY.checkpoints[0];
        store
            .begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
            .unwrap();
        for entry in cp[4765..].as_chunks::<4699>().0.iter().take(saved_replies) {
            let id = Identity::from_bytes(*entry.first_chunk().unwrap());
            store.accept(id, &entry[64..]).unwrap();
        }
    }
    let router = axum::Router::new().nest("/keys", log.router().unwrap());
    let tls = https::acceptor(&TLS.bytes_vec("chain"), &TLS.bytes_vec("key")).unwrap();
    let listener = https::Listener::bind("127.0.0.1:0".parse().unwrap(), Some(tls))
        .await
        .unwrap();
    let url = format!("https://{}/keys", listener.local_addr().unwrap());
    let server = tokio::spawn(listener.serve(router, std::future::pending()));
    let cluster = Cluster {
        url,
        _witnesses: witnesses,
        server,
    };
    let publisher = Publisher::new(log, Some(connector(&TLS.bytes_vec("ca")).unwrap())).unwrap();
    (cluster, publisher)
}

#[tokio::test]
async fn resumed_round_keeps_collecting_after_a_stale_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, mut publisher) = start_cluster(dir.path(), 1).await;
    cluster.publish(&mut publisher, 0).await;
    // The durable witness plus one live responder published the body.
    // The second live responder supplies the missing fresh observation.
    let reply = get_url(&cluster.url, "/checkpoint").await;
    let cp = WitnessedCheckpoint::parse(reply.body())
        .unwrap()
        .verify(&DATA.log, &policy(), None)
        .unwrap();
    assert!(cp.observed_at(clock().unwrap()).is_some());
    assert_eq!(publisher.step().await.unwrap(), Outcome::NoGrowth);
}

#[tokio::test]
async fn log_cache_validation_across_publication() {
    let dir = tempfile::tempdir().unwrap();
    let (cluster, mut publisher) = start_cluster(dir.path(), 2).await;
    let url = &cluster.url;
    let send =
        |request: axum::http::request::Builder| exchange(url, request.body(Bytes::new()).unwrap());
    let checkpoint = "/checkpoint";
    let events = "/tile/entries/0.p/1";
    let hashes = "/tile/0/0.p/1";
    // A restarted publisher must renew the original quorum immediately.
    let initial = get_url(url, checkpoint).await;
    let journal = fs::read(dir.path().join("log.db")).unwrap();
    cluster.publish(&mut publisher, 0).await;
    assert_eq!(publisher.step().await.unwrap(), Outcome::NoGrowth);
    let old =
        send(Request::get(checkpoint).header("if-none-match", &initial.headers()["etag"])).await;
    assert_eq!(old.status(), 200);
    assert_ne!(old.headers()["etag"], initial.headers()["etag"]);
    assert_eq!(&old.body()[..4763], &initial.body()[..4763]);
    assert_eq!(old.body().len(), initial.body().len() + 4699);
    assert_eq!(fs::read(dir.path().join("log.db")).unwrap(), journal);
    for path in [events, hashes, "/tile/entries/0", "/unknown"] {
        let missing = send(Request::get(path).header("if-none-match", "*")).await;
        assert_eq!(missing.status(), 404);
        assert_eq!(missing.headers()["cache-control"], "no-store");
        assert!(!missing.headers().contains_key("etag"));
    }
    let wrong_method = send(Request::post(events)).await;
    assert_eq!(wrong_method.status(), 405);
    assert_eq!(wrong_method.headers()["cache-control"], "no-store");
    let post = Request::post("/submit/event")
        .header("content-type", "application/octet-stream")
        .body(Bytes::copy_from_slice(&HISTORY.entries[0]))
        .unwrap();
    let receipt = exchange(url, post).await;
    assert_eq!(receipt.status(), 200);
    assert_eq!(receipt.headers()["cache-control"], "no-store");

    for (path, policy) in [
        (events, TILE_CACHE),
        (hashes, TILE_CACHE),
        (checkpoint, CHECKPOINT_CACHE),
    ] {
        let full = get_url(url, path).await;
        assert_eq!(full.status(), 200);
        let tag = full.headers()["etag"].to_str().unwrap();
        assert!(tag.starts_with('"') && tag.ends_with('"'));
        assert_eq!(full.headers()["cache-control"], policy);
        let head = send(Request::head(path).header("range", "bytes=1-")).await;
        assert_eq!(head.status(), 200);
        assert!(head.body().is_empty());
        for name in ["etag", "content-length", "content-type", "cache-control"] {
            assert_eq!(head.headers()[name], full.headers()[name]);
        }
        let check = send(
            Request::get(path)
                .header("if-none-match", r#""old,tag""#)
                .header("if-none-match", format!(r#""other", W/{tag}"#))
                .header("range", "bytes=1-"),
        )
        .await;
        assert_eq!(check.status(), 304);
        assert!(check.body().is_empty());
        assert_eq!(check.headers()["etag"], tag);
        assert_eq!(check.headers()["cache-control"], policy);
        if let Some(length) = check.headers().get("content-length") {
            assert_eq!(length, full.headers()["content-length"]);
        }
    }

    let revalidate = || {
        send(
            Request::get(checkpoint)
                .header("cache-control", "no-cache")
                .header("if-none-match", &old.headers()["etag"]),
        )
    };
    assert_eq!(revalidate().await.status(), 304);
    cluster.publish(&mut publisher, 1).await;
    let new = revalidate().await;
    assert_eq!(new.status(), 200);
    assert_ne!(new.headers()["etag"], old.headers()["etag"]);
    assert_ne!(new.body(), old.body());
}

#[tokio::test]
async fn durable_client_reopens_between_admission_and_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (cluster, mut publisher) = start_cluster(root, 0).await;
    cluster.publish(&mut publisher, 0).await;
    let deployment = cluster.pins();
    let path = root.join("client.store");
    let reopen = || ClientStore::open(&path, deployment.clone()).unwrap();
    let ca = TLS.bytes_vec("ca");
    let h = &*HISTORY;
    let mut store = ClientStore::create(&path, deployment.clone()).unwrap();
    store.register_own(h.owner, None).unwrap();

    // A local write failure must prevent submission.
    let block = client_store::Block::new(&path);
    assert_matches!(
        store.publish(&ca, &h.entries[0]).await,
        Err(StoreError::Io(_))
    );
    assert_eq!(
        actual_trash_server::audit_log(root.join("log.db"), &DATA.log, policy(), None)
            .unwrap()
            .size,
        0
    );
    drop(block);
    assert_eq!(
        store.publish(&ca, &h.entries[0]).await.unwrap(),
        Admission::Admitted
    );
    drop(store);
    cluster.publish(&mut publisher, 1).await;

    let mut store = reopen();
    let mut budget = 100;
    let deferred = store.freshen(&ca, &mut budget, clock).await.unwrap();
    assert_freshness(&deferred, Freshness::NotFresh(Reason::BudgetDeferred));
    drop(store);
    let mut store = reopen();
    let state = store.client().unwrap().snapshot();
    assert_eq!(state.freshness, Some(deferred.freshness));
    assert!(state.checkpoint.is_none());
    assert!(state.identities.is_empty());
    assert_eq!(
        store.pending_publish(h.owner).unwrap().as_ref(),
        Some(&h.entries[0])
    );

    budget = u64::MAX;
    let sync = store.freshen(&ca, &mut budget, clock).await.unwrap();
    assert_freshness(&sync, Freshness::Verified);
    assert!(sync.report.confirmed.contains(&h.owner));
    drop(store);
    let mut store = reopen();
    assert!(store.pending_publish(h.owner).unwrap().is_none());
    assert!(store.client().unwrap().own_state_matches(h.owner));
    assert_eq!(
        store
            .network(&ca)
            .unwrap()
            .revoke(&h.entries[8])
            .await
            .unwrap(),
        Admission::Admitted
    );
    cluster.publish(&mut publisher, 2).await;
    let mut expected = store.client().unwrap().snapshot().clone();
    budget = 100;
    let deferred = store.freshen(&ca, &mut budget, clock).await.unwrap();
    assert_freshness(&deferred, Freshness::NotFresh(Reason::BudgetDeferred));
    expected.freshness = Some(deferred.freshness);
    drop(store);
    let mut store = reopen();
    assert_eq!(store.client().unwrap().snapshot(), &expected);
    // After reopening, the exact bytes of the Revoke alone must suffice.
    budget = (4 + h.entries[8].len()) as u64;
    let sync = store.freshen(&ca, &mut budget, clock).await.unwrap();
    assert_eq!(budget, 0);
    assert_freshness(&sync, Freshness::Verified);
    assert!(sync.report.own_alerts.contains(&h.owner));
    drop(store);
    assert!(reopen().client().unwrap().is_revoked(h.owner));
}

#[tokio::test]
async fn two_local_identities_rotate_restart_and_revoke() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (cluster, mut publisher) = start_cluster(root, 0).await;
    cluster.publish(&mut publisher, 0).await;
    let config = || cluster.pins();
    let ca = TLS.bytes_vec("ca");
    let mut budget = u64::MAX;
    let mut alice = ClientStore::create(root.join("alice"), config()).unwrap();
    let mut bob = ClientStore::create(root.join("bob"), config()).unwrap();
    let a = alice.generate_identity().unwrap();
    let b = bob.generate_identity().unwrap();
    let revoke = alice
        .revoke_certificate(alice.signer(a).unwrap().software().unwrap())
        .unwrap();
    alice.pin_contact("Bob", b).unwrap();
    bob.pin_contact("Alice", a).unwrap();
    for (client, id, choice) in [
        (&mut alice, a, Publication::SigningOnly),
        (&mut bob, b, Publication::Rotate),
    ] {
        let raw = client
            .prepare_publish(client.signer(id).unwrap().software().unwrap(), choice)
            .unwrap();
        assert_eq!(
            client.publish(&ca, &raw).await.unwrap(),
            Admission::Admitted
        );
    }
    cluster.publish(&mut publisher, 2).await;
    for (client, id) in [(&mut alice, a), (&mut bob, b)] {
        let sync = client.freshen(&ca, &mut budget, clock).await.unwrap();
        assert!(sync.report.confirmed.contains(&id));
    }
    let send = |store: &ClientStore<'_>| {
        let local = store.local().unwrap();
        let mut frame = Vec::new();
        let sent = local
            .messages(Mode::Interactive, 22, 30)
            .encrypt(
                local.signer(a).unwrap().software().unwrap(),
                &[local.contacts()["Bob"]],
                b"hello".as_slice(),
                &mut frame,
            )
            .unwrap();
        assert_eq!(sent.report.signer, a);
        frame
    };
    let receive = |store: &ClientStore<'_>, frame: &[u8], usage: Option<KeyUse>| {
        let local = store.local().unwrap();
        let mut output = Vec::new();
        let outcome = local
            .messages(Mode::Automated, 22, 30)
            .decrypt(frame, &mut output);
        if let Some(usage) = usage {
            let report = outcome.unwrap().report;
            assert_eq!(report.signer, local.contacts()["Alice"]);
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
    drop(bob);
    let reopen = || ClientStore::open(root.join("bob"), config()).unwrap();
    let mut bob = reopen();
    let pending = bob.pending_publish(b).unwrap().unwrap();
    assert_eq!(pending, rotation);
    let observer = reopen();
    assert_eq!(
        bob.submit_pending(&ca, b, None).await.unwrap(),
        Admission::Admitted
    );
    // Submission must not write a new generation or invalidate other readers.
    assert_eq!(observer.pending_publish(b).unwrap(), Some(rotation));
    drop(observer);
    cluster.publish(&mut publisher, 3).await;
    drop(alice);
    let mut alice = ClientStore::open(root.join("alice"), config()).unwrap();
    assert_freshness(
        &alice.freshen(&ca, &mut budget, clock).await.unwrap(),
        Freshness::Verified,
    );
    let new = send(&alice);
    receive(&bob, &new, Some(KeyUse::Pending));
    receive(&bob, &old, Some(KeyUse::Active));
    assert!(
        bob.freshen(&ca, &mut budget, clock)
            .await
            .unwrap()
            .report
            .confirmed
            .contains(&b)
    );
    drop(bob);
    let mut bob = reopen();
    receive(&bob, &old, Some(KeyUse::Retired));
    receive(&bob, &new, Some(KeyUse::Active));
    assert_matches!(
        bob.submit_pending(&ca, b, None).await,
        Err(StoreError::NoPendingPublication)
    );
    assert_eq!(bob.prune_retired(b).unwrap(), 1);
    receive(&reopen(), &old, None);
    assert_eq!(
        alice
            .network(&ca)
            .unwrap()
            .submit_revoke(&revoke)
            .await
            .unwrap(),
        Admission::Admitted
    );
    cluster.publish(&mut publisher, 4).await;
    assert_freshness(
        &bob.freshen(&ca, &mut budget, clock).await.unwrap(),
        Freshness::Verified,
    );
    let bob = reopen();
    assert!(bob.client().unwrap().is_revoked(a));
    receive(&bob, &new, None);
}

#[tokio::test]
async fn peer_limit_uses_socket_address_and_separates_active_revocations() {
    let dir = tempfile::tempdir().unwrap();
    files(dir.path());
    let command = || {
        let mut log = Command::new(LOG);
        log.current_dir(dir.path()).args([
            "--db",
            "log.db",
            "--signing-seed",
            "log_seed",
            "--threshold",
            "0",
        ]);
        log
    };
    assert!(command().arg("init").status().unwrap().success());
    let log = run(
        &mut command(),
        &["--max-per-ip", "1", "--window-seconds", "4294967295"],
    );
    let path = "/submit/event";
    assert_eq!(post(&log, path, &HISTORY.entries[0]).await.status(), 200);
    for i in [1, 7] {
        let blocked = exchange(
            &log.url,
            Request::post(path)
                .header("content-type", "application/octet-stream")
                .header("x-forwarded-for", format!("192.0.2.{i}"))
                .body(Bytes::copy_from_slice(&HISTORY.entries[i]))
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
    assert_eq!(post(&log, path, &HISTORY.entries[8]).await.status(), 200);
}
