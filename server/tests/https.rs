//! A log, three witnesses and two clients, all protocol I/O over HTTPS.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::client::{Client, Freshness, Reply};
use actual_trash_server::{
    LogStore,
    https::{Endpoint, connector},
};
use axum::{
    body::Bytes,
    http::{Request, Response},
};
use key_events::{
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, new_client, witness},
    server::policy,
    vector::Vector,
};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use tokio::time::{sleep, timeout};

const TLS: Vector = Vector(include_str!("../../vectors/https.txt"));
const LOG: &str = env!("CARGO_BIN_EXE_actual-trash-log");
const WITNESS: &str = env!("CARGO_BIN_EXE_actual-trash-witness");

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

async fn exchange(process: &Process, request: Request<Bytes>) -> Response<Bytes> {
    let url: Endpoint = process.url.parse().unwrap();
    let tls = connector(&TLS.bytes_vec("ca")).unwrap();
    url.exchange(&tls, request, 100_000).await.unwrap()
}

async fn get(process: &Process, path: &str) -> Response<Bytes> {
    exchange(
        process,
        Request::get(path)
            .header("cache-control", "no-cache")
            .body(Bytes::new())
            .unwrap(),
    )
    .await
}

async fn post(process: &Process, path: &str, bytes: &[u8]) -> Response<Bytes> {
    exchange(
        process,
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
            assert!(matches!(reply.status().as_u16(), 200 | 404));
            sleep(Duration::from_millis(80)).await;
        }
    })
    .await
    .expect("checkpoint failed to advance")
}

async fn freshen(client: &mut Client<'_>, server: &Process, witnesses: &[Process; 3], n: u64) {
    let cp = wait_for(server, "/checkpoint", n).await;
    let mut check = client.begin(&cp).unwrap();
    // At least a quorum of origins has cosigned this body. A third may still lag.
    for (i, origin) in witnesses.iter().enumerate() {
        let reply = get(origin, &witness_path()).await;
        assert_eq!(reply.headers()["cache-control"], "no-store");
        if reply.status() == 200 && reply.body()[..136] == cp[..136] {
            check = check
                .observe(witness(i), Reply::Direct(reply.body()))
                .unwrap();
        }
    }
    let mut ingest = check.checks(None).unwrap().verify(|_| None).unwrap();
    let tile = ingest.next_tile().unwrap();
    assert_eq!(tile.width() as u64, n);
    let reply = get(server, &format!("/tile/entries/0.p/{n}")).await;
    assert!(
        reply.headers()["cache-control"]
            .to_str()
            .unwrap()
            .contains("immutable")
    );
    ingest.feed(reply.body()).unwrap();
    ingest
        .finish_tile()
        .unwrap()
        .commit(100, |_, _| true)
        .unwrap();
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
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
    let submit = |i: usize| post(&log, "/submit/event", &HISTORY.entries[i]);
    let (a, b) = tokio::join!(submit(0), submit(0));
    let mut statuses = [a.status().as_u16(), b.status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 409]);
    assert!(a.body().is_empty() && b.body().is_empty());
    assert_eq!(submit(1).await.status(), 200);
    let mut returning = new_client();
    freshen(&mut returning, &log, &witnesses, 2).await;
    let old = get(&log, "/checkpoint").await;
    assert_eq!(old.headers()["cache-control"], "public, max-age=5");
    for w in &mut witnesses[1..] {
        w.child.kill().unwrap();
        w.child.wait().unwrap();
    }
    assert_eq!(submit(5).await.status(), 200);
    wait_for(&witnesses[0], &witness_path(), 3).await;
    let pending = || {
        LogStore::open(root.join("log.db"), &DATA.log, policy())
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
    assert_eq!(get(&log, "/checkpoint").await.body(), old.body());
    drop(log);
    drop(witnesses);

    let witnesses = start_witnesses(root);
    let log = start(&witnesses);
    let cp = wait_for(&log, "/checkpoint", 3).await;
    assert_eq!(cp[..4763], frozen[..4763]);
    assert_eq!(cp[4765..frozen.len()], frozen[4765..]);
    let mut fresh = new_client();
    freshen(&mut returning, &log, &witnesses, 3).await;
    freshen(&mut fresh, &log, &witnesses, 3).await;
    assert_eq!(fresh.snapshot(), returning.snapshot());
}

#[tokio::test]
async fn signing_record_failure_requires_retry_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    files(root);
    assert!(witness_cmd(root, 0).arg("init").status().unwrap().success());
    let id = actual_trash_keys::Identity::from(&DATA.log);
    let record = rusqlite::Connection::open(root.join("records-0").join(id.to_string())).unwrap();
    record
        .execute_batch(
            "CREATE TRIGGER interrupt BEFORE UPDATE ON checkpoint
         BEGIN SELECT RAISE(ABORT, 'record write failed'); END;",
        )
        .unwrap();

    let server = run(&mut witness_cmd(root, 0), &[]);
    let wire = TLS.bytes_vec("cosign_request");
    let failed = post(&server, "/cosign", &wire).await;
    assert_eq!(failed.status(), 500);
    assert!(failed.body().is_empty());
    assert_eq!(get(&server, &witness_path()).await.status(), 404);
    drop(server);

    // The primary advance is durable even though the signer never ran.
    record.execute_batch("DROP TRIGGER interrupt").unwrap();
    let server = run(&mut witness_cmd(root, 0), &[]);
    let stale = post(&server, "/cosign", &wire).await;
    assert_eq!(stale.status(), 409);
    assert_eq!(stale.body().as_ref(), TLS.bytes_vec("stale_reply"));
    let retry = [stale.body().as_ref(), &wire[8..]].concat();
    let signed = post(&server, "/cosign", &retry).await;
    assert_eq!(signed.status(), 200);
    let served = get(&server, &witness_path()).await;
    assert_eq!(served.status(), 200);
    assert_eq!(&served.body()[4763..], signed.body().as_ref());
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
    assert_eq!(reply.body().len(), 4627);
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
    let signed = get(&server, &path).await;
    assert_eq!(signed.body().len(), 9390);
    assert_eq!(&signed.body()[4763..], signature.body().as_ref());
    let duplicate = [&5u64.to_be_bytes()[..], &[0], &signed.body()[..4763]].concat();
    assert_eq!(
        post(&server, "/cosign", &duplicate).await.body(),
        signature.body()
    );
    retry.push(0);
    assert_eq!(post(&server, "/cosign", &retry).await.status(), 400);
    drop(server);
    // A properly bound, formerly valid database is still unsafe after a restore.
    let old = actual_trash_server::WitnessService::new(
        verified_garbage::mldsa87::SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap(),
        vec![(
            actual_trash_keys::VerifyingKey87::from_bytes(DATA.log.as_bytes()),
            root.join("old.db"),
        )],
        root.join("records-0"),
    )
    .unwrap();
    assert!(matches!(
        std::sync::Arc::new(old).router(),
        Err(actual_trash_server::Error::Rollback)
    ));
}
