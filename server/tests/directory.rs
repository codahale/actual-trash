//! Provision a standalone directory and replicate through the public HTTPS endpoints.
#![forbid(unsafe_code)]

#[path = "../../test-support/vector.rs"]
pub mod vector;

use actual_trash_https::{BINARY, Endpoint, connector};
use actual_trash_keys::{
    Event, Identity, SigningRequest,
    certificate::{Body, CosignResponse, Pins},
    directory::{Directory, Leaf, Prefix, verify_group},
    tlog::leaf_hash,
};
use actual_trash_server::storage::{Role, Store};
use axum::{body::Bytes, http::Request};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};
use tokio::time::{sleep, timeout};
use verified_garbage::mldsa87::SigningKey87;

const DIRECTORY: &str = env!("CARGO_BIN_EXE_actual-trash-directory");
const WITNESS: &str = env!("CARGO_BIN_EXE_actual-trash-witness");
const LOG: &str = env!("CARGO_BIN_EXE_actual-trash-log");
const TLS: vector::Vector = vector::Vector(include_str!("../../vectors/https.txt"));

fn key(seed: u8) -> SigningKey87 {
    SigningKey87::from_seed(&[seed; 32]).unwrap()
}

fn pins(root: &Path) {
    for (name, seed) in [("log", 1), ("witness", 2)] {
        fs::write(root.join(name), key(seed).verifying_key().as_bytes()).unwrap();
    }
}

fn directory(root: &Path) -> Command {
    let mut cmd = Command::new(DIRECTORY);
    cmd.current_dir(root).args([
        "--db",
        "directory.db",
        "--log-key",
        "log",
        "--witness",
        "witness",
        "--threshold",
        "1",
    ]);
    cmd
}

fn success(cmd: &mut Command) -> String {
    let output = cmd.output().unwrap();
    assert!(
        output.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn directory_requires_fixed_public_pins_and_explicit_upstream_trust() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    pins(root);
    let run = |args: &[&str]| directory(root).args(args).output().unwrap();
    assert!(!run(&["--signing-seed", "log", "init"]).status.success());
    assert!(!run(&["--faults", "1", "init"]).status.success());
    success(directory(root).arg("init"));
    assert!(!run(&["init"]).status.success());
    let status = success(directory(root).arg("status"));
    assert_eq!(status, "serving=none halted=false\n");
    fs::write(root.join("witness"), key(3).verifying_key().as_bytes()).unwrap();
    assert!(!run(&["status"]).status.success());
    pins(root);

    let missing = run(&["recover", "--log-url", "https://localhost"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("--ca"));
    for args in [
        &["recover", "--log-url", "http://localhost/"][..],
        &["recover", "--log-url", "http://localhost", "--ca", "log"],
        &[
            "serve",
            "--log-url",
            "http://localhost",
            "--listen",
            "127.0.0.1:0",
            "--plaintext",
            "--interval-seconds",
            "0",
        ],
    ] {
        assert!(!run(args).status.success(), "{args:?}");
    }
    assert_eq!(success(directory(root).arg("status")), status);
}

#[test]
fn status_identifies_a_halted_target_offline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    pins(root);
    success(directory(root).arg("init"));
    let log = key(1);
    let witness = key(2);
    let owner = key(4);
    let policy = Pins::new(log.verifying_key(), [witness.verifying_key()], 1, 0).unwrap();
    let req = SigningRequest::revoke(owner.verifying_key());
    let sig = owner.sign(req.message(), req.context()).unwrap();
    let mut raw = req.finish(&sig).unwrap();
    let mut tree = Directory::default();
    tree.append(&Event::parse(&raw).unwrap().verify().unwrap())
        .unwrap();
    *raw.last_mut().unwrap() ^= 1;
    let target = Body::from_parts(
        Identity::from(log.verifying_key()),
        1,
        leaf_hash(&raw),
        tree.root(),
        tree.population().clone(),
    )
    .unwrap();
    let signature = log.sign(&target.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 1u64.to_be_bytes().to_vec();
    reply.extend(
        witness
            .sign(&target.timestamped(1), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let responses = [(
        Identity::from(witness.verifying_key()),
        CosignResponse::parse(&reply).unwrap(),
    )];
    let cert = policy
        .assemble(&target, &signature, &responses.into())
        .unwrap();
    let mut store = Store::open(&root.join("directory.db"), Role::Directory, policy).unwrap();
    assert!(store.replay(&cert, 0, &[&raw], &[], 1).is_err());
    drop(store);
    assert_eq!(
        success(directory(root).arg("status")),
        "serving=none halted=true target=1 batch_start=0\n"
    );
}

struct Service {
    child: Child,
    url: String,
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Service {
    fn start(cmd: &mut Command, extra: &[&str]) -> Self {
        let child = cmd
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
        let mut service = Self {
            child,
            url: String::new(),
        };
        let stderr = service.child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(url) = line.strip_prefix("listening on ") {
                    let _ = tx.send(url.to_owned());
                } else {
                    eprintln!("{line}");
                }
            }
        });
        service.url = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("service startup");
        service
    }

    async fn exchange(&self, request: Request<Bytes>) -> (u16, Bytes) {
        let endpoint: Endpoint = self.url.parse().unwrap();
        let tls = connector(&TLS.bytes_vec("ca")).unwrap();
        let answer = endpoint.exchange(&tls, request, 100_000).await.unwrap();
        if answer.status().is_client_error() || answer.status().is_server_error() {
            assert_eq!(answer.headers()["cache-control"], "no-store");
        }
        (answer.status().as_u16(), answer.into_body())
    }

    async fn get(&self, path: &str, status: u16) -> Bytes {
        let (code, bytes) = self
            .exchange(Request::get(path).body(Bytes::new()).unwrap())
            .await;
        assert_eq!(code, status, "{path}");
        bytes
    }

    async fn checkpoint(&self, size: u64) -> Bytes {
        timeout(Duration::from_secs(20), async {
            loop {
                let (code, bytes) = self
                    .exchange(Request::get("/checkpoint").body(Bytes::new()).unwrap())
                    .await;
                match code {
                    200 if bytes[64..72] == size.to_be_bytes() => return bytes,
                    200 | 404 => sleep(Duration::from_millis(100)).await,
                    _ => panic!("unexpected checkpoint response {code}"),
                }
            }
        })
        .await
        .expect("checkpoint advance")
    }
}

#[tokio::test]
async fn replicate_and_restart_offline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    pins(root);
    for name in ["ca", "chain", "key"] {
        fs::write(root.join(name), TLS.bytes_vec(name)).unwrap();
    }
    success(directory(root).arg("init"));

    fs::write(root.join("log.seed"), [1; 32]).unwrap();
    fs::write(root.join("witness.seed"), [2; 32]).unwrap();
    fs::create_dir(root.join("records")).unwrap();
    let witness_command = || {
        let mut cmd = Command::new(WITNESS);
        cmd.current_dir(root).args([
            "--signing-seed",
            "witness.seed",
            "--checkpoint-dir",
            "records",
            "--log",
            "log=primary",
            "--witness",
            "witness",
            "--threshold",
            "1",
        ]);
        cmd
    };
    success(witness_command().arg("init"));
    let witness = Service::start(&mut witness_command(), &[]);
    let log_command = || {
        let mut cmd = Command::new(LOG);
        cmd.current_dir(root).args([
            "--signing-seed",
            "log.seed",
            "--db",
            "log.db",
            "--independent",
            "log.record",
            "--witness",
            &format!("witness={}", witness.url),
            "--threshold",
            "1",
        ]);
        cmd
    };
    success(log_command().arg("init"));
    let log = Service::start(
        &mut log_command(),
        &["--ca", "ca", "--interval-seconds", "1"],
    );
    let url = log.url.clone();
    let start = || {
        Service::start(
            &mut directory(root),
            &["--log-url", &url, "--ca", "ca", "--interval-seconds", "1"],
        )
    };
    let replica = start();
    for service in [&witness, &log, &replica] {
        service.get("/unknown", 404).await;
    }
    let genesis = replica.checkpoint(0).await;
    let log_key = key(1);
    let signer = key(2);
    let policy = Pins::new(log_key.verifying_key(), [signer.verifying_key()], 1, 0).unwrap();
    assert_eq!(
        policy.verify(&genesis).unwrap().body(),
        &Body::genesis(log_key.verifying_key())
    );
    drop(replica);

    // Publish while the directory is offline.
    let owner = key(4);
    let id = Identity::from(owner.verifying_key());
    let request = SigningRequest::revoke(owner.verifying_key());
    let sig = owner.sign(request.message(), request.context()).unwrap();
    let raw = request.finish(&sig).unwrap();
    let submit = Request::post("/submit/event")
        .header("content-type", BINARY)
        .body(Bytes::copy_from_slice(&raw))
        .unwrap();
    assert_eq!(log.exchange(submit).await, (200, Bytes::new()));
    let cert = log.checkpoint(1).await;
    let replica = start();
    assert_eq!(replica.checkpoint(1).await, cert);
    drop((replica, log, witness));
    assert_eq!(
        success(directory(root).arg("status")),
        "serving=1 halted=false\n"
    );

    // An upstream outage cannot change a locally replayed representation.
    let replica = start();
    assert_eq!(replica.get("/checkpoint", 200).await, cert);
    replica.get("/events/0/1", 404).await;
    assert_eq!(
        replica.get("/extension/0/1", 200).await,
        leaf_hash(&raw).as_slice()
    );
    let mut tree = Directory::default();
    tree.append(&Event::parse(&raw).unwrap().verify().unwrap())
        .unwrap();
    let verified = policy.verify(&cert).unwrap();
    assert_eq!(verified.body().directory_root(), tree.root());
    let digest = Identity::from_bytes(tree.root().digest);
    let prefix = Prefix::new(id, 0).unwrap();
    let proof = replica.get(&format!("/proof/{digest}/-"), 200).await;
    assert_eq!(proof, tree.group_proof(prefix).unwrap());
    let bucket = verify_group(1, tree.root(), tree.population(), prefix, &proof)
        .unwrap()
        .pop()
        .unwrap();
    let (leaf, path) = tree.next_opening(&mut bucket.openings()).unwrap().unwrap();
    let mut record = raw.clone();
    record.extend(0u64.to_be_bytes());
    record.extend(1u64.to_be_bytes());
    record.extend(leaf.head);
    record.extend(path);
    assert_eq!(
        replica.get(&format!("/bucket/-/{digest}/1"), 200).await,
        record
    );
    let from = Identity::from_bytes(Leaf::empty(id).head);
    let to = Identity::from_bytes(leaf.head);
    let mut history = ((8 + raw.len()) as u32).to_be_bytes().to_vec();
    history.extend(0u64.to_be_bytes());
    history.extend(raw);
    assert_eq!(
        replica.get(&format!("/audit/{id}/{from}/{to}"), 200).await,
        history
    );
}
