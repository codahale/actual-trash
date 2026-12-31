//! Disk schedules shared with the property tests and storage fuzzers.
use crate::key_events::HISTORY;
use actual_trash_keys::{
    Event, Identity, VerifiedEvent,
    certificate::{Body, CosignResponse, Signature, WITNESS_RENEWAL},
    directory::Directory,
    tlog::{Frontier, cover, leaf_hash},
};
use actual_trash_server::{
    Error,
    storage::log::{Config, Limits, Log, Round},
    validating::{self, Service},
};
use axum::{
    Router,
    body::{Bytes, to_bytes},
    http::Request,
};
use std::{collections::BTreeMap, fs, path::Path, sync::LazyLock};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

pub fn key(i: u8) -> SigningKey87 {
    SigningKey87::from_seed(&[i; 32]).unwrap()
}

pub static LOG: LazyLock<SigningKey87> = LazyLock::new(|| key(7));
static EVENTS: LazyLock<Vec<VerifiedEvent<'static>>> = LazyLock::new(|| {
    HISTORY
        .iter()
        .map(|raw| Event::parse(raw).unwrap().verify().unwrap())
        .collect()
});

pub fn config(root: &Path) -> Config {
    Config {
        db: root.join("log"),
        independent: root.join("log-record"),
        log: LOG.verifying_key().clone(),
        witnesses: (1..=3).map(|i| key(i).verifying_key().clone()).collect(),
        threshold: 2,
        faults: 0,
    }
}

pub fn witness(root: &Path, i: u8) -> validating::Config {
    let log = config(root);
    validating::Config {
        primary: root.join(format!("w{i}")),
        independent: root.join(format!("record{i}")),
        log: log.log,
        witnesses: log.witnesses,
        threshold: log.threshold,
        faults: log.faults,
    }
}

pub fn router(root: &Path, i: u8) -> Router {
    Service::open(key(i), vec![witness(root, i)])
        .unwrap()
        .router()
}

pub async fn post(router: &Router, wire: impl Into<axum::body::Body>) -> (u16, Bytes) {
    let req = Request::post("/cosign")
        .header("content-type", "application/octet-stream")
        .body(wire.into())
        .unwrap();
    let response = router.clone().oneshot(req).await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status().as_u16();
    (
        status,
        to_bytes(response.into_body(), CosignResponse::SIZE)
            .await
            .unwrap(),
    )
}

pub fn signed(body: &Body, i: u8, now: u64) -> Vec<u8> {
    let mut bytes = now.to_be_bytes().to_vec();
    bytes.extend(
        key(i)
            .sign(&body.timestamped(now), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    bytes
}

fn replay(indices: &[usize]) -> (Body, Directory) {
    let mut map = Directory::default();
    let mut frontier = Frontier::default();
    for &i in indices {
        map.append(&EVENTS[i]).unwrap();
        frontier.append(leaf_hash(&HISTORY[i])).unwrap();
    }
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, &map).unwrap();
    (body, map)
}

// Every fixture event belongs to the same identity. Reconstruct the exact
// raw suffix and authenticated prior leaf independently of the disk indexes.
fn validation(indices: &[usize], base: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for &i in &indices[base..] {
        data.extend_from_slice(&HISTORY[i]);
    }
    if base != indices.len() {
        let (_, map) = replay(&indices[..base]);
        data.extend(map.witness_proof(&[EVENTS[0].event().identity()]).unwrap());
    }
    data
}

fn roots(indices: &[usize], old: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (start, height) in cover(old, indices.len() as u64).unwrap() {
        let end = start + (1 << height);
        let mut frontier = Frontier::default();
        for &index in &indices[start as usize..end as usize] {
            frontier.append(leaf_hash(&HISTORY[index])).unwrap();
        }
        bytes.extend(frontier.root());
    }
    bytes
}

// Reuse the bytes of a cleanly closed deployment to avoid synchronizing
// initialization and three genesis transactions on every fuzz input.
static GENESIS: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    cfg.initialize().unwrap();
    let log = Log::open(cfg.clone()).unwrap();
    let genesis = log.prepare(&LOG, false).unwrap().unwrap();
    for i in [1, 2] {
        let id = Identity::from(key(i).verifying_key());
        assert!(
            log.collect(&genesis.body, id, &signed(&genesis.body, i, 0))
                .unwrap()
        );
    }
    drop(log);
    (
        fs::read(cfg.db).unwrap(),
        fs::read(cfg.independent).unwrap(),
    )
});

struct Pending {
    round: Round,
    request: Bytes,
    replies: BTreeMap<Identity, Vec<u8>>,
}

/// Low nibble selects an admission, reservation, witness or interval read.
/// Bit 4 damages a signature or selects the wrong key. Bit 7 reopens the log.
pub fn check_log_storage(ops: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    fs::write(&cfg.db, &GENESIS.0).unwrap();
    fs::write(&cfg.independent, &GENESIS.1).unwrap();
    let pins = cfg.pins().unwrap();
    let mut log = Log::open(cfg.clone()).unwrap();
    let mut admitted = Vec::new();
    let mut published = 0;
    let mut pending: Option<Pending> = None;
    let mut certified = BTreeMap::new();
    let mut changed = false;
    for &op in ops {
        let bad = op & 16 != 0;
        match usize::from(op & 15) {
            i @ 0..=11 => {
                if bad {
                    let mut raw = HISTORY[i].clone();
                    *raw.last_mut().unwrap() ^= 1;
                    assert!(Event::parse(&raw).unwrap().verify().is_err());
                } else {
                    let expected = admitted
                        .iter()
                        .position(|&old| HISTORY[old] == HISTORY[i])
                        .unwrap_or_else(|| {
                            changed = true;
                            admitted.push(i);
                            admitted.len() - 1
                        });
                    assert_eq!(
                        log.admit(&EVENTS[i], Limits::default(), 0).unwrap(),
                        expected as u64
                    );
                }
            }
            12 if bad => assert!(matches!(
                log.prepare(&key(3), true),
                Err(Error::Configuration)
            )),
            12 => {
                let round = log.prepare(&LOG, true).unwrap().unwrap();
                if pending.is_none() {
                    let (body, _) = replay(&admitted);
                    assert_eq!(round.body, body);
                    assert_eq!(round.base, published as u64);
                    assert_eq!(round.renewal, published == admitted.len());
                    let request = log.request(&round, None, false).unwrap().unwrap();
                    let offset = 8 + body.encoded_len();
                    assert_eq!(&request[..8], round.base.to_be_bytes());
                    assert_eq!(&request[8..offset], body.encode());
                    let end = offset + size_of::<Signature>();
                    body.verify_log(&cfg.log, request[offset..end].try_into().unwrap())
                        .unwrap();
                    assert_eq!(request[end], 0);
                    assert_eq!(&request[end + 1..], validation(&admitted, published));
                    if !round.renewal {
                        changed = true;
                        pending = Some(Pending {
                            round,
                            request,
                            replies: BTreeMap::new(),
                        });
                    }
                }
            }
            i @ 13..=14 => {
                let witness = (i - 12) as u8;
                let id = Identity::from(key(witness).verifying_key());
                let time = u64::from((op >> 5) & 3) + 1;
                let (target, replies) = if let Some(p) = &mut pending {
                    let old = time - 1;
                    let mut expected = p.request.to_vec();
                    if old < published as u64 {
                        let flag = 8 + p.round.body.encoded_len() + size_of::<Signature>();
                        let tail = expected.split_off(flag);
                        expected.push(1);
                        expected.extend(old.to_be_bytes());
                        expected.extend(log.snapshot().unwrap().unwrap().certificate());
                        expected.extend(roots(&admitted[..published], old));
                        expected.extend(&tail[1..]);
                    }
                    assert_eq!(
                        log.request(&p.round, Some(old), false).unwrap().unwrap(),
                        expected
                    );
                    (p.round.body.clone(), &mut p.replies)
                } else {
                    (replay(&admitted[..published]).0, &mut certified)
                };
                let mut reply = signed(&target, witness, time);
                if bad {
                    *reply.last_mut().unwrap() ^= 1;
                }
                assert_eq!(log.collect(&target, id, &reply).unwrap(), !bad);
                if !bad && replies.get(&id).is_none_or(|old| old[..8] < reply[..8]) {
                    changed = true;
                    replies.insert(id, reply);
                }
                if pending
                    .as_ref()
                    .is_some_and(|p| p.replies.len() == cfg.threshold)
                {
                    let p = pending.take().unwrap();
                    published = p.round.body.tree_size() as usize;
                    certified = p.replies;
                    assert!(log.request(&p.round, None, false).unwrap().is_none());
                }
            }
            _ => {
                let end = 1 + u64::from((op >> 4) & 7);
                let got = log.snapshot().unwrap().unwrap().interval(0, end);
                if end <= published as u64 {
                    let mut raw = Vec::<u8>::new();
                    for &i in &admitted[..end as usize] {
                        raw.extend(&HISTORY[i]);
                    }
                    assert_eq!(got.unwrap(), raw);
                } else {
                    assert!(got.is_err());
                }
            }
        }
        if op & 128 != 0 && changed {
            changed = false;
            drop(log);
            log = Log::open(cfg.clone()).unwrap();
        }
        if let Some(p) = &pending {
            let round = log.prepare(&LOG, false).unwrap().unwrap();
            assert_eq!(round.body, p.round.body);
            assert_eq!(round.signed, p.replies.keys().copied().collect());
            assert_eq!(
                log.request(&round, None, false).unwrap().unwrap(),
                p.request
            );
        }
        let snapshot = log.snapshot().unwrap().unwrap();
        let (body, map) = replay(&admitted[..published]);
        assert_eq!(snapshot.body(), &body);
        let owner = EVENTS[0].event().identity();
        assert_eq!(snapshot.leaf(owner).unwrap(), map.leaf(owner).unwrap());
        assert!(snapshot.event(published as u64).is_err());
        let certificate = pins.verify(snapshot.certificate()).unwrap();
        assert_eq!(certificate.body(), &body);
        assert_eq!(certificate.replies().len(), cfg.threshold);
        for (id, reply) in &certified {
            assert_eq!(certificate.replies()[id].as_bytes().as_slice(), reply);
        }
    }
    drop(log);
    let report = cfg.audit(None).unwrap();
    assert_eq!(report.admitted, admitted.len() as u64);
    assert_eq!(report.published, Some(published as u64));
    assert_eq!(report.pending, pending.map(|p| p.round.body.tree_size()));
}

// The two signing witnesses certify the intermediate bodies. The third
// witness under test starts at unsigned genesis and validates its own steps.
const CHAIN: [usize; 3] = [0, 1, 11];
pub fn certify(indices: &[usize]) -> (Body, Vec<u8>) {
    let cfg = config(Path::new("."));
    let pins = cfg.pins().unwrap();
    let body = replay(indices).0;
    let log_sig = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let replies = [1, 2].map(|i| signed(&body, i, 10));
    let responses = [1, 2]
        .into_iter()
        .zip(&replies)
        .map(|(i, r)| {
            (
                Identity::from(key(i).verifying_key()),
                CosignResponse::parse(r).unwrap(),
            )
        })
        .collect();
    let cert = pins.assemble(&body, &log_sig, &responses).unwrap();
    (body, cert)
}

static CERTS: LazyLock<[(Body, Vec<u8>); 4]> =
    LazyLock::new(|| std::array::from_fn(|size| certify(&CHAIN[..size])));

pub fn header(base: usize, target: usize, proof: bool) -> Vec<u8> {
    let (body, certificate) = &CERTS[target];
    let mut wire = (base as u64).to_be_bytes().to_vec();
    wire.extend(&certificate[..body.encoded_len() + size_of::<Signature>()]);
    wire.push(u8::from(proof));
    wire
}

pub fn wire(base: usize, target: usize, old: Option<u64>, bad_data: bool) -> Vec<u8> {
    let mut wire = header(base, target, old.is_some());
    if let Some(old) = old {
        wire.extend(old.to_be_bytes());
        wire.extend(&CERTS[base].1);
        wire.extend(roots(&CHAIN[..base], old));
    }
    let mut data = validation(&CHAIN[..target], base);
    if bad_data && !data.is_empty() {
        data[100] ^= 1;
    }
    wire.extend(data);
    wire
}

/// Bits 0–1 select the target. Exercise a stale base, corrupt validation,
/// bad log signature, certified catch-up, recovery probe and restart.
pub fn check_witness_recovery(ops: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cfg = witness(root, 3);
    let own = key(3);
    cfg.initialize(own.verifying_key()).unwrap();
    let mut app = router(root, 3);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut durable = 0;
    let mut generation = 0;
    let mut cached: Option<Bytes> = None;
    for &op in ops {
        let target = usize::from(op & 3);
        let catchup = op & 32 != 0 && target > 1 && op & 64 == 0;
        let base = if op & 64 != 0 {
            target
        } else if catchup {
            target - 1
        } else if op & 4 != 0 {
            0
        } else {
            durable.min(target)
        };
        let old = catchup.then(|| durable.min(base - 1) as u64);
        let mut wire = wire(base, target, old, op & 8 != 0);
        if op & 16 != 0 {
            wire[8 + CERTS[target].0.encoded_len()] ^= 1;
        }
        let (status, reply) = runtime.block_on(post(&app, wire));
        let expected = if op & 16 != 0 {
            400
        } else if target < durable {
            422
        } else {
            if catchup && durable < base {
                durable = base;
                cached = None;
                generation += 1;
            }
            if target != durable && base != durable {
                409
            } else if target != durable && op & 8 != 0 {
                422
            } else {
                if target != durable {
                    durable = target;
                    cached = None;
                    generation += 1;
                }
                200
            }
        };
        assert_eq!(status, expected, "operation {op}");
        if status == 200 {
            let signed = CosignResponse::parse(&reply).unwrap();
            CERTS[durable]
                .0
                .verify_reply(own.verifying_key(), signed)
                .unwrap();
            if let Some(old) = &cached {
                let previous = CosignResponse::parse(old).unwrap().timestamp();
                if signed.timestamp() < previous + WITNESS_RENEWAL {
                    assert_eq!(&reply, old);
                }
            }
            generation += usize::from(cached.as_ref() != Some(&reply));
            cached = Some(reply);
        } else if status == 409 {
            assert_eq!(reply.as_ref(), (durable as u64).to_be_bytes());
        }
        if op & 128 != 0 {
            drop(app);
            let expected = fs::read(&cfg.independent).unwrap();
            if generation > 0 && op & 4 != 0 {
                // Lose the most recent independent write, leaving its
                // immediate predecessor and both primary slots intact.
                let mut torn = expected.clone();
                let offset = (generation % 2) * (torn.len() / 2);
                torn[offset + usize::from(op)] ^= 1;
                fs::write(&cfg.independent, torn).unwrap();
            }
            app = router(root, 3);
            assert_eq!(fs::read(&cfg.independent).unwrap(), expected);
            // Probe the maximum size to observe the durable prefix without
            // accidentally signing a just-installed intermediate checkpoint.
            let (code, answer) = runtime.block_on(post(&app, header(3, 3, false)));
            if durable < 3 {
                assert_eq!(code, 409);
                assert_eq!(answer.as_ref(), (durable as u64).to_be_bytes());
            } else {
                assert_eq!(code, 200);
                assert_eq!(Some(&answer), cached.as_ref());
            }
        }
    }
}
