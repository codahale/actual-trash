//! Bounded HTTP requests and witness replies shared by proptest and cargo-fuzz.
use crate::key_events::{
    CLIENT, HISTORY, REVOKE,
    certificates::{DATA, KEYS, LOG, pins},
    vector::mldsa_sign_with_rnd,
};
use actual_trash_keys::{
    Event, Identity,
    certificate::{
        Body, Certificate, CosignResponse, Error, MAX_BATCH_BYTES, Signature, validate_batch,
    },
    directory::Directory,
    tlog::{Frontier, leaf_hash},
};
use actual_trash_server::{
    https::SubmissionToken,
    storage::{
        directory,
        log::{self, Limits, Log},
    },
    validating,
};
use axum::{
    body::{Body as HttpBody, to_bytes},
    http::{HeaderMap, HeaderValue, Request},
};
use std::{
    fs,
    num::NonZeroU32,
    path::Path,
    sync::{Arc, LazyLock},
};
use tokio::runtime::{Builder, Runtime};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

const BINARY: &str = "application/octet-stream";
static RUNTIME: LazyLock<Runtime> =
    LazyLock::new(|| Builder::new_current_thread().build().unwrap());
static SIGNER: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&DATA.bytes("log_seed")).unwrap());
static REFERENCE: LazyLock<Certificate<'static>> = LazyLock::new(|| {
    static GENESIS: LazyLock<Vec<u8>> = LazyLock::new(|| DATA.bytes_vec("all_0"));
    pins().verify(&GENESIS).unwrap()
});
static REQUEST: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let raw = &HISTORY[1];
    let event = Event::parse(raw).unwrap().verify().unwrap();
    let mut tree = Directory::default();
    let proof = tree.witness_proof(&[event.event().identity()]).unwrap();
    tree.append(&event).unwrap();
    let mut frontier = Frontier::default();
    frontier.append(leaf_hash(raw)).unwrap();
    let mut wire = Body::from_replay(Identity::from(&*LOG), &frontier, &tree)
        .unwrap()
        .encode();
    wire.extend_from_slice(&*mldsa_sign_with_rnd(
        &SIGNER,
        Body::LOG_CONTEXT,
        &wire,
        &[9; 32],
    ));
    wire.push(0);
    wire.extend(raw);
    wire.extend(proof);
    wire
});

fn config(root: &Path) -> log::Config {
    log::Config {
        db: root.join("log"),
        independent: root.join("log.record"),
        log: LOG.clone(),
        witnesses: KEYS.to_vec(),
        threshold: 3,
        faults: 1,
    }
}

// Clone a closed pending genesis for each input. The verifier and all
// mutations still use the production durable state.
fn open_log(cfg: &log::Config) -> Log {
    static EMPTY: LazyLock<(Vec<u8>, Vec<u8>)> = LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path());
        cfg.initialize().unwrap();
        let log = Log::open(cfg.clone()).unwrap();
        log.prepare(&SIGNER, false).unwrap().unwrap();
        drop(log);
        (
            fs::read(cfg.db).unwrap(),
            fs::read(cfg.independent).unwrap(),
        )
    });
    fs::write(&cfg.db, &EMPTY.0).unwrap();
    fs::write(&cfg.independent, &EMPTY.1).unwrap();
    Log::open(cfg.clone()).unwrap()
}

fn witness(root: &Path) -> validating::Config {
    validating::Config {
        primary: root.join("witness"),
        independent: root.join("witness.record"),
        log: LOG.clone(),
        witnesses: KEYS.to_vec(),
        threshold: 3,
        faults: 1,
    }
}

fn body(mode: u8, input: &[u8], valid: &[u8]) -> Vec<u8> {
    match (mode >> 2) & 3 {
        0 => input.to_vec(),
        1 => [valid, input].concat(),
        2 => {
            let mut bytes = valid.to_vec();
            for (b, delta) in bytes.iter_mut().rev().zip(input) {
                *b ^= delta;
            }
            bytes
        }
        _ => valid[..valid.len().saturating_sub(input.len())].to_vec(),
    }
}

fn headers(mode: u8) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if mode & 16 == 0 {
        headers.insert("content-type", BINARY.parse().unwrap());
    }
    if mode & 32 != 0 {
        headers.append("content-type", "text/plain".parse().unwrap());
    }
    if mode & 64 != 0 {
        headers.insert("content-encoding", "gzip".parse().unwrap());
    }
    headers
}

// Mirror the status boundaries of a direct advance from the empty tree.
// Fix base at zero so no mutation can select a catch-up proof.
fn direct(mut data: &[u8]) -> Result<Body, u16> {
    let len = Body::framed_len(data).map_err(|_| 400u16)?;
    let raw = data.split_off(..len).ok_or(400u16)?;
    let (sig, rest) = data
        .split_first_chunk::<{ size_of::<Signature>() }>()
        .ok_or(400u16)?;
    let (&flag, tail) = rest.split_first().ok_or(400u16)?;
    if raw[..64] != *Identity::from(&*LOG).as_bytes() {
        return Err(404);
    }
    if flag > 1 {
        return Err(400);
    }
    let target = Body::parse(raw).map_err(|_| 422u16)?;
    target.verify_log(&LOG, sig).map_err(|_| 400u16)?;
    let room = MAX_BATCH_BYTES - 8 - len - sig.len() - 1;
    if target.tree_size() > (room / Event::SIZES[0]) as u64 {
        return Err(413);
    }
    if flag != 0 {
        return Err(400);
    }
    if target.tree_size() == 0 {
        if !tail.is_empty() {
            return Err(400);
        }
    } else {
        validate_batch(&Body::genesis(&LOG), &Frontier::default(), &target, tail).map_err(|e| {
            if e == Error::Malformed {
                400u16
            } else {
                422u16
            }
        })?;
    }
    Ok(target)
}

fn interval(tail: &str) -> Option<(u64, u64)> {
    let number = |s: &str| {
        let n = s.parse::<u64>().ok()?;
        (n.to_string() == s).then_some(n)
    };
    let (a, b) = tail.split_once('/')?;
    let (start, end) = (number(a)?, number(b)?);
    (start < end).then_some((start, end))
}

/// Compare HTTP statuses with the standalone verifier. Reopen the durable
/// state to check that rejected requests never changed it.
pub fn check_request(mode: u8, input: &[u8]) {
    let op = mode & 3;
    let invalid = mode & 0x70 != 0;
    let query = mode & 128 != 0;
    let mut target = None;
    let (mut path, data, status) = match op {
        0 | 1 => {
            if !input
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"./%_+-".contains(b))
            {
                return;
            }
            let tail = std::str::from_utf8(input).unwrap();
            let route = if op == 0 { "events" } else { "extension" };
            let data = if mode & 4 == 0 { vec![] } else { vec![0] };
            let status = if interval(tail).is_some() && data.is_empty() {
                404
            } else {
                400
            };
            (format!("/{route}/{tail}"), data, status)
        }
        2 => {
            let raw = body(mode, input, &HISTORY[1]);
            let status = if !invalid && Event::parse(&raw).and_then(Event::verify).is_ok() {
                200
            } else {
                400
            };
            ("/submit/event".into(), raw, status)
        }
        _ => {
            let raw = body(mode, input, &REQUEST);
            let status = match direct(&raw) {
                _ if invalid => 400,
                Ok(body) => {
                    target = Some(body);
                    200
                }
                Err(status) => status,
            };
            ("/cosign".into(), [&[0u8; 8][..], &raw].concat(), status)
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = config(root);
    let mut before = Vec::new();
    let router = match op {
        0 | 2 => log::router(Arc::new(open_log(&config)), None, Limits::default()),
        1 => {
            let config = directory::Config {
                db: root.join("directory"),
                log: LOG.clone(),
                witnesses: KEYS.to_vec(),
                threshold: 3,
                faults: 1,
            };
            config.initialize().unwrap();
            directory::router(directory::Replica::open(config).unwrap().reader())
        }
        _ => {
            let key = SigningKey87::from_seed(&DATA.bytes("w0_seed")).unwrap();
            let config = witness(root);
            config.initialize(&KEYS[0]).unwrap();
            before = config.export(&KEYS[0]).unwrap();
            validating::Service::open(key, vec![config])
                .unwrap()
                .router()
        }
    };
    if query {
        path.push_str("?x");
    }
    let mut req = Request::builder()
        .method(if op < 2 { "GET" } else { "POST" })
        .uri(path)
        .body(HttpBody::from(data))
        .unwrap();
    *req.headers_mut() = headers(mode);
    let response = RUNTIME.block_on(router.oneshot(req)).unwrap();
    assert_eq!(response.status().as_u16(), if query { 400 } else { status });
    let success = response.status() == 200;
    assert_eq!(response.headers()["cache-control"], "no-store");
    if op == 3 && success {
        assert_eq!(response.headers()["content-type"], BINARY);
    }
    let data = RUNTIME
        .block_on(to_bytes(response.into_body(), CosignResponse::SIZE))
        .unwrap();
    if op == 3 {
        let after = witness(root).export(&KEYS[0]).unwrap();
        if success {
            let reply = CosignResponse::parse(&data).unwrap();
            target.unwrap().verify_reply(&KEYS[0], reply).unwrap();
            assert!(after.ends_with(&data));
        } else {
            assert_eq!(before, after);
        }
    } else if op == 2 {
        assert_eq!(config.audit(None).unwrap().admitted, u64::from(success));
    }
    if op != 3 || !success {
        assert!(data.is_empty());
    }
}

/// Check the exact response framing and bind it to a real pending genesis.
/// Vary the pinned signer, the timestamp, the signature and the signed body.
pub fn check_reply(mode: u8, input: &[u8]) {
    let witness = usize::from(mode & 3);
    let expected_id = Identity::from(&KEYS[witness]);
    let valid = REFERENCE.replies()[&expected_id].as_bytes();
    let mut raw = body(mode, input, valid);
    if mode & 16 != 0 && !raw.is_empty() {
        raw[0] ^= 1;
    }
    let reply = CosignResponse::parse(&raw);
    assert_eq!(reply.is_ok(), raw.len() == 4635);
    if let Ok(reply) = reply {
        assert_eq!(reply.as_bytes().as_slice(), raw);
        assert_eq!(
            reply.timestamp(),
            u64::from_be_bytes(*raw.first_chunk().unwrap())
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let log = open_log(&config);
    let key = &KEYS[witness ^ usize::from(mode >> 7)];
    let id = if mode & 32 == 0 {
        Identity::from(key)
    } else {
        Identity::from(&*LOG)
    };
    let target = if mode & 64 == 0 {
        REFERENCE.body().clone()
    } else {
        Body::parse(&DATA.bytes_vec("body_12")).unwrap()
    };
    let accepted = mode & 32 == 0
        && raw.len() == 4635
        && key
            .verify(
                &[&raw[..8], target.encode().as_slice()].concat(),
                b"actual-trash-v1 sig:log:witness",
                raw[8..].try_into().unwrap(),
            )
            .is_ok();
    assert_eq!(log.collect(&target, id, &raw).unwrap(), accepted);
    drop(log);
    let log = Log::open(config).unwrap();
    let restored = log.prepare(&SIGNER, false).unwrap().unwrap();
    assert_eq!(
        restored.signed.contains(&id),
        accepted && target == restored.body
    );
    assert_eq!(
        restored.signed.len(),
        usize::from(accepted && target == restored.body)
    );
}

/// Cross the prior admissions, event class, corruption and credentials. A
/// standalone-valid publication can be history-only. All revocations bypass
/// authentication, and exact retries consume no durable admission budget.
pub fn check_submission_auth(mode: u8, data: &[u8]) {
    let raw_file = data.strip_suffix(b"\n").unwrap_or(data);
    let valid = raw_file.len() == 64
        && raw_file
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    assert_eq!(SubmissionToken::read(data).is_ok(), valid);

    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let log = open_log(&config);
    let limits = Limits {
        publications: NonZeroU32::new(1),
        revocations: NonZeroU32::new(1),
        window_seconds: NonZeroU32::MAX,
        ..Limits::default()
    };
    let auth = mode >> 5;
    let token = (auth != 7).then(|| SubmissionToken::read(&[b'a'; 64][..]).unwrap());
    let prior = [None, Some(1), Some(4), Some(REVOKE)][usize::from(mode & 3)];
    if let Some(index) = prior {
        let event = Event::parse(&HISTORY[index]).unwrap().verify().unwrap();
        log.admit(&event, Limits::default(), 0).unwrap();
    }
    let event = (mode >> 2) & 3;
    let index = [1, 4, REVOKE, REVOKE][event as usize];
    let mut raw = HISTORY[index].clone();
    if mode & 16 != 0 {
        *raw.last_mut().unwrap() ^= 1;
    }
    if event == 3 {
        raw.push(0);
    }
    let mut request = Request::post("/submit/event").header("content-type", BINARY);
    let correct = format!("Bearer {}", "a".repeat(64));
    match auth {
        1 => request = request.header("authorization", &correct),
        2 => request = request.header("authorization", format!("Bearer {}", "b".repeat(64))),
        3 => {
            request = request
                .header("authorization", &correct)
                .header("authorization", &correct)
        }
        4 => {
            if let Ok(value) = HeaderValue::from_bytes(data) {
                request = request.header("authorization", value);
            }
        }
        5 => request = request.header("authorization", correct.to_lowercase()),
        6 => request = request.header("authorization", format!("Basic {}", "a".repeat(64))),
        _ => (),
    }
    let ordinary = matches!(auth, 1 | 5 | 7)
        || (auth == 4
            && data.len() == 71
            && data[..7].eq_ignore_ascii_case(b"Bearer ")
            && data[7..] == [b'a'; 64]);
    let status = if event == 3 {
        400
    } else if !ordinary && event != 2 {
        401
    } else if mode & 16 != 0 {
        400
    } else {
        200
    };
    let router = log::router(Arc::new(log), token, limits);
    let reply = RUNTIME
        .block_on(router.oneshot(request.body(HttpBody::from(raw)).unwrap()))
        .unwrap();
    assert_eq!(reply.status().as_u16(), status, "mode {mode}");
    assert_eq!(reply.headers()["cache-control"], "no-store");
    if status == 401 {
        assert_eq!(reply.headers()["www-authenticate"], "Bearer");
    }
    assert!(
        RUNTIME
            .block_on(to_bytes(reply.into_body(), 0))
            .unwrap()
            .is_empty()
    );
    let charged = status == 200 && Some(index) != prior;
    assert_eq!(
        config.audit(None).unwrap().admitted,
        u64::from(prior.is_some()) + u64::from(charged)
    );
    let log = Log::open(config).unwrap();
    for (name, revoke) in [("peer_publish", false), ("peer_revoke", true)] {
        let raw = CLIENT.bytes_vec(name);
        let probe = Event::parse(&raw).unwrap().verify().unwrap();
        let result = log.admit(&probe, limits, 0);
        if charged && (index == REVOKE) == revoke {
            assert!(matches!(
                result,
                Err(actual_trash_server::Error::RateLimited(_))
            ));
        } else {
            result.unwrap();
        }
    }
}
