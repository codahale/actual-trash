//! Bounded HTTP requests and witness replies shared by proptest and cargo-fuzz.
use crate::key_events::{
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, witness},
    server::policy,
    vector::Vector,
};
use actual_trash_keys::{
    checkpoint::{Error as W, WitnessPolicy},
    log::{self, Publication, Publisher, Read, Submission},
    witness::{CosignRequest, WitnessState},
};
use actual_trash_server::{
    LogService, LogStore, WitnessService, WitnessStore, publication::WitnessReply,
};
use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use std::sync::{Arc, LazyLock};
use tokio::runtime::{Builder, Runtime};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

const FIXTURES: Vector = Vector(include_str!("../../../vectors/https.txt"));
const BINARY: &str = "application/octet-stream";
static RUNTIME: LazyLock<Runtime> =
    LazyLock::new(|| Builder::new_current_thread().build().unwrap());
static SIGNATURE: LazyLock<Vec<u8>> = LazyLock::new(|| FIXTURES.bytes_vec("cosign_reply"));
static REQUEST: LazyLock<Vec<u8>> = LazyLock::new(|| FIXTURES.bytes_vec("cosign_request"));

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

/// Low two bits select a route. Vary path syntax, request bodies and metadata.
/// Compare the HTTP result to the core and check the actual durable transition.
pub fn check_request(mode: u8, input: &[u8]) {
    let op = mode & 3;
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state");
    let router = if op & 1 == 0 {
        let key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
        let log = Arc::new(LogService::new(state_path.clone(), key, vec![], 0, 0).unwrap());
        log.initialize().unwrap();
        log.router().unwrap()
    } else {
        let key = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
        let log = actual_trash_keys::VerifyingKey87::from_bytes(DATA.log.as_bytes());
        let witness =
            WitnessService::new(key, vec![(log, state_path.clone())], dir.path().to_owned())
                .unwrap();
        witness.initialize().unwrap();
        witness.router().unwrap()
    };
    let invalid = mode & 0x70 != 0;
    let query = mode & 128 != 0;
    let (mut path, data, status) = match op {
        0 | 1 => {
            let Ok(tail) = std::str::from_utf8(input) else {
                return;
            };
            if !tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"./%_+-".contains(&b))
            {
                return;
            }
            let path = if op == 0 {
                format!("/tile/{tail}")
            } else {
                format!("/checkpoint/{tail}")
            };
            let malformed = matches!(Read::parse(&path, 0), Err(log::Error::MalformedPath));
            let data = if mode & 4 == 0 { vec![] } else { vec![0] };
            let status = if op == 0 && (malformed || !data.is_empty()) {
                400
            } else {
                404
            };
            (path, data, status)
        }
        2 => {
            let raw = body(mode, input, &HISTORY.entries[0]);
            let status = if invalid {
                400
            } else {
                match Submission::prepare(&raw, |_| None) {
                    Ok(_) => 200,
                    Err(log::Error::Event(actual_trash_keys::Error::Conflict)) => 409,
                    Err(_) => 400,
                }
            };
            ("/submit/event".into(), raw, status)
        }
        _ => {
            let raw = body(mode, input, &REQUEST);
            let mut state = WitnessState::genesis(&DATA.log, &DATA.keys[0]);
            let status = if invalid {
                400
            } else {
                match CosignRequest::parse(&raw)
                    .and_then(|r| r.verify(&DATA.log))
                    .and_then(|r| state.plan(r))
                {
                    Ok(_) => 200,
                    Err(W::Stale(_)) => 409,
                    Err(W::WrongLog) => 404,
                    Err(W::InvalidProof | W::Rollback | W::Equivocation) => 422,
                    Err(_) => 400,
                }
            };
            ("/cosign".into(), raw, status)
        }
    };
    if query {
        path.push_str("?x");
    }
    let method = if op < 2 { "GET" } else { "POST" };
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(data))
        .unwrap();
    *req.headers_mut() = headers(mode);
    let response = RUNTIME.block_on(router.oneshot(req)).unwrap();
    assert_eq!(
        response.status().as_u16(),
        if query && op != 1 { 400 } else { status }
    );
    let success = response.status() == StatusCode::OK;
    // Reads against the empty log are errors. Witness replies and both
    // submission endpoints must also bypass caches, even on success.
    assert_eq!(response.headers()["cache-control"], "no-store");
    if op == 3 && (success || response.status() == 409) {
        assert_eq!(response.headers()["content-type"], BINARY);
    }
    let data = RUNTIME
        .block_on(to_bytes(response.into_body(), 4635))
        .unwrap();
    match op {
        2 => {
            let store = LogStore::open(
                &state_path,
                &DATA.log,
                WitnessPolicy::new([], 0, 0).unwrap(),
            )
            .unwrap();
            assert_eq!(store.frontier().unwrap().size(), u64::from(success));
            assert!(data.is_empty());
        }
        3 => {
            let store = WitnessStore::open(
                &state_path,
                dir.path()
                    .join(actual_trash_keys::Identity::from(&DATA.log).to_string()),
                &DATA.log,
                &DATA.keys[0],
            )
            .unwrap();
            let cached = store.last_signed().unwrap();
            assert_eq!(cached.is_some(), success);
            if let Some(bytes) = cached {
                assert_eq!(&bytes[4763..], data.as_ref());
            }
        }
        _ => (),
    }
}

/// Compare framing to an independent size/status oracle, then try validly
/// framed signatures against a real pending checkpoint and pinned witness.
pub fn check_reply(mode: u8, input: &[u8]) {
    let status = [
        StatusCode::OK,
        StatusCode::CONFLICT,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::UNPROCESSABLE_ENTITY,
    ][(mode & 3) as usize];
    let valid = if status == 409 {
        &[0, 0, 0, 0, 0, 0, 0, 2][..]
    } else {
        SIGNATURE.as_slice()
    };
    let raw = body(mode, input, valid);
    let result = WitnessReply::parse(status, &headers(mode), &raw);
    let expected =
        mode & 0x70 == 0 && matches!((status.as_u16(), raw.len()), (200, 4635) | (409, 8));
    assert_eq!(result.is_some(), expected);
    match result {
        Some(WitnessReply::Stale(size)) => assert_eq!(size.as_slice(), raw),
        Some(WitnessReply::Signature(sig)) => {
            assert_eq!(sig.as_bytes().as_slice(), raw);
            let cp = &crate::storage::ROUNDS[1];
            let pending = [&cp[..4763], &[0, 0]].concat();
            let saved = Publication {
                published: None,
                pending: Some(&pending),
            };
            let mut publisher = Publisher::restore(&DATA.log, policy(), saved).unwrap();
            let i = if mode & 128 == 0 { 0 } else { 1 };
            let accepted = DATA.keys[i]
                .verify(
                    &[&raw[..8], &cp[..136]].concat(),
                    b"actual-trash-v1 sig:log:witness",
                    raw[8..].try_into().unwrap(),
                )
                .is_ok();
            let mut persisted = false;
            let result = publisher.accept(witness(i), sig.as_bytes(), |old, _| {
                assert_eq!(old, saved);
                persisted = true;
                true
            });
            assert_eq!(result.is_ok(), accepted);
            assert_eq!(persisted, accepted);
            if !accepted {
                assert_eq!(publisher.snapshot(), saved);
            }
        }
        None => (),
    }
}

/// Cross the current state, event class and credential. Use the known
/// predecessors of the fixtures as the oracle and check durable charging.
pub fn check_submission_auth(mode: u8, data: &[u8]) {
    use actual_trash_keys::log::admission::Limits;
    use actual_trash_server::https::SubmissionToken;
    use axum::http::HeaderValue;
    use std::num::NonZeroU32;

    let raw_file = data.strip_suffix(b"\n").unwrap_or(data);
    let valid = raw_file.len() == 64
        && raw_file
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    assert_eq!(SubmissionToken::read(data).is_ok(), valid);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let mut service = LogService::new(path.clone(), key, vec![], 0, 0)
        .unwrap()
        .with_admission(
            Limits {
                publications: NonZeroU32::new(1),
                ..Limits::default()
            },
            None,
        );
    let auth = mode >> 5;
    if auth != 7 {
        service = service.with_submission_token(SubmissionToken::read(&[b'a'; 64][..]).unwrap());
    }
    service.initialize().unwrap();
    let state = mode & 3;
    let mut store =
        LogStore::open(&path, &DATA.log, WitnessPolicy::new([], 0, 0).unwrap()).unwrap();
    match state {
        0 => (),
        1 => store.submit(&HISTORY.entries[0]).unwrap(),
        2 => store.submit(&crate::key_events::HISTORY[0]).unwrap(),
        _ => store.submit(&HISTORY.entries[8]).unwrap(),
    }
    let old = store.frontier().unwrap();
    drop(store);
    let event = (mode >> 2) & 3;
    let mut raw = HISTORY.entries[[0, 5, 8, 8][event as usize]].clone();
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
    let emergency = event == 2 && matches!(state, 1 | 2);
    let allowed = match event {
        0 => state == 0,
        1 => state == 1,
        _ => state != 3,
    };
    let status = if event == 3 {
        400
    } else if !ordinary && !emergency {
        401
    } else if !allowed {
        409
    } else if mode & 16 != 0 {
        400
    } else {
        200
    };
    let router = Arc::new(service).router().unwrap();
    let reply = RUNTIME
        .block_on(router.oneshot(request.body(Body::from(raw)).unwrap()))
        .unwrap();
    assert_eq!(reply.status().as_u16(), status, "mode {mode}");
    if status == 401 {
        assert_eq!(reply.headers()["www-authenticate"], "Bearer");
        assert_eq!(reply.headers()["cache-control"], "no-store");
    }
    let mut store =
        LogStore::open(&path, &DATA.log, WitnessPolicy::new([], 0, 0).unwrap()).unwrap();
    assert_eq!(
        store.frontier().unwrap().size(),
        old.size() + u64::from(status == 200)
    );
    // A second identity can use the only slot iff the first request wasn't charged.
    let probe = store.prepare(&HISTORY.entries[1]).unwrap();
    let result = store.commit_limited(
        probe,
        Limits {
            publications: NonZeroU32::new(1),
            ..Limits::default()
        },
        || 0,
    );
    if status == 200 && !emergency {
        assert!(matches!(
            result,
            Err(actual_trash_server::Error::RateLimited(_))
        ));
    } else {
        result.unwrap();
    }
}
