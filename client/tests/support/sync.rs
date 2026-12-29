//! Deterministic HTTP bodies for the production driver. No sockets or wall clock.
use super::{
    driver::{self, Admission, Change, Error, Result, Transport},
    key_events::{
        checkpoints::DATA,
        client::{HISTORY, new_client, response, sync, witness},
        vector::Vector,
    },
};
use actual_trash_keys::{
    Identity,
    checkpoint::WitnessPolicy,
    client::{Client, Freshness, Reason, WitnessWarning},
    tlog::{EventTile, HashTile},
};
use hyper::{
    Request, Response,
    body::{Body, Bytes, Frame},
};
use std::{
    cell::{Cell, RefCell},
    convert::Infallible,
    pin::Pin,
    task::{Context, Poll},
};

pub const VECTOR: Vector = Vector(include_str!("../../../vectors/client-sync.txt"));

pub fn run<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(f)
}

pub struct Chunks(Bytes, usize);

impl Body for Chunks {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, Infallible>>> {
        let n = self.1.min(self.0.len());
        Poll::Ready((n != 0).then(|| Ok(Frame::data(self.0.split_to(n)))))
    }
}

pub struct Script<F> {
    pub chunk: usize,
    pub serve: F,
}

impl<F: Fn(Option<Identity>, Request<Bytes>) -> Result<Response<Bytes>>> Transport for Script<F> {
    type Body = Chunks;

    async fn send<T, Fut: Future<Output = Result<T>>>(
        &self,
        id: Option<Identity>,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Chunks>) -> Fut,
    ) -> Result<T> {
        let response = (self.serve)(id, request)?;
        read(response.map(|data| Chunks(data, self.chunk))).await
    }
}

pub fn binary(data: impl Into<Bytes>) -> Response<Bytes> {
    Response::builder()
        .header("content-type", "application/octet-stream")
        .body(data.into())
        .unwrap()
}

pub fn partial(data: Bytes, start: usize) -> Response<Bytes> {
    let len = data.len();
    Response::builder()
        .status(206)
        .header("content-type", "application/octet-stream")
        .header("content-range", format!("bytes {start}-{}/{len}", len - 1))
        .body(data.slice(start..))
        .unwrap()
}

pub fn missing() -> Response<Bytes> {
    Response::builder()
        .status(404)
        .body(Bytes::from_static(b"diagnostic"))
        .unwrap()
}

pub fn line(request: &Request<Bytes>) -> String {
    let mut line = format!("{} {}", request.method(), request.uri());
    if let Some(value) = request.headers().get("cache-control") {
        line.push(' ');
        line.push_str(value.to_str().unwrap());
    }
    line
}

pub fn unwitnessed() -> Client<'static> {
    Client::new(&DATA.log, WitnessPolicy::new(&DATA.keys, 0, 0).unwrap())
}

// Model two signed epochs with independent witness faults, a stale cache,
// a possible retry, withheld or corrupted tiles and an atomic write fault.
pub fn check_sync(input: [u8; 9]) {
    let h = &*HISTORY;
    let low = 1 + usize::from(input[0] % 4);
    let high = low + 1 + usize::from(input[1]) % (9 - low);
    let modes = [input[2], input[3], input[4]].map(|v| v % 8);
    let retry = input[5] % 3;
    let fault = input[6] % 20;
    let disabled = input[7] & 1 != 0;
    let mut client = if disabled {
        unwitnessed()
    } else {
        new_client()
    };
    if input[7] & 2 != 0 && low > 1 {
        sync(&mut client, 1, 7, 509);
    }
    let old = client.snapshot().clone();
    let seen = RefCell::new(Vec::new());
    let origins = RefCell::new(Vec::new());
    let script = Script {
        chunk: 1 + usize::from(input[8]) * 31,
        serve: |id: Option<Identity>, request: Request<Bytes>| {
            assert_eq!(request.method(), "GET");
            assert!(request.body().is_empty());
            let path = request.uri().path();
            let range = request.headers().get("range");
            if path.starts_with("/tile/entries/") {
                assert_eq!(request.headers()["accept-encoding"], "identity");
                let expected = (!old.partial_tile.is_empty())
                    .then(|| format!("bytes={}-", old.partial_tile.len()));
                assert_eq!(range.map(|v| v.to_str().unwrap()), expected.as_deref());
            } else {
                assert!(range.is_none());
            }
            let cache = request.headers().get("cache-control");
            if let Some(id) = id {
                assert!(!disabled);
                assert_eq!(path, format!("/checkpoint/{}", Identity::from(&DATA.log)));
                assert_eq!(cache.unwrap(), "no-store");
                assert!(!origins.borrow().contains(&id));
                origins.borrow_mut().push(id);
                let i = (0..3).find(|&i| witness(i) == id).unwrap();
                let mode = modes[i];
                let mut bytes = response(&h.checkpoints[if mode == 1 { high } else { low }], i);
                if mode == 2 {
                    return Ok(missing());
                }
                if mode == 4 {
                    bytes[0] ^= 1;
                }
                if mode == 6 {
                    bytes.push(0);
                }
                let mut r = binary(bytes);
                if mode != 5 {
                    r.headers_mut()
                        .insert("cache-control", "no-store".parse().unwrap());
                }
                if mode == 3 {
                    r.headers_mut().insert("age", "0".parse().unwrap());
                }
                if mode == 7 {
                    r.headers_mut()
                        .append("content-type", "text/plain".parse().unwrap());
                }
                return Ok(r);
            }
            seen.borrow_mut().push(line(&request));
            if path == "/checkpoint" {
                let second = seen.borrow().len() > 1;
                assert_eq!(
                    cache.map(|v| v.as_bytes()),
                    second.then_some(b"no-cache".as_slice())
                );
                if second && retry == 2 {
                    return Ok(missing());
                }
                let mut bytes =
                    h.checkpoints[if second && retry == 1 { high } else { low }].clone();
                if fault == 11 && !second || fault == 12 && second {
                    bytes.pop();
                }
                return Ok(binary(bytes));
            }
            assert!(cache.is_none());
            if path == format!("/tile/0/0.p/{high}") {
                if fault == 1 {
                    return Ok(missing());
                }
                let mut hashes = h
                    .log
                    .hash_tile(HashTile::for_size(high as u64, 0, 0).unwrap())
                    .unwrap()
                    .to_vec();
                if fault == 2 {
                    for b in &mut hashes {
                        *b ^= 1;
                    }
                }
                if fault == 3 {
                    hashes.pop();
                }
                return Ok(binary(hashes));
            }
            let size = if path == format!("/tile/entries/0.p/{high}") {
                if fault == 4 {
                    return Ok(missing());
                }
                high
            } else {
                assert_eq!(path, format!("/tile/entries/0.p/{low}"));
                low
            };
            let mut frames = h
                .log
                .event_tile(EventTile::for_size(size as u64, 0).unwrap());
            // Independently vary whether the origin honors a valid request.
            let offset = if input[7] & 4 != 0 {
                old.partial_tile.len()
            } else {
                0
            };
            match fault {
                5 => frames.push(0),
                6 => frames[offset + 4] ^= 1,
                7 => {
                    frames.pop();
                }
                13 => return Ok(Response::new(frames.into())),
                15 => return Err(Error::Transport("connection lost".into())),
                _ => (),
            }
            if offset == 0 && fault < 16 {
                return Ok(binary(frames));
            }
            let mut reply = partial(frames.into(), offset);
            let headers = reply.headers_mut();
            match fault {
                16 => {
                    headers.remove("content-range");
                }
                17 => {
                    headers.append("content-range", "bytes 1-3/4".parse().unwrap());
                }
                18 => {
                    headers.insert("content-encoding", "gzip".parse().unwrap());
                }
                19 => {
                    headers.insert("content-length", "1".parse().unwrap());
                }
                _ => (),
            }
            Ok(reply)
        },
    };
    let mut budget = match fault {
        9 => 0,
        10 | 14 => 101,
        _ => u64::MAX,
    };
    let writes = Cell::new(0);
    let result = run(driver::freshen(
        &script,
        &mut client,
        &mut budget,
        || 13,
        |change| {
            writes.set(writes.get() + 1);
            assert_eq!(
                matches!(change, Change::Deferred(_)),
                matches!(fault, 9 | 10 | 14)
            );
            !matches!(fault, 8 | 14)
        },
    ));

    let count = |mode| {
        if disabled {
            0
        } else {
            modes.iter().filter(|&&v| v == mode).count()
        }
    };
    let ahead = count(1) > 0;
    let published = ahead && retry == 1;
    let assembled = !published && count(1) >= 2;
    let fallback = assembled && matches!(fault, 1 | 4);
    let newer = (published || assembled) && !fallback;
    let invalid = matches!(fault, 5..=8 | 11 | 13..=19)
        || ahead && matches!(fault, 2 | 3)
        || ahead && retry != 2 && fault == 12
        || published && matches!(fault, 1 | 4);
    let requests = seen.into_inner();
    assert_eq!(requests[0], "GET /checkpoint");
    assert_eq!(
        origins.borrow().len(),
        if disabled || fault == 11 { 0 } else { 3 }
    );
    assert_eq!(
        requests.iter().any(|s| s == "GET /checkpoint no-cache"),
        ahead && fault != 11
    );
    assert_eq!(
        writes.get(),
        usize::from(!invalid || matches!(fault, 8 | 14))
    );
    let warnings = match &result {
        Ok(sync) => &sync.report.warnings,
        Err(failure) => &failure.warnings,
    };
    let valid = count(0) + count(1);
    if disabled || fault == 11 {
        assert!(warnings.is_empty());
    } else {
        assert_eq!(warnings.len(), 3 - valid);
        for (i, mode) in modes.iter().enumerate() {
            assert_eq!(
                warnings.get(&witness(i)) == Some(&WitnessWarning::Cached),
                matches!(mode, 3 | 5)
            );
        }
    }
    if invalid {
        assert!(result.is_err(), "{input:?}");
        assert_eq!(client.snapshot(), &old);
        return;
    }
    let result = result.unwrap();
    let state = client.snapshot();
    if matches!(fault, 9 | 10) {
        let mut expected = old;
        expected.freshness = Some(Freshness::NotFresh(if ahead && !newer {
            Reason::WitnessLagDeferred
        } else {
            Reason::BudgetDeferred
        }));
        assert_eq!(state, &expected);
        assert_eq!(result.freshness, expected.freshness.unwrap());
        assert!(result.report.invalid_entries.is_empty());
        return;
    }
    let target = if newer { high } else { low };
    let expected = if disabled {
        Freshness::NotFresh(Reason::NoWitnesses)
    } else if ahead && !newer {
        Freshness::NotFresh(Reason::WitnessLag)
    } else if valid < 2 {
        Freshness::NotFresh(Reason::WitnessShortfall)
    } else {
        Freshness::Verified
    };
    assert_eq!(result.freshness, expected);
    assert_eq!(state.freshness, Some(expected));
    assert_eq!(
        state.last_verified_sync_time,
        if expected == Freshness::Verified {
            Some(13)
        } else {
            old.last_verified_sync_time
        }
    );
    assert_eq!(state.frontier.size(), target as u64);
    assert_eq!(
        state.partial_tile,
        h.log
            .event_tile(EventTile::for_size(target as u64, 0).unwrap())
    );
    assert_eq!(state.frontier.root(), h.checkpoints[target][72..136]);
    assert_eq!(
        result.report.invalid_entries,
        (2..=4).filter(|&i| i < target as u64).collect::<Vec<_>>()
    );
    assert_eq!(client.is_revoked(h.peer), target >= 8);
}

pub fn check_submission(input: &[u8]) {
    let control = input.first().copied().unwrap_or(0);
    let code = input.get(1).copied().unwrap_or(0);
    let body = input.get(2..).unwrap_or_default();
    let status = [200, 202, 400, 401, 403, 409, 429, 503, 307, 204][usize::from(code % 10)];
    let revoke = control & 1 != 0;
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    let old = client.snapshot().clone();
    let mut event = h.entries[if revoke { 8 } else { 0 }].clone();
    if control & 2 != 0 {
        event[7] ^= 1;
    }
    if control & 4 != 0 {
        event.push(0);
    }
    let persisted = Cell::new(false);
    let sent = Cell::new(false);
    let script = Script {
        chunk: 1 + usize::from(code),
        serve: |id: Option<Identity>, req: Request<Bytes>| {
            assert!(!sent.replace(true));
            assert!(id.is_none());
            assert_eq!(persisted.get(), !revoke);
            assert_eq!(line(&req), "POST /submit/event");
            assert_eq!(req.headers()["content-type"], "application/octet-stream");
            assert_eq!(req.body().as_ref(), event);
            let name = if revoke {
                "revoke_leaf"
            } else {
                "publish_leaf"
            };
            assert_eq!(
                actual_trash_keys::leaf_hash(req.body()),
                VECTOR.bytes::<64>(name)
            );
            if control & 16 != 0 {
                return Err(Error::Transport("lost response".into()));
            }
            let mut reply = Response::builder().status(status);
            if control & 32 != 0 {
                reply = reply.header("retry-after", "120");
            }
            Ok(reply.body(Bytes::copy_from_slice(body)).unwrap())
        },
    };
    let result = if revoke {
        run(driver::revoke(&script, &event))
    } else {
        run(driver::publish(
            &script,
            &mut client,
            &event,
            |id, pending| {
                assert_eq!(id, h.owner);
                assert_eq!(pending.leaf_hash, VECTOR.bytes::<64>("publish_leaf"));
                assert!(!sent.get());
                persisted.set(control & 8 == 0);
                persisted.get()
            },
        ))
    };
    let allowed = control & 6 == 0 && (revoke || control & 8 == 0);
    assert_eq!(sent.get(), allowed);
    assert_eq!(persisted.get(), allowed && !revoke);
    if allowed && !revoke {
        let own = &client.snapshot().own[&h.owner];
        assert!(
            own.authorized
                .contains(&own.pending.as_ref().unwrap().leaf_hash)
        );
        assert!(own.active.is_none() && client.snapshot().checkpoint.is_none());
    } else {
        assert_eq!(client.snapshot(), &old);
    }
    match result {
        Err(Error::Protocol(_)) => assert!(!allowed),
        Err(Error::Transport(_)) => assert!(allowed && control & 16 != 0),
        Err(Error::InvalidResponse) => assert!(allowed && status == 200 && !body.is_empty()),
        Err(Error::Http {
            status: actual,
            retry_after,
        }) => {
            assert!(allowed && !matches!(status, 200 | 202));
            assert_eq!(actual, status);
            assert_eq!(retry_after.as_deref(), (control & 32 != 0).then_some("120"));
        }
        Ok(value) => {
            assert!(allowed && control & 16 == 0);
            assert_eq!(
                value,
                match status {
                    200 if body.is_empty() => Admission::Admitted,
                    202 => Admission::Queued,
                    _ => panic!("accepted HTTP {status}"),
                }
            );
        }
        Err(Error::Configuration) => panic!("unexpected configuration error"),
    }
}
