//! Deterministic HTTP bodies for the production driver. No sockets or wall clock.
use super::{
    driver::{self, Admission, Change, Error, Result, Transport},
    key_events::{
        checkpoints::DATA,
        client::{HISTORY, new_client, sync},
        vector::Vector,
    },
};
use actual_trash_keys::{
    checkpoint::WitnessPolicy,
    client::{Client, Freshness, Reason},
    tlog::EventTile,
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

impl<F: Fn(Request<Bytes>) -> Result<Response<Bytes>>> Transport for Script<F> {
    type Body = Chunks;

    async fn send<T, Fut: Future<Output = Result<T>>>(
        &self,
        request: Request<Bytes>,
        read: impl FnOnce(Response<Chunks>) -> Fut,
    ) -> Result<T> {
        let response = (self.serve)(request)?;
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

// Vary the signed prefix, clocks, event stream, budget and durable write.
pub fn check_sync(input: [u8; 9]) {
    let h = &*HISTORY;
    let target = 2 + usize::from(input[0] % 8);
    let start = [None, Some(0), Some(1), Some(301)][usize::from(input[1] % 4)];
    let end =
        [None, Some(0), Some(1), Some(301), Some(302), Some(u64::MAX)][usize::from(input[2] % 6)];
    let fault = input[6] % 20;
    let disabled = input[7] & 1 != 0;
    let mut client = if disabled {
        unwitnessed()
    } else {
        new_client()
    };
    if input[7] & 2 != 0 {
        sync(&mut client, 1, 7, 509);
    }
    let old = client.snapshot().clone();
    let seen = RefCell::new(Vec::new());
    let script = Script {
        chunk: 1 + usize::from(input[8]) * 31,
        serve: |request: Request<Bytes>| {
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
            assert!(!request.headers().contains_key("cache-control"));
            seen.borrow_mut().push(line(&request));
            if path == "/checkpoint" {
                let mut cp = h.checkpoints[target].clone();
                match fault {
                    1 => return Ok(missing()),
                    2 => cp.push(0),
                    3 => cp[4829 + usize::from(input[3] % 8)] ^= 1,
                    11 => cp[136 + usize::from(input[4])] ^= 1,
                    12 => return Ok(Response::new(cp.into())),
                    _ => (),
                }
                return Ok(binary(cp));
            }
            assert_eq!(path, format!("/tile/entries/0.p/{target}"));
            if fault == 4 {
                return Ok(missing());
            }
            let mut frames = h
                .log
                .event_tile(EventTile::for_size(target as u64, 0).unwrap());
            // Independently vary whether the origin honors a valid request.
            let offset = if input[7] & 4 != 0 || input[5] & 1 != 0 {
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
    let mut clocks = [start, end].into_iter();
    let result = run(driver::freshen(
        &script,
        &mut client,
        &mut budget,
        || {
            assert!(!disabled);
            clocks.next().unwrap()
        },
        |change| {
            writes.set(writes.get() + 1);
            assert_eq!(
                matches!(change, Change::Deferred(_)),
                matches!(fault, 9 | 10 | 14)
            );
            !matches!(fault, 8 | 14)
        },
    ));

    let invalid = !matches!(fault, 0 | 9 | 10);
    assert_eq!(
        writes.get(),
        usize::from(!invalid || matches!(fault, 8 | 14))
    );
    assert_eq!(seen.borrow()[0], "GET /checkpoint");
    assert!(seen.borrow().len() <= 2);
    if invalid {
        assert!(result.is_err(), "{input:?}");
        assert_eq!(client.snapshot(), &old);
        return;
    }
    let result = result.unwrap();
    let state = client.snapshot();
    if matches!(fault, 9 | 10) {
        let mut expected = old;
        expected.freshness = Some(Freshness::NotFresh(Reason::BudgetDeferred));
        assert_eq!(state, &expected);
        assert_eq!(result.freshness, expected.freshness.unwrap());
        assert!(result.report.invalid_entries.is_empty());
        return;
    }
    let expected = if disabled {
        Freshness::NotFresh(Reason::NoWitnesses)
    } else if start.is_none() || end.is_none() || end < start || end < old.last_verified_sync_time {
        Freshness::NotFresh(Reason::ClockError)
    } else if matches!(end, Some(1..=301)) {
        Freshness::Verified
    } else {
        Freshness::NotFresh(Reason::StaleCheckpoint)
    };
    assert_eq!(result.freshness, expected);
    assert_eq!(state.freshness, Some(expected));
    assert_eq!(
        state.last_verified_sync_time,
        if expected == Freshness::Verified {
            Some(1)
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
        serve: |req: Request<Bytes>| {
            assert!(!sent.replace(true));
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
