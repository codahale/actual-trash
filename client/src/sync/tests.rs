use super::{
    Network,
    driver::{self, Change, Error, Result, Transport},
    key_events::{
        client::{HISTORY, new_client, response, sync, witness},
        vector::Vector,
    },
    scenarios::{Script, VECTOR, binary, line, missing, run, unwitnessed},
};
use actual_trash_keys::{
    Identity, checkpoint,
    client::{self, Freshness, Reason, WitnessWarning},
    tlog::{self, EventTile, HashTile},
};
use futures_util::FutureExt;
use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use std::cell::{Cell, RefCell};
use verified_garbage::hashes::sha512::Sha512;

fn direct(bytes: Vec<u8>) -> Response<Bytes> {
    let mut r = binary(bytes);
    r.headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    r
}

#[test]
fn a_single_newer_witness_establishes_lag_despite_an_outage() {
    for (size, expected) in [
        (Some(3), Reason::WitnessLag),
        (None, Reason::WitnessShortfall),
        (Some(2), Reason::WitnessShortfall),
    ] {
        let mut client = new_client();
        sync(&mut client, 2, 100, 509);
        let checkpoints = RefCell::new(Vec::new());
        let script = Script {
            chunk: 173,
            serve: |id, req: Request<Bytes>| {
                if let Some(id) = id {
                    if id == witness(0)
                        && let Some(n) = size
                    {
                        return Ok(direct(response(&HISTORY.checkpoints[n], 0)));
                    }
                    return Err(Error::Transport("connection lost".into()));
                }
                match req.uri().path() {
                    "/checkpoint" => {
                        checkpoints.borrow_mut().push(line(&req));
                        Ok(binary(HISTORY.checkpoints[2].clone()))
                    }
                    "/tile/0/0.p/3" => Ok(missing()),
                    path => panic!("unexpected request {path}"),
                }
            },
        };
        let mut budget = u64::MAX;
        let result = run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || 101,
            |_| true,
        ))
        .unwrap();
        assert_eq!(result.freshness, Freshness::NotFresh(expected));
        assert_eq!(client.snapshot().last_verified_sync_time, Some(100));
        assert_eq!(client.snapshot().frontier.size(), 2);
        let mut requests = vec!["GET /checkpoint"];
        if size == Some(3) {
            requests.push("GET /checkpoint no-cache");
        }
        assert_eq!(checkpoints.into_inner(), requests);
        for i in 0..3 {
            assert_eq!(
                result.report.warnings.get(&witness(i)),
                (i != 0 || size.is_none()).then_some(&WitnessWarning::Unavailable)
            );
        }
    }
}

#[test]
fn stale_cache_heals_or_falls_back_to_original_checkpoint() {
    let h = &*HISTORY;
    let frames = h.log.event_tile(EventTile::for_size(6, 0).unwrap());
    let size = u64::from_be_bytes(VECTOR.bytes("event_bytes"));
    assert_eq!(size, frames.len() as u64);
    assert_eq!(Sha512::digest(&frames), VECTOR.bytes::<64>("event_digest"));
    for fallback in [false, true] {
        let mut client = new_client();
        let log = RefCell::new(Vec::new());
        let script = Script {
            chunk: 173,
            serve: |id, req: Request<Bytes>| {
                log.borrow_mut().push(line(&req));
                if let Some(id) = id {
                    let i = (0..3).find(|&i| witness(i) == id).unwrap();
                    let size = if i == 1 { 2 } else { 6 };
                    return Ok(direct(response(&h.checkpoints[size], i)));
                }
                Ok(match req.uri().path() {
                    "/checkpoint" => binary(h.checkpoints[2].clone()),
                    "/tile/0/0.p/6" => binary(VECTOR.bytes_vec("hash_tile")),
                    "/tile/entries/0.p/6" if fallback => missing(),
                    "/tile/entries/0.p/6" => binary(frames.clone()),
                    "/tile/entries/0.p/2" => {
                        binary(h.log.event_tile(EventTile::for_size(2, 0).unwrap()))
                    }
                    path => panic!("unexpected request {path}"),
                })
            },
        };
        let mut budget = size;
        let mut writes = 0;
        let result = run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || 47,
            |change| {
                let Change::Commit(update) = change else {
                    panic!()
                };
                assert_eq!(update.frontier.size(), if fallback { 2 } else { 6 });
                writes += 1;
                true
            },
        ))
        .unwrap();
        assert_eq!(writes, 1);
        assert_eq!(
            log.into_inner().join("\n").as_bytes(),
            VECTOR.bytes_vec(if fallback { "fallback" } else { "heal" })
        );
        if fallback {
            assert_eq!(result.freshness, Freshness::NotFresh(Reason::WitnessLag));
            assert_eq!(
                client.snapshot().checkpoint.as_ref().unwrap(),
                &h.checkpoints[2]
            );
            assert_eq!(client.snapshot().last_verified_sync_time, None);
            assert!(result.report.invalid_entries.is_empty());
        } else {
            assert_eq!(budget, 0);
            assert_eq!(result.freshness, Freshness::Verified);
            assert_eq!(client.snapshot().last_verified_sync_time, Some(47));
            assert_eq!(result.report.invalid_entries, [2, 3, 4]);
        }
    }
}

fn full_tile() -> Bytes {
    [0, 0, 0, 1, 255].repeat(256).into()
}

#[test]
fn budget_boundary_after_a_full_tile() {
    let tail = HISTORY.log.event_tile(EventTile::for_size(1, 0).unwrap());
    let needed = (full_tile().len() + tail.len()) as u64;
    let mut client = unwitnessed();
    for mut budget in [needed - 1, needed] {
        let defer = budget < needed;
        let requests = RefCell::new(Vec::new());
        let script = Script {
            chunk: 61,
            serve: |id: Option<Identity>, req: Request<Bytes>| {
                assert!(id.is_none());
                requests.borrow_mut().push(line(&req));
                Ok(match req.uri().path() {
                    "/checkpoint" => binary(VECTOR.bytes_vec("checkpoint_257")),
                    "/tile/entries/0" => binary(full_tile()),
                    "/tile/entries/1.p/1" => binary(tail.clone()),
                    path => panic!("{path}"),
                })
            },
        };
        let outcome = run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || 5,
            |change| {
                match change {
                    Change::Deferred(status) => {
                        assert!(defer);
                        assert_eq!(status, Freshness::NotFresh(Reason::BudgetDeferred));
                    }
                    Change::Commit(update) => {
                        assert!(!defer);
                        assert_eq!(update.identities.len(), 1);
                    }
                }
                true
            },
        ))
        .unwrap();
        assert_eq!(budget, 0);
        assert_eq!(
            requests.into_inner().join("\n").as_bytes(),
            VECTOR.bytes_vec("full_then_partial")
        );
        assert_eq!(client.snapshot().last_verified_sync_time, None);
        if defer {
            assert_eq!(client.snapshot().frontier.size(), 0);
            assert!(client.snapshot().identities.is_empty());
            assert!(outcome.report.invalid_entries.is_empty());
        } else {
            assert_eq!(outcome.freshness, Freshness::NotFresh(Reason::NoWitnesses));
            assert_eq!(client.snapshot().frontier.size(), 257);
            assert_eq!(outcome.report.invalid_entries, (0..256).collect::<Vec<_>>());
        }
    }
}

#[test]
fn signed_conflicts_abort_even_when_another_quorum_agrees() {
    let h = &*HISTORY;
    for size in [2, 5] {
        let mut client = new_client();
        let script = Script {
            chunk: 1024,
            serve: |id, req: Request<Bytes>| {
                if let Some(id) = id {
                    let i = (0..3).find(|&i| witness(i) == id).unwrap();
                    let cp = if i == 2 {
                        &h.fork
                    } else {
                        &h.checkpoints[size]
                    };
                    return Ok(direct(response(cp, i)));
                }
                Ok(match req.uri().path() {
                    "/checkpoint" => binary(h.checkpoints[size].clone()),
                    "/tile/0/0.p/5" => binary(Bytes::copy_from_slice(
                        h.log
                            .hash_tile(HashTile::for_size(5, 0, 0).unwrap())
                            .unwrap(),
                    )),
                    path => panic!("unexpected request {path}"),
                })
            },
        };
        let expected = if size == 5 {
            client::Error::Checkpoint(checkpoint::Error::Equivocation)
        } else {
            client::Error::Log(tlog::Error::InvalidProof)
        };
        let mut budget = u64::MAX;
        let result = run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || 1,
            |_| panic!(),
        ));
        assert!(
            matches!(result, Err(Error::Protocol(e)) if e == expected),
            "{result:?}"
        );
        assert_eq!(client.snapshot(), &Default::default());
    }
}

struct Stall(Cell<bool>);

impl Transport for Stall {
    type Body = Full<Bytes>;
    async fn send<T, F: Future<Output = Result<T>>>(
        &self,
        id: Option<Identity>,
        req: Request<Bytes>,
        read: impl FnOnce(Response<Self::Body>) -> F,
    ) -> Result<T> {
        assert!(id.is_none());
        let data = match req.uri().path() {
            "/checkpoint" => VECTOR.bytes_vec("checkpoint_257").into(),
            "/tile/entries/0" => full_tile(),
            "/tile/entries/1.p/1" | "/submit/event" => {
                self.0.set(true);
                return std::future::pending().await;
            }
            path => panic!("{path}"),
        };
        read(binary(data).map(Full::new)).await
    }
}

#[test]
fn cancellation_discards_staging_but_preserves_released_authorization() {
    let mut client = unwitnessed();
    let io = Stall(Cell::new(false));
    let mut budget = u64::MAX;
    assert!(
        driver::freshen(&io, &mut client, &mut budget, || 0, |_| panic!())
            .now_or_never()
            .is_none()
    );
    assert!(io.0.replace(false));
    assert_eq!(u64::MAX - budget, full_tile().len() as u64);
    assert_eq!(client.snapshot(), &Default::default());
    client.register_own(HISTORY.owner, None);
    assert!(
        driver::publish(&io, &mut client, &HISTORY.entries[0], |_, _| true)
            .now_or_never()
            .is_none()
    );
    assert!(io.0.get());
    let own = &client.snapshot().own[&HISTORY.owner];
    assert_eq!(
        own.pending.as_ref().unwrap().leaf_hash,
        VECTOR.bytes::<64>("publish_leaf")
    );
    assert!(own.authorized.contains(&VECTOR.bytes("publish_leaf")));
}

#[test]
fn mismatched_origin_configuration_fails_before_authorization() {
    let mut client = new_client();
    let endpoint = || "https://localhost".parse().unwrap();
    let ca = Vector(include_str!("../../../vectors/https.txt")).bytes_vec("ca");
    let peer = || (witness(0), endpoint());
    assert!(matches!(
        Network::new((client.log_id(), endpoint()), [peer(), peer()], &ca),
        Err(Error::Configuration)
    ));
    assert!(matches!(
        Network::new((witness(0), endpoint()), [peer()], &ca),
        Err(Error::Configuration)
    ));
    let net = Network::new((client.log_id(), endpoint()), [peer()], &ca).unwrap();
    let result = run(net.publish(&mut client, &HISTORY.entries[0], |_, _| panic!()));
    assert!(matches!(result, Err(Error::Configuration)));
    let wrong = Network::new(
        (Identity::from_bytes([0; 64]), endpoint()),
        (0..3).map(|i| (witness(i), endpoint())),
        &ca,
    )
    .unwrap();
    assert!(matches!(wrong.check(&client), Err(Error::Configuration)));
}

#[test]
fn wrong_event_kind_and_invalid_signatures_never_reach_http() {
    let mut client = new_client();
    client.register_own(HISTORY.owner, None);
    let old = client.snapshot().clone();
    let io = Script {
        chunk: 1,
        serve: |_, _| panic!("sent an invalid event"),
    };
    for i in [0, 8] {
        let mut damaged = HISTORY.entries[i].clone();
        *damaged.last_mut().unwrap() ^= 1;
        for raw in [&damaged, &HISTORY.entries[8 - i]] {
            let result = if i == 0 {
                run(driver::publish(&io, &mut client, raw, |_, _| panic!()))
            } else {
                run(driver::revoke(&io, raw))
            };
            assert!(matches!(
                result,
                Err(Error::Protocol(client::Error::Event(_)))
            ));
        }
    }
    assert_eq!(client.snapshot(), &old);
}
