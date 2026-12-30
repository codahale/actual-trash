use super::{
    Network,
    driver::{self, Change, Error, Result, Transport},
    key_events::{
        checkpoints::DATA,
        client::{HISTORY, new_client, sync, witness},
        vector::Vector,
    },
    scenarios::{Script, VECTOR, binary, line, partial, run, unwitnessed},
};
use actual_trash_keys::{
    Identity, checkpoint,
    client::{self, Freshness, Reason},
    tlog::{self, EventTile},
};
use futures_util::FutureExt;
use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use std::{
    assert_matches,
    cell::{Cell, RefCell},
};
use verified_garbage::hashes::sha512::Sha512;

#[test]
fn log_alone_supplies_checkpoint_and_events() {
    let h = &*HISTORY;
    let frames = h.log.event_tile(EventTile::for_size(6, 0).unwrap());
    assert_eq!(Sha512::digest(&frames), VECTOR.bytes::<64>("event_digest"));
    assert_eq!(
        frames.len() as u64,
        u64::from_be_bytes(VECTOR.bytes("event_bytes"))
    );
    let mut client = new_client();
    for now in [301, 302] {
        let log = RefCell::new(Vec::new());
        let script = Script {
            chunk: 23,
            serve: |req: Request<Bytes>| {
                log.borrow_mut().push(line(&req));
                Ok(match req.uri().path() {
                    "/checkpoint" => binary(h.checkpoints[6].clone()),
                    "/tile/entries/0.p/6" => binary(frames.clone()),
                    path => panic!("{path}"),
                })
            },
        };
        let mut budget = u64::MAX;
        let sync = run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || Some(now),
            |_| true,
        ))
        .unwrap();
        if now == 301 {
            assert_eq!(sync.freshness, Freshness::Verified);
            assert_eq!(
                log.into_inner().join("\n").as_bytes(),
                VECTOR.bytes_vec("requests")
            );
        } else {
            assert_eq!(sync.freshness, Freshness::NotFresh(Reason::StaleCheckpoint));
            assert_eq!(log.into_inner(), ["GET /checkpoint"]);
        }
        assert_eq!(client.snapshot().last_verified_sync_time, Some(1));
    }
}

fn full_tile() -> Bytes {
    [0, 0, 0, 1, 255].repeat(256).into()
}

fn fetch_six(
    client: &mut client::Client<'_>,
    budget: &mut u64,
    reply: impl Fn(Request<Bytes>) -> Response<Bytes>,
) -> Result<driver::SyncReport> {
    let cp = &HISTORY.checkpoints[6];
    let script = Script {
        chunk: 37,
        serve: |req: Request<Bytes>| {
            Ok(match req.uri().path() {
                "/checkpoint" => binary(cp.clone()),
                "/tile/entries/0.p/6" => reply(req),
                path => panic!("{path}"),
            })
        },
    };
    run(driver::freshen(
        &script,
        client,
        budget,
        || Some(20),
        |_| true,
    ))
}

#[test]
fn ranged_and_full_replay_have_identical_state_and_alerts() {
    let mut reference = new_client();
    reference.register_own(HISTORY.owner, None);
    sync(&mut reference, 2, 10, 307);
    let old = reference.snapshot().clone();
    let expected = sync(&mut reference, 6, 20, 307);
    let frames = Bytes::copy_from_slice(&reference.snapshot().partial_tile);
    let offset = old.partial_tile.len();
    assert_eq!(
        Sha512::digest(&frames[offset..]),
        VECTOR.bytes::<64>("suffix_digest")
    );
    for (cached, honored) in [(true, true), (true, false), (false, false)] {
        let mut state = old.clone();
        if !cached {
            state.partial_tile[4] ^= 1;
        }
        let mut client =
            client::Client::restore(&DATA.log, reference.policy().clone(), state).unwrap();
        let mut budget = if honored {
            frames.len() - offset
        } else {
            frames.len()
        } as u64;
        let result = fetch_six(&mut client, &mut budget, |req| {
            assert_eq!(req.headers()["accept-encoding"], "identity");
            assert_eq!(
                req.headers().get("range").map(|h| h.as_bytes()),
                cached.then_some(VECTOR.bytes_vec("range_2_6")).as_deref()
            );
            if !honored {
                return binary(frames.clone());
            }
            let reply = partial(frames.clone(), offset);
            assert_eq!(
                reply.headers()["content-range"].as_bytes(),
                VECTOR.bytes_vec("content_range_2_6")
            );
            reply
        })
        .unwrap();
        assert_eq!(budget, 0);
        assert_eq!(result.report, expected);
        assert_eq!(client.snapshot(), reference.snapshot());
    }
}

#[test]
fn malformed_ranges_abort_without_retry_or_commit() {
    let mut client = new_client();
    sync(&mut client, 2, 10, 307);
    let old = client.snapshot().clone();
    let frames = Bytes::from(HISTORY.log.event_tile(EventTile::for_size(6, 0).unwrap()));
    let offset = old.partial_tile.len();
    for range in [
        "bytes 0-44329/44330",
        "bytes 17730-44328/44330",
        "bytes 17730-44329/*",
        "bytes 17730-44330/44331",
        "bytes 17730-44328/44329",
        "bytes 17730-999999/1000000",
        "bytes 17730-44329/18446744073709551616",
        "bytes +17730-44329/44330",
        "items 17730-44329/44330",
        "416",
    ] {
        let called = Cell::new(false);
        let mut budget = u64::MAX;
        let result = fetch_six(&mut client, &mut budget, |_| {
            assert!(!called.replace(true));
            if range == "416" {
                return Response::builder().status(416).body(Bytes::new()).unwrap();
            }
            let mut response = partial(frames.clone(), offset);
            response
                .headers_mut()
                .insert("content-range", range.parse().unwrap());
            response
        });
        assert!(called.get());
        assert_matches!(
            result,
            Err(Error::InvalidResponse | Error::Http { status: 416, .. }),
            "{range}"
        );
        assert_eq!(client.snapshot(), &old);
    }
    let mut cold = new_client();
    let mut budget = u64::MAX;
    assert_matches!(
        fetch_six(&mut cold, &mut budget, |_| partial(frames.clone(), 0)),
        Err(Error::InvalidResponse)
    );
    assert_eq!(cold.snapshot(), &Default::default());
}

#[test]
fn ranges_end_at_tile_boundaries() {
    let tile = full_tile();
    let tail = Bytes::from(HISTORY.log.event_tile(EventTile::for_size(1, 0).unwrap()));
    for sizes in [&[255, 256, 257][..], &[255, 257]] {
        let mut client = unwitnessed();
        let mut budget = (tile.len() + tail.len()) as u64;
        for size in sizes {
            let script = Script {
                chunk: 3,
                serve: |req: Request<Bytes>| {
                    let range = req.headers().get("range");
                    if req.uri() == "/tile/entries/0" {
                        assert_eq!(range.unwrap(), "bytes=1275-");
                        return Ok(partial(tile.clone(), 1275));
                    }
                    assert!(range.is_none());
                    Ok(match req.uri().path() {
                        "/checkpoint" => binary(VECTOR.bytes_vec(&format!("checkpoint_{size}"))),
                        "/tile/entries/0.p/255" => binary(tile.slice(..1275)),
                        "/tile/entries/1.p/1" => binary(tail.clone()),
                        path => panic!("{path}"),
                    })
                },
            };
            let result = run(driver::freshen(
                &script,
                &mut client,
                &mut budget,
                || Some(1),
                |_| true,
            ))
            .unwrap();
            assert_eq!(result.freshness, Freshness::NotFresh(Reason::NoWitnesses));
            let expected = match size {
                255 => &tile[..1275],
                256 => &[][..],
                _ => tail.as_ref(),
            };
            assert_eq!(client.snapshot().partial_tile, expected);
        }
        assert_eq!(budget, 0);
    }
}

#[test]
fn daily_sync_event_bandwidth() {
    use super::key_events::{checkpoints::VECTORS, vector::mldsa_sign_with_rnd};
    use actual_trash_keys::{
        checkpoint::{CheckpointBody, CheckpointBuilder},
        log::Read,
    };
    use verified_garbage::mldsa87::SigningKey87;

    // Model §2.5 with one repeated Publish fixture. Its duplicates are invalid
    // transitions, but have exactly the framing and byte cost of new rotations.
    let raw = HISTORY.entries[0].as_slice();
    let frame = HISTORY.log.event_tile(EventTile::for_size(1, 0).unwrap());
    assert_eq!(frame.len(), 8865);
    let tile = Bytes::from(frame.repeat(tlog::TILE_WIDTH));
    let leaf = tlog::leaf_hash(raw);
    let key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    for (users, full, incremental) in [
        (1000, 441_796_140, 35_460_000),
        (10_000, 773_985_420, 354_600_000),
    ] {
        let mut client = unwitnessed();
        let mut frontier = tlog::Frontier::default();
        let whole = Cell::new(0);
        let mut budget = u64::MAX;
        for day in 1..=365 {
            let size = day * 4 * users / 365;
            while frontier.size() < size {
                frontier.append(leaf).unwrap();
            }
            let body = CheckpointBody::from_frontier(&DATA.log, &frontier);
            let req = body.signing_request(&DATA.log).unwrap();
            let sig = mldsa_sign_with_rnd(&key, req.context(), req.message(), &[0; 32]);
            let cp = CheckpointBuilder::new(req.finish(&sig).unwrap());
            let script = Script {
                chunk: 65536,
                serve: |req: Request<Bytes>| {
                    let Read::Prefix { width, .. } = Read::parse(req.uri().path(), size).unwrap()
                    else {
                        return Ok(binary(Bytes::copy_from_slice(cp.as_bytes())));
                    };
                    let bytes = tile.slice(..width * frame.len());
                    whole.set(whole.get() + bytes.len());
                    if let Some(range) = req.headers().get("range") {
                        let value = range
                            .to_str()
                            .unwrap()
                            .strip_prefix("bytes=")
                            .unwrap()
                            .strip_suffix('-')
                            .unwrap();
                        return Ok(partial(bytes, value.parse().unwrap()));
                    }
                    Ok(binary(bytes))
                },
            };
            let _ = run(driver::freshen(
                &script,
                &mut client,
                &mut budget,
                || Some(day),
                |_| true,
            ))
            .unwrap();
            assert_eq!(u64::MAX - budget, size * frame.len() as u64);
        }
        assert_eq!(whole.get(), full);
        assert_eq!(u64::MAX - budget, incremental);
    }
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
            serve: |req: Request<Bytes>| {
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
            || Some(5),
            |change| {
                match change {
                    Change::Deferred(status) => {
                        assert!(defer);
                        assert_eq!(status, Freshness::NotFresh(Reason::BudgetDeferred));
                    }
                    Change::Commit(_, update) => {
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
fn conflicting_checkpoint_aborts_before_ingestion() {
    let mut client = new_client();
    sync(&mut client, 5, 10, 73);
    let before = client.snapshot().clone();
    let script = Script {
        chunk: 17,
        serve: |req: Request<Bytes>| {
            assert_eq!(line(&req), "GET /checkpoint");
            Ok(binary(HISTORY.fork.clone()))
        },
    };
    let mut budget = u64::MAX;
    assert_matches!(
        run(driver::freshen(
            &script,
            &mut client,
            &mut budget,
            || panic!(),
            |_| panic!()
        )),
        Err(Error::Protocol(client::Error::Checkpoint(
            checkpoint::Error::Equivocation
        )))
    );
    assert_eq!(client.snapshot(), &before);
}

struct Stall(Cell<bool>);

impl Transport for Stall {
    type Body = Full<Bytes>;
    async fn send<T, F: Future<Output = Result<T>>>(
        &self,
        req: Request<Bytes>,
        read: impl FnOnce(Response<Self::Body>) -> F,
    ) -> Result<T> {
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
        driver::freshen(&io, &mut client, &mut budget, || Some(0), |_| panic!())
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
    let net = Network::new((witness(0), endpoint()), &ca).unwrap();
    let result = run(net.publish(&mut client, &HISTORY.entries[0], |_, _| panic!()));
    assert_matches!(result, Err(Error::Configuration));
    let wrong = Network::new((Identity::from_bytes([0; 64]), endpoint()), &ca).unwrap();
    assert_matches!(wrong.check(&client), Err(Error::Configuration));

    let policy = checkpoint::WitnessPolicy::new([&DATA.log], 1, 0).unwrap();
    let mut mixed = client::Client::new(&DATA.log, policy);
    let net = Network::new((Identity::from(&DATA.log), endpoint()), &ca).unwrap();
    let result = run(net.publish(&mut mixed, &HISTORY.entries[0], |_, _| panic!()));
    assert_matches!(result, Err(Error::Configuration));
}

#[test]
fn wrong_event_kind_and_invalid_signatures_never_reach_http() {
    let mut client = new_client();
    client.register_own(HISTORY.owner, None);
    let old = client.snapshot().clone();
    let io = Script {
        chunk: 1,
        serve: |_| panic!("sent an invalid event"),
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
            assert_matches!(result, Err(Error::Protocol(client::Error::Event(_))));
        }
    }
    assert_eq!(client.snapshot(), &old);
}
