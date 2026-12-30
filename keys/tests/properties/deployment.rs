//! Exercise log, witness and client protocols through their public APIs.
use super::support::{
    checkpoints::{DATA, VECTORS},
    client::{HISTORY, new_client, witness},
    server::{SavedPublication, Store},
};
use actual_trash_keys::{
    State,
    checkpoint::{self, CosignResponse},
    client::{Client, Contact, Freshness, Sender},
    log::{Error, Publisher},
    tlog::TILE_WIDTH,
    witness::{CosignRequest, Decision, Signing, WitnessState},
};
use std::assert_matches;
use verified_garbage::mldsa87::SigningKey87;

fn start(store: &Store, publisher: &mut Publisher<'_>, saved: &mut SavedPublication) {
    let signing = publisher.begin(&store.frontier).unwrap();
    let log = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let sig = log.sign(signing.message(), signing.context()).unwrap();
    assert!(!signing.commit(&sig, |a, b| saved.replace(a, b)).unwrap());
}

fn cosign(
    i: usize,
    witness: &mut WitnessState,
    wire: &[u8],
) -> Result<Box<[u8; CosignResponse::SIZE]>, checkpoint::Error> {
    let request = CosignRequest::parse(wire)?.verify(&DATA.log)?;
    let size = request.signed().body().tree_size();
    let signing = match witness.plan(request)? {
        Decision::Advance(advance) => advance.commit(|_, _| true)?,
        Decision::Current(signing) => signing,
    };
    let signing = match signing.at(Some(90 + size))? {
        Signing::Cached(reply) => return Ok(Box::new(*reply.as_bytes())),
        Signing::Request(signing) => signing,
    };
    let key = SigningKey87::from_seed(&VECTORS.bytes(&format!("w{i}_seed"))).unwrap();
    let sig = key.sign(signing.message(), signing.context()).unwrap();
    Ok(Box::new(*signing.finish(&sig, |_, _| true)?.as_bytes()))
}

fn reply(
    store: &Store,
    publisher: &Publisher<'_>,
    i: usize,
    state: &mut WitnessState,
) -> Box<[u8; CosignResponse::SIZE]> {
    let id = witness(i);
    let wire = publisher.request(id, None, |_| None).unwrap();
    match cosign(i, state, &wire) {
        Ok(sig) => sig,
        Err(checkpoint::Error::Stale(old)) => {
            assert_eq!(old, state.last_body().tree_size());
            let wire = publisher
                .request(id, Some(&old.to_be_bytes()), |t| store.hash_tile(t))
                .unwrap();
            cosign(i, state, &wire).unwrap()
        }
        Err(e) => panic!("{e}"),
    }
}

fn freshen(client: &mut Client<'_>, store: &Store, publisher: &Publisher<'_>) {
    let cp = store.get(publisher, "/checkpoint").unwrap();
    let mut ingest = client.begin(cp, || Some(100)).unwrap();
    while let Some(t) = ingest.next_tile() {
        let mut path = format!("/tile/entries/{}", t.index());
        if t.width() < TILE_WIDTH {
            path.push_str(&format!(".p/{}", t.width()));
        }
        for chunk in store.get(publisher, &path).unwrap().chunks(127) {
            ingest.feed(chunk).unwrap();
        }
        ingest = ingest.finish_tile().unwrap();
    }
    let report = ingest.commit(|| Some(100), |_| true).unwrap();
    assert!(report.invalid_entries.is_empty());
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
    assert_eq!(client.snapshot().checkpoint.as_deref(), Some(cp));
}

#[test]
fn clients_converge_across_restarts_and_concurrent_appends() {
    let h = &*HISTORY;
    let mut store = Store::default();
    let mut saved = SavedPublication::default();
    let mut publisher = saved.recover();
    let mut witnesses = DATA
        .keys
        .each_ref()
        .map(|key| WitnessState::genesis(&DATA.log, key));
    let mut alice = new_client();
    let mut bob = new_client();
    alice.register_own(h.owner, None);
    alice.authorize_publish(&h.entries[0], |_, _| true).unwrap();
    store.submit(&h.entries[0]).unwrap();
    store.submit(&h.entries[1]).unwrap();

    for (size, quorum) in [(2, [0, 1]), (3, [0, 2]), (4, [1, 2]), (5, [0, 1])] {
        assert_eq!(store.frontier.size(), size);
        let previous = saved.published.clone();
        start(&store, &mut publisher, &mut saved);
        if size == 3 {
            // Advance the actual log while the checkpoint and proof target stay fixed.
            store.submit(&h.entries[7]).unwrap();
            assert_eq!(
                publisher.begin(&store.frontier).err(),
                Some(Error::RoundInProgress)
            );
        }
        for (n, i) in quorum.into_iter().enumerate() {
            assert_eq!(
                store.get(&publisher, "/checkpoint"),
                previous.as_deref().ok_or(Error::NotFound)
            );
            let sig = reply(&store, &publisher, i, &mut witnesses[i]);
            if n == 0 {
                // Lose a response after the witness commits. The retry must
                // recover the same bytes, even with a fresh log process.
                publisher = saved.recover();
                assert_eq!(reply(&store, &publisher, i, &mut witnesses[i]), sig);
            }
            assert_eq!(
                publisher
                    .accept(witness(i), sig.as_slice(), |a, b| saved.replace(a, b))
                    .unwrap(),
                n == 1
            );
            publisher = saved.recover();
        }
        if size == 3 {
            // Quorums {0,1} and {0,2} intersect at witness 0. Replaying
            // the previous prefix qualifies through second 392 only.
            let old = previous.as_deref().unwrap();
            let verified = |bytes: &[u8], now| {
                actual_trash_keys::checkpoint::WitnessedCheckpoint::parse(bytes)
                    .unwrap()
                    .verify(&DATA.log, alice.policy(), None)
                    .unwrap()
                    .observed_at(now)
            };
            assert_eq!(verified(old, 392), Some(92));
            assert_eq!(verified(old, 393), None);
            assert_eq!(verified(saved.published.as_deref().unwrap(), 393), Some(93));
        }
        freshen(&mut alice, &store, &publisher);
        assert_eq!(alice.snapshot().frontier.size(), size);
        if size != 3 {
            freshen(&mut bob, &store, &publisher);
        }
        match size {
            2 => {
                assert_matches!(bob.contact(h.owner), Contact::Ready(_));
                alice.authorize_publish(&h.entries[5], |_, _| true).unwrap();
                store.submit(&h.entries[5]).unwrap();
            }
            3 => {
                assert!(alice.own_state_matches(h.owner));
                assert!(alice.snapshot().own[&h.owner].pending.is_none());
                assert_matches!(alice.contact(h.peer), Contact::Ready(_));
            }
            4 => {
                assert_eq!(bob.resolve_sender(h.peer), Sender::Revoked);
                assert_matches!(
                    bob.snapshot().identities[&h.owner],
                    State::Active { seq: 1, .. }
                );
                store.submit(&h.entries[8]).unwrap();
            }
            5 => assert_eq!(bob.resolve_sender(h.owner), Sender::Revoked),
            _ => unreachable!(),
        }
    }
    for client in [&alice, &bob] {
        assert_eq!(client.snapshot().identities, store.identities);
        assert_eq!(client.snapshot().frontier, store.frontier);
    }
}
