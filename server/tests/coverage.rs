//! KEYS.md A.7 and A.9. Run with cargo test --release -p actual-trash-server --test coverage -- --ignored.
#![forbid(unsafe_code)]

#[path = "support/audit.rs"]
pub mod audit;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_client::thin::{ClientStore, Deployment, Network, Selection, Status};
use actual_trash_keys::{
    Event, Identity, SigningRequest,
    certificate::Body,
    directory::{Directory, Effect, Prefix, verify_group},
    tlog::{Frontier, REPLAY_WIDTH, cover, leaf_hash},
};
use actual_trash_server::{
    https::Listener,
    storage::{RETENTION, Role, Store, directory},
};
use axum::{Router, body::Body as HttpBody, extract::Request};
use http_body_util::BodyExt;
use key_events::{
    EVENTS,
    certificates::{KEYS, LOG, pins},
    vector::mldsa_sign_with_rnd,
};
use std::{
    collections::BTreeMap,
    future::pending,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;
use verified_garbage::mldsa87::SigningKey87;

const SIZES: [usize; 10] = [0, 1, 256, 257, 420, 512, 513, 610, 800, 1200];
type Trace = Vec<(String, Vec<u8>)>;

fn signing_key(n: u64) -> SigningKey87 {
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&n.to_be_bytes());
    SigningKey87::from_seed(&seed).unwrap()
}

fn signed(key: &SigningKey87, req: SigningRequest<'_>) -> Vec<u8> {
    let sig = mldsa_sign_with_rnd(key, req.context(), req.message(), &[0; 32]);
    req.finish(&sig).unwrap()
}

// Concentrate every direct revocation in the left bucket after the split.
fn revocations(count: usize) -> Vec<Vec<u8>> {
    (0u64..)
        .filter_map(|n| {
            let key = signing_key(n);
            if Identity::from(key.verifying_key()).as_bytes()[0] >= 128 {
                return None;
            }
            Some(signed(&key, SigningRequest::revoke(key.verifying_key())))
        })
        .take(count)
        .collect()
}

fn install(store: &mut Store<'_>, cert: &[u8], mut start: usize, events: &[Vec<u8>]) {
    let size = events.len();
    loop {
        let end = (start + 1)
            .next_multiple_of(REPLAY_WIDTH as usize)
            .min(size);
        let roots: Vec<_> = cover(end as u64, size as u64)
            .unwrap()
            .map(|(pos, height)| {
                let mut frontier = Frontier::default();
                for raw in &events[pos as usize..][..1 << height] {
                    frontier.append(leaf_hash(raw)).unwrap();
                }
                frontier.root()
            })
            .collect();
        let batch: Vec<_> = events[start..end].iter().map(Vec::as_slice).collect();
        store.replay(cert, start as u64, &batch, &roots, 1).unwrap();
        if end == size {
            break;
        }
        start = end;
    }
}

#[test]
#[ignore = "800 signed registrations and full bucket replay across restart"]
fn active_split_survives_revocation_and_competing_publications() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let mut events = vec![EVENTS.bytes_vec("initial")];
    let owner = Event::parse(&events[0]).unwrap().identity();
    for n in 1..800 {
        let key = signing_key(n);
        let req = SigningRequest::publish(key.verifying_key(), None, None).unwrap();
        events.push(signed(&key, req));
    }
    let key = signing_key(1);
    events.push(signed(&key, SigningRequest::revoke(key.verifying_key())));
    // Both signed vectors name the initial publication at sequence 0.
    events.push(EVENTS.bytes_vec("unchanged_key"));
    events.push(EVENTS.bytes_vec("rotate"));

    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    let mut histories = BTreeMap::new();
    for size in 800..=803 {
        let prior = tree.size() as usize;
        for (index, raw) in events.iter().enumerate().take(size).skip(prior) {
            let event = Event::parse(raw).unwrap().verify().unwrap();
            let effect = tree.append(&event).unwrap();
            assert_eq!(
                effect,
                if index == 801 {
                    Effect::HistoryOnly
                } else {
                    Effect::Effective
                }
            );
            frontier.append(leaf_hash(raw)).unwrap();
            histories
                .entry(event.event().identity())
                .or_insert_with(Vec::new)
                .push(index);
        }
        let body = Body::from_replay(Identity::from(&*LOG), &frontier, &tree).unwrap();
        install(
            &mut store,
            &audit::certificate(&body),
            prior,
            &events[..size],
        );
        if size == 801 {
            drop(store);
            store = Store::open(&path, Role::Directory, pins()).unwrap();
        }
        let snapshot = store.reader().current().unwrap().unwrap();
        assert_eq!(snapshot.body(), &body);
        assert_eq!(body.population().count(), 800);
        assert_eq!(body.population().depth(), 1);
        let leaf = snapshot.leaf(owner).unwrap();
        assert_eq!(leaf, tree.leaf(owner).unwrap());
        assert_eq!(leaf.value.index(), Some(if size == 803 { 802 } else { 0 }));
    }

    check_histories(&store, &tree, &events, histories);
}

#[test]
#[ignore = "1,601 signed revocations and full bucket replay across two splits"]
fn skipped_history_preserves_top_positions_across_pruning_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let mut events = revocations(1601);
    // Each repetition advances the log without changing any history.
    events.splice(800..800, vec![events[0].clone(); 3]);
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    let mut histories = BTreeMap::new();
    for size in [800, 1602, 1603, 1604] {
        let prior = tree.size() as usize;
        for (index, raw) in events.iter().enumerate().take(size).skip(prior) {
            let event = Event::parse(raw).unwrap().verify().unwrap();
            let effect = tree.append(&event).unwrap();
            frontier.append(leaf_hash(raw)).unwrap();
            if (800..803).contains(&index) {
                assert_eq!(effect, Effect::RepeatedRevoke);
            } else {
                assert_eq!(effect, Effect::Effective);
                histories.insert(event.event().identity(), vec![index]);
            }
        }
        let body = Body::from_replay(Identity::from(&*LOG), &frontier, &tree).unwrap();
        assert_eq!(body.population().depth(), if size < 1603 { 1 } else { 2 });
        assert_eq!(body.population().count() as usize, histories.len());
        assert_eq!(
            body.directory_root().pair,
            [size as u64 - 1, size as u64 - 2]
        );
        install(
            &mut store,
            &audit::certificate(&body),
            prior,
            &events[..size],
        );
        check_histories(&store, &tree, &events, histories.clone());
        if size == 1603 {
            store.prune(1 + RETENTION).unwrap();
            drop(store);
            store = Store::open(&path, Role::Directory, pins()).unwrap();
            check_histories(&store, &tree, &events, histories.clone());
        }
    }
}

fn check_histories(
    store: &Store<'_>,
    tree: &Directory,
    events: &[Vec<u8>],
    mut histories: BTreeMap<Identity, Vec<usize>>,
) {
    let snapshot = store.reader().current().unwrap().unwrap();
    let group = Prefix::new([0; 64].into(), 0).unwrap();
    let proof = snapshot.group_proof(group).unwrap();
    assert_eq!(proof, tree.group_proof(group).unwrap());
    for bucket in verify_group(tree.size(), tree.root(), tree.population(), group, &proof).unwrap()
    {
        let mut positions: Vec<_> = histories
            .iter()
            .filter(|(id, _)| bucket.prefix().contains(**id))
            .map(|(_, indices)| *indices.last().unwrap() as u64 + 1)
            .collect();
        positions.sort_unstable_by(|a, b| b.cmp(a));
        positions.resize(3, 0);
        assert_eq!(bucket.positions(), positions.as_slice());
        let mut expected = bucket.openings();
        let mut actual = bucket.openings();
        while let Some((leaf, proof)) = tree.next_opening(&mut expected).unwrap() {
            assert_eq!(
                snapshot.next_opening(&mut actual).unwrap(),
                Some((leaf, proof))
            );
            let mut indices = histories.remove(&leaf.id).unwrap().into_iter();
            assert!(
                snapshot
                    .history(0, leaf.modified, |index, raw| {
                        assert_eq!(indices.next(), Some(index as usize));
                        assert_eq!(raw, events[index as usize]);
                        Ok(())
                    })
                    .unwrap()
            );
            assert_eq!(indices.next(), None);
        }
        assert_eq!(snapshot.next_opening(&mut actual).unwrap(), None);
    }
    assert!(histories.is_empty());
}

async fn refresh(
    client: &mut ClientStore<'_>,
    network: &Network,
    trace: &Mutex<Trace>,
    tree: &Directory,
    prior: usize,
    selection: Selection,
) -> Trace {
    let size = tree.size() as usize;
    let report = client
        .refresh(network, 0, selection, || Some(1), |_| {})
        .await
        .unwrap();
    assert_eq!(report.size, tree.size());
    for &id in client.contacts().values() {
        assert_eq!(report.contacts[&id], Status::Verified);
        let contact = client.contact(id).unwrap();
        assert_eq!(contact.size, Some(tree.size()));
        let entry = contact.entry.as_ref().unwrap();
        assert_eq!(entry.leaf, tree.leaf(id).unwrap());
        assert!(entry.key.is_none());
    }
    let mut read = std::mem::take(&mut *trace.lock().unwrap()).into_iter();
    assert_eq!(read.next().unwrap().0, "/checkpoint");
    if size > prior {
        assert_eq!(read.next().unwrap().0, format!("/extension/{prior}/{size}"));
    }
    if size >= 800 {
        let root = Identity::from(tree.root().digest);
        let (path, proof) = read.next().unwrap();
        assert_eq!(path, format!("/proof/{root}/-"));
        let group = Prefix::new([0; 64].into(), 0).unwrap();
        assert_eq!(proof, tree.group_proof(group).unwrap());
    }
    let changed = size - prior;
    let batches = if changed == 0 {
        0
    } else {
        1 + changed.next_power_of_two().ilog2() as usize
    };
    assert_eq!(read.len(), batches, "size {size}, cutoff {prior}");
    // Only the initial /0, /1 and /2 requests may reach the server out of order.
    let mut read: Trace = read.collect();
    read[..batches.min(3)].sort_by(|a, b| a.0.cmp(&b.0));
    read
}

// Each identity appears once, so rank r is independently known to have
// index size - r. Consume the progressive proof after each fixed-size record.
fn check_records(events: &[Vec<u8>], tree: &Directory, batches: &Trace) {
    let group = Prefix::new([0; 64].into(), 0).unwrap();
    let proof = tree.group_proof(group).unwrap();
    let buckets = verify_group(tree.size(), tree.root(), tree.population(), group, &proof).unwrap();
    let bucket = buckets[0];
    let prefix = if events.len() < 800 { "-" } else { "0" };
    let root = Identity::from(bucket.summary().digest);
    let mut openings = bucket.openings();
    let mut record_bytes = 0;
    for (i, (path, bytes)) in batches.iter().enumerate() {
        let end = 1usize << i;
        let offset = end / 2;
        assert_eq!(*path, format!("/bucket/{prefix}/{root}/{offset}"));
        let mut input = bytes.as_slice();
        let before = record_bytes;
        for rank in offset + 1..=end.min(events.len()) {
            let index = events.len() - rank;
            let raw = &events[index];
            let id = Event::parse(raw).unwrap().identity();
            let leaf = tree.leaf(id).unwrap();
            let start = input.len();
            input = input.strip_prefix(raw.as_slice()).unwrap();
            input = input.strip_prefix(&(index as u64).to_be_bytes()).unwrap();
            input = input.strip_prefix(&1u64.to_be_bytes()).unwrap();
            input = input.strip_prefix(&leaf.head).unwrap();
            assert_eq!(start - input.len(), 7300);
            record_bytes += start - input.len();
            openings.verify(&leaf, &mut input).unwrap();
        }
        assert!(input.is_empty());
        if end == 2048 {
            assert_eq!(record_bytes - before, 176 * 7300);
            assert_eq!(record_bytes, 8_760_000);
        }
    }
    assert_eq!(openings.newest_remaining(), 0);
    assert_eq!(record_bytes, events.len() * 7300);
}

#[tokio::test]
#[ignore = "1,200 signed revocations, replay and cold reads across a split"]
async fn cold_and_incremental_coverage_match_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("directory");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    // Keep the origin fixed when the directory closes and reopens at 800.
    let router = Arc::new(Mutex::new(directory::router(store.reader())));
    let trace = Arc::new(Mutex::new(Trace::new()));
    let app = Router::new().fallback({
        let router = router.clone();
        let trace = trace.clone();
        move |req: Request| {
            let service = router.lock().unwrap().clone();
            let trace = trace.clone();
            async move {
                let index = {
                    let mut requests = trace.lock().unwrap();
                    requests.push((req.uri().path().to_owned(), Vec::new()));
                    requests.len() - 1
                };
                // Observe the stream without changing framing or backpressure.
                service.oneshot(req).await.unwrap().map(|body| {
                    HttpBody::new(body.map_frame(move |frame| {
                        if let Some(data) = frame.data_ref() {
                            trace.lock().unwrap()[index].1.extend_from_slice(data);
                        }
                        frame
                    }))
                })
            }
        }
    });
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), None)
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(listener.serve(app, pending()));
    let deployment = Deployment {
        log: (&LOG, "http://127.0.0.1:1"),
        witnesses: KEYS.iter().collect(),
        threshold: 3,
        faults: 1,
        directories: vec![&url],
    };
    let network = Network::new(&deployment, &[]).unwrap();
    let events = revocations(1200);
    let make_client = |name: &str| {
        let mut client = ClientStore::create(dir.path().join(name), deployment.clone()).unwrap();
        for &size in &SIZES[1..] {
            let id = Event::parse(&events[size - 1]).unwrap().identity();
            client.pin_contact(&size.to_string(), id).unwrap();
        }
        client.pin_contact("empty", [255; 64].into()).unwrap();
        client
    };
    let mut incremental = make_client("incremental");
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    let mut prior = 0;
    for size in SIZES {
        for raw in &events[prior..size] {
            let event = Event::parse(raw).unwrap().verify().unwrap();
            tree.append(&event).unwrap();
            frontier.append(leaf_hash(raw)).unwrap();
        }
        let body = Body::from_replay(Identity::from(&*LOG), &frontier, &tree).unwrap();
        let cert = audit::certificate(&body);
        install(&mut store, &cert, prior, &events[..size]);
        if size == 800 {
            assert_eq!(tree.population().depth(), 1);
            *router.lock().unwrap() = Router::new();
            drop(store);
            store = Store::open(&path, Role::Directory, pins()).unwrap();
            *router.lock().unwrap() = directory::router(store.reader());
        }
        assert_eq!(store.reader().current().unwrap().unwrap().body(), &body);
        let mut cold = make_client(&format!("cold-{size}"));
        let all = refresh(&mut cold, &network, &trace, &tree, 0, Selection::Contacts).await;
        check_records(&events[..size], &tree, &all);
        if size == 610 {
            // With one bucket, selecting the newest or the oldest contact
            // must consume the same complete transcript as refreshing all.
            for name in ["610", "1"] {
                let mut paired = make_client(&format!("selected-{name}"));
                let selection = Selection::Contact(paired.contacts()[name]);
                let batches = refresh(&mut paired, &network, &trace, &tree, 0, selection).await;
                assert!(batches == all);
                check_records(&events[..size], &tree, &batches);
            }
        }
        let delta = refresh(
            &mut incremental,
            &network,
            &trace,
            &tree,
            prior,
            Selection::Contacts,
        )
        .await;
        assert!(all.starts_with(&delta));
        for client in [&cold, &incremental] {
            assert_eq!(client.checkpoint().unwrap(), cert);
            for &id in client.contacts().values() {
                let expected = tree
                    .leaf(id)
                    .unwrap()
                    .value
                    .index()
                    .map(|i| events[i as usize].as_slice());
                assert_eq!(client.revocation(id), expected);
            }
        }
        if size == events.len() {
            let mut other =
                ClientStore::create(dir.path().join("other"), deployment.clone()).unwrap();
            let id = Event::parse(&events[600]).unwrap().identity();
            assert!(cold.contact(id).is_none());
            other.pin_contact("other", id).unwrap();
            let same_bucket =
                refresh(&mut other, &network, &trace, &tree, 0, Selection::Contacts).await;
            assert!(same_bucket == all);
            let unchanged = refresh(
                &mut incremental,
                &network,
                &trace,
                &tree,
                size,
                Selection::Contacts,
            )
            .await;
            assert!(unchanged.is_empty());
        }
        prior = size;
    }
    server.abort();
}
