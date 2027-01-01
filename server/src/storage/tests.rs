mod directory_wal;
use super::*;
use actual_trash_keys::{
    DecapsulationKey1024, SigningRequest,
    certificate::CosignResponse,
    directory::{Directory, Leaf, verify_group},
    tlog::{Hash, cover, leaf_hash},
};
use std::{sync::LazyLock, time::Instant};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[77; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[78; 32]).unwrap());

pub(super) fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), [WITNESS.verifying_key()], 1, 0).unwrap()
}

pub(super) fn certificate(body: &Body, time: u64) -> Vec<u8> {
    let log = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = time.to_be_bytes().to_vec();
    reply.extend_from_slice(
        &WITNESS
            .sign(&body.timestamped(time), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let response = (
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&reply).unwrap(),
    );
    pins().assemble(body, &log, &[response].into()).unwrap()
}

pub(super) fn publication(index: u64, dk: Option<&DecapsulationKey1024>) -> Vec<u8> {
    let mut seed = [0; 32];
    seed[..8].copy_from_slice(&index.to_be_bytes());
    let key = SigningKey87::from_seed(&seed).unwrap();
    let req = SigningRequest::publish(key.verifying_key(), None, dk).unwrap();
    let sig = key.sign(req.message(), req.context()).unwrap();
    req.finish(&sig).unwrap()
}

pub(super) fn replay(events: &[&[u8]]) -> (Directory, Body) {
    let mut tree = Directory::default();
    let mut f = Frontier::default();
    for &raw in events {
        f.append(leaf_hash(raw)).unwrap();
        tree.append(&Event::parse(raw).unwrap().verify().unwrap())
            .unwrap();
    }
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &f, &tree).unwrap();
    (tree, body)
}

pub(super) fn suffix(events: &[&[u8]], start: u64) -> Vec<Hash> {
    cover(start, events.len() as u64)
        .unwrap()
        .map(|(pos, h)| {
            let mut f = Frontier::default();
            for raw in &events[pos as usize..][..1usize << h] {
                f.append(leaf_hash(raw)).unwrap();
            }
            f.root()
        })
        .collect()
}

#[test]
fn ownership_and_pins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server");
    assert!(Store::open(&path, Role::Log, pins()).is_err());
    let log = Store::create(&path, Role::Log, pins()).unwrap();
    assert!(Store::create(&path, Role::Log, pins()).is_err());
    assert!(Store::open(&path, Role::Log, pins()).is_err());
    assert!(log.reader().current().unwrap().is_none());
    drop(log);
    assert!(matches!(
        Store::open(&path, Role::Directory, pins()),
        Err(Error::Configuration)
    ));
    let other = Pins::new(WITNESS.verifying_key(), [LOG.verifying_key()], 1, 0).unwrap();
    assert!(matches!(
        Store::open(&path, Role::Log, other),
        Err(Error::Configuration)
    ));
    let extra = SigningKey87::from_seed(&[44; 32]).unwrap();
    let other = Pins::new(
        LOG.verifying_key(),
        [WITNESS.verifying_key(), extra.verifying_key()],
        2,
        0,
    )
    .unwrap();
    assert!(matches!(
        Store::open(&path, Role::Log, other),
        Err(Error::Configuration)
    ));
    let mut log = Store::open(&path, Role::Log, pins()).unwrap();
    assert!(matches!(
        log.replay(&[], 0, &[], &[], 0),
        Err(Error::Configuration)
    ));
}

#[test]
fn retained_readers_and_private_replay() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replica");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let genesis = certificate(&Body::genesis(LOG.verifying_key()), 0);
    store.replay(&genesis, 0, &[], &[], 0).unwrap();
    assert_eq!(
        store.reader().current().unwrap().unwrap().certificate(),
        genesis
    );

    let encryption = DecapsulationKey1024::from_seed(&[8; 64]).unwrap();
    let a = publication(1, Some(&encryption));
    let b = publication(2, Some(&encryption));
    let owner = Event::parse(&a).unwrap().identity();
    let peer = Event::parse(&b).unwrap().identity();
    let mut events = vec![a.as_slice(); 257];
    events[11] = &b;
    let (first, body) = replay(&events[..1]);
    let cert1 = certificate(&body, 10);
    store.replay(&cert1, 0, &events[..1], &[], 10).unwrap();
    let renewal = certificate(&body, 70);
    store.replay(&renewal, 1, &[], &[], 70).unwrap();
    let (tree, target) = replay(&events);
    let cert2 = certificate(&target, 80);
    let roots = suffix(&events, 256);
    assert!(store.replay(&cert2, 1, &events[1..256], &[], 80).is_err());
    assert!(store.pending().unwrap().is_none());
    store
        .replay(&cert2, 1, &events[1..256], &roots, 80)
        .unwrap();
    assert_eq!(store.pending().unwrap().unwrap().0.tree_size(), 256);
    drop(store);

    let mut store = Store::open(&path, Role::Directory, pins()).unwrap();
    let (cursor, f, saved) = store.pending().unwrap().unwrap();
    assert_eq!(cursor.tree_size(), 256);
    assert_eq!(saved, cert2);
    cursor.check_frontier(&f).unwrap();
    let reader = store.reader();
    let old = reader.current().unwrap().unwrap();
    assert_eq!(old.certificate(), renewal);
    assert!(old.event(1).is_err());
    assert!(old.roots(0, 256).is_err());
    assert_eq!(old.leaf(peer).unwrap(), Leaf::empty(peer));
    assert_eq!(old.find(&b).unwrap(), None);
    assert!(matches!(
        store.replay(&cert2, 1, &events[1..256], &roots, 80),
        Err(Error::Stale)
    ));
    assert!(matches!(
        store.replay(&certificate(&target, 90), 256, &events[256..], &[], 90),
        Err(Error::Stale)
    ));
    assert!(store.replay(&cert2, 256, &[&b], &[], 90).is_err());
    assert_eq!(store.pending().unwrap().unwrap().0, cursor);
    store.discard_progress().unwrap();
    assert!(store.pending().unwrap().is_none());
    store
        .replay(&cert2, 1, &events[1..256], &roots, 90)
        .unwrap();

    // This thread keeps its snapshot open while the writer installs and
    // prunes the old version, then finishes generating a proof against it.
    std::thread::scope(|scope| {
        let (send, recv) = std::sync::mpsc::channel();
        let task = scope.spawn(move || {
            recv.recv().unwrap();
            assert_eq!(
                old.witness_proof(&[owner]).unwrap(),
                first.witness_proof(&[owner]).unwrap()
            );
            assert_eq!(old.leaf(owner).unwrap().modified, 1);
        });
        store.replay(&cert2, 256, &events[256..], &[], 100).unwrap();
        assert!(store.pending().unwrap().is_none());
        store.prune(699).unwrap();
        assert_eq!(reader.versions().unwrap(), [257, 1]);
        assert_eq!(reader.at(1).unwrap().unwrap().certificate(), renewal);
        store.prune(700).unwrap();
        assert!(reader.at(1).unwrap().is_none());
        send.send(()).unwrap();
        task.join().unwrap();
    });

    let latest = reader.current().unwrap().unwrap();
    assert_eq!(latest.certificate(), cert2);
    assert_eq!(latest.body(), &target);
    assert_eq!(latest.event(11).unwrap(), b);
    assert_eq!(latest.find(&a).unwrap(), Some(0));
    assert_eq!(latest.roots(1, 257).unwrap(), suffix(&events, 1));
    assert_eq!(
        latest.interval(0, 257).unwrap(),
        [events[..256].concat(), roots.as_flattened().to_vec()].concat()
    );
    let group = Prefix::new(owner, 0).unwrap();
    let wire = latest.group_proof(group).unwrap();
    assert_eq!(wire, tree.group_proof(group).unwrap());
    let bucket = verify_group(257, tree.root(), tree.population(), group, &wire).unwrap()[0];
    let mut from_disk = bucket.openings();
    let mut from_memory = bucket.openings();
    for _ in 0..3 {
        assert_eq!(
            latest.next_opening(&mut from_disk).unwrap(),
            tree.next_opening(&mut from_memory).unwrap()
        );
    }
    let mut positions = Vec::new();
    assert!(
        latest
            .history(
                owner,
                &Leaf::empty(owner).head,
                &tree.leaf(owner).unwrap().head,
                |i, raw| {
                    assert_eq!(raw, a);
                    positions.push(i);
                    Ok(())
                }
            )
            .unwrap()
    );
    assert_eq!(positions, (0..257).filter(|&i| i != 11).collect::<Vec<_>>());
}

#[test]
fn process_exit_during_replay() {
    const CHILD: &str = "ACTUAL_TRASH_REPLAY_INTERRUPTION";
    if let Some(path) = std::env::var_os(CHILD) {
        let store = Store::open(Path::new(&path), Role::Directory, pins()).unwrap();
        let tx = store.owned.write().unwrap();
        let mut frontier = Frontier::default();
        let raw = publication(22, None);
        events::append(&tx, &mut frontier, &raw).unwrap();
        let base = State::genesis(&pins());
        let db = store.owned.db.begin_read().unwrap();
        let state = reduce(&db, &tx, &base, frontier, vec![Event::parse(&raw).unwrap()]).unwrap();
        state.install(&tx, &certificate(&state.body, 6), 6).unwrap();
        std::process::exit(71);
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("interrupted");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let cert = certificate(&Body::genesis(LOG.verifying_key()), 2);
    store.replay(&cert, 0, &[], &[], 2).unwrap();
    drop(store);
    let exit = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "storage::tests::process_exit_during_replay"])
        .env(CHILD, &path)
        .status()
        .unwrap();
    assert_eq!(exit.code(), Some(71));
    let mut store = Store::open(&path, Role::Directory, pins()).unwrap();
    assert_eq!(
        store.reader().current().unwrap().unwrap().certificate(),
        cert
    );
    let raw = publication(23, None);
    let (_, body) = replay(&[&raw]);
    store
        .replay(&certificate(&body, 10), 0, &[&raw], &[], 10)
        .unwrap();
    assert_eq!(
        store.reader().current().unwrap().unwrap().event(0).unwrap(),
        raw
    );
}

#[test]
fn rejected_signed_target_preserves_the_base() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::create(&dir.path().join("bad"), Role::Directory, pins()).unwrap();
    let mut raw = publication(0, None);
    let (_, body) = replay(&[&raw]);
    *raw.last_mut().unwrap() ^= 1;
    let test_body = |raw: &[u8]| {
        Body::from_parts(
            body.log_id(),
            1,
            leaf_hash(raw),
            body.directory_root(),
            body.population().clone(),
        )
        .unwrap()
    };
    assert!(matches!(
        store.replay(&certificate(&body, 1), 0, &[&raw], &[], 0),
        Err(Error::Verification(Verification::InvalidProof))
    ));
    assert!(matches!(
        store.replay(&certificate(&test_body(&raw), 1), 0, &[&raw], &[], 0),
        Err(Error::Verification(Verification::InvalidEvent))
    ));
    assert!(store.reader().current().unwrap().is_none());
    assert!(store.pending().unwrap().is_none());
    drop(store);
    let mut halted = Store::open(&dir.path().join("bad"), Role::Directory, pins()).unwrap();
    let other = publication(1, None);
    assert!(matches!(
        halted.replay(&certificate(&test_body(&other), 1), 0, &[&other], &[], 0),
        Err(Error::ReplayHalted)
    ));
    let mut store = Store::create(&dir.path().join("wrong-map"), Role::Directory, pins()).unwrap();
    assert!(matches!(
        store.replay(&certificate(&test_body(&other), 1), 0, &[&other], &[], 0),
        Err(Error::Verification(Verification::InvalidBody))
    ));
    assert!(store.reader().current().unwrap().is_none());
    assert!(store.pending().unwrap().is_none());
    *raw.last_mut().unwrap() ^= 1;
    assert!(matches!(
        store.replay(&certificate(&body, 1), 0, &[&raw], &[], 1),
        Err(Error::ReplayHalted)
    ));
    let mut store = Store::create(&dir.path().join("correct"), Role::Directory, pins()).unwrap();
    store
        .replay(&certificate(&body, 1), 0, &[&raw], &[], 1)
        .unwrap();
}

#[test]
#[ignore = "run in release mode to measure disk replay and proof generation"]
fn signed_replay_scale() {
    let n = std::env::var("REPLAY_EVENTS").map_or(4096, |v| v.parse::<u64>().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scale");
    let dk = DecapsulationKey1024::from_seed(&[8; 64]).unwrap();
    let owned: Vec<_> = (0..n).map(|i| publication(i, Some(&dk))).collect();
    let raw: Vec<_> = owned.iter().map(Vec::as_slice).collect();
    let raw_len = raw.iter().map(|e| e.len()).sum::<usize>();
    let (reference, body) = replay(&raw);
    let cert = certificate(&body, 5);
    let proofs: Vec<_> = (1..=n.div_ceil(256))
        .map(|b| suffix(&raw, n.min(b * 256)))
        .collect();

    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let start = Instant::now();
    for (i, batch) in raw.chunks(256).enumerate() {
        store
            .replay(&cert, (i * 256) as u64, batch, &proofs[i], 5)
            .unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    store.prune(605).unwrap();
    drop(store);
    let disk = path.metadata().unwrap().len();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        eprintln!("allocated={}", path.metadata().unwrap().blocks() * 512);
    }
    let start = Instant::now();
    let store = Store::open(&path, Role::Directory, pins()).unwrap();
    let view = store.reader().current().unwrap().unwrap();
    let reopen = start.elapsed();
    assert_eq!(view.body(), &body);
    let mut ids: Vec<_> = raw
        .iter()
        .take(76)
        .map(|bytes| Event::parse(bytes).unwrap().identity())
        .collect();
    ids.sort_unstable();
    let start = Instant::now();
    let proof = view.witness_proof(&ids).unwrap();
    let witness = start.elapsed();
    assert_eq!(proof, reference.witness_proof(&ids).unwrap());
    let group = Prefix::new(ids[0], body.population().depth().saturating_sub(5)).unwrap();
    let start = Instant::now();
    let proof = view.group_proof(group).unwrap();
    let group_time = start.elapsed();
    assert_eq!(proof, reference.group_proof(group).unwrap());
    let buckets = verify_group(n, body.directory_root(), body.population(), group, &proof).unwrap();
    let mut openings = buckets
        .iter()
        .find(|b| b.prefix().contains(ids[0]))
        .unwrap()
        .openings();
    let start = Instant::now();
    let first = view.next_opening(&mut openings).unwrap().unwrap();
    let opening = start.elapsed();
    assert_eq!(first.0, reference.leaf(first.0.id).unwrap());
    eprintln!(
        "n={n} raw={raw_len} disk={disk} append={:.1}/s reopen={reopen:?} witness_{}={witness:?} group={group_time:?} first={opening:?}",
        n as f64 / elapsed,
        ids.len()
    );
}

#[test]
fn admitted_suffix_and_independent_replica() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let log = Store::create(&dir.path().join("log"), Role::Log, pins())?;
    let mut replica = Store::create(&dir.path().join("replica"), Role::Directory, pins())?;
    let raw = [
        publication(3, None),
        publication(4, None),
        publication(5, None),
    ];
    let mut admitted = Frontier::default();
    let tx = log.owned.write()?;
    for bytes in &raw {
        events::append(&tx, &mut admitted, bytes)?;
    }
    tx.commit()?;
    assert!(log.reader().current()?.is_none());
    let db = log.owned.db.begin_read()?;
    assert_eq!(events::find(&db, admitted.size(), &raw[2])?, Some(2));

    let mut f = Frontier::default();
    let mut parsed = Vec::new();
    for bytes in &raw[..2] {
        f.append(leaf_hash(bytes))?;
        parsed.push(Event::parse(bytes).unwrap());
    }
    let tx = log.owned.write()?;
    let updated = reduce(&db, &tx, &log.base(&db)?, f, parsed)?;
    let cert = certificate(&updated.body, 1);
    updated.install(&tx, &cert, 1)?;
    tx.commit()?;
    let published = log.reader().current()?.unwrap();
    assert!(published.event(2).is_err());
    assert!(published.interval(0, 3).is_err());
    assert_eq!(published.find(&raw[2])?, None);
    let data = published.interval(0, 2)?;
    let (one, two) = data.split_at(raw[0].len());
    replica.replay(published.certificate(), 0, &[one, two], &[], 2)?;
    let other = replica.reader().current()?.unwrap();
    assert_eq!(published.certificate(), other.certificate());
    assert_eq!(published.frontier(), other.frontier());
    let id = Event::parse(one).unwrap().identity();
    assert_eq!(published.witness_proof(&[id])?, other.witness_proof(&[id])?);
    assert_eq!(published.roots(0, 2)?, other.roots(0, 2)?);
    assert_eq!(published.leaf(id)?, other.leaf(id)?);
    Ok(())
}

#[tokio::test]
async fn independent_owner_audits_survive_snapshot_eviction()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::https::Listener;
    use actual_trash_client::thin::{
        ClientStore, Deployment, Error as ClientError, Network, Publication, Selection,
    };
    use axum::{extract::Request, http::StatusCode, middleware, response::IntoResponse};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt;

    let tmp = tempfile::tempdir()?;
    let mut store = Store::create(&tmp.path().join("directory"), Role::Directory, pins())?;
    let reader = store.reader();
    let listener = Listener::bind("127.0.0.1:0".parse()?, None).await?;
    let url = format!("http://{}", listener.local_addr()?);
    let config = Deployment {
        log: (LOG.verifying_key(), "http://log.test"),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec![&url],
    };
    let network = Network::new(&config, &[])?;
    let path = tmp.path().join("client");
    let mut client = ClientStore::create(&path, config.clone())?;
    let mut ids = [client.generate_identity()?, client.generate_identity()?];
    ids.sort();
    let [a, b] = ids;
    client.pin_contact("first", a)?;
    client.pin_contact("second", b)?;
    let key_a = client.signer(a)?;
    let key_b = client.signer(b)?;
    let first = client.prepare_publish(key_a.software()?, Publication::Rotate)?;
    let second = client.prepare_publish(key_b.software()?, Publication::Rotate)?;
    let mut events: Vec<&[u8]> = vec![&first, &second];
    let (initial, body) = replay(&events);
    store.replay(&certificate(&body, 1), 0, &events, &[], 1)?;
    let snapshot = reader.current()?.unwrap();
    let expired = format!("/proof/{}/-", Identity::from(body.directory_root().digest));

    // Fail only the first owner's suffix, after the shared contact commit.
    let fail = Arc::new(AtomicBool::new(true));
    let app = directory::router(reader.clone()).layer(middleware::from_fn(
        move |request: Request, next: middleware::Next| {
            let fail = fail.clone();
            async move {
                if request.uri().path().starts_with(&format!("/audit/{a}/"))
                    && fail.swap(false, Ordering::Relaxed)
                {
                    return StatusCode::NOT_FOUND.into_response();
                }
                next.run(request).await
            }
        },
    ));
    let task = tokio::spawn(listener.serve(app, std::future::pending()));
    assert!(matches!(
        client
            .refresh(&network, 0, Selection::All, || Some(1), |_| {})
            .await,
        Err(ClientError::Http(404))
    ));
    drop(client);
    let mut client = ClientStore::open(&path, config.clone())?;
    for id in ids {
        let record = client.contact(id).unwrap();
        assert_eq!(record.size, Some(2));
        assert_eq!(record.entry.as_ref().unwrap().leaf, initial.leaf(id)?);
    }
    assert_eq!(client.owners()[&a].pending, 1);
    assert!(!client.publication(a, leaf_hash(&first))?.flags.included);
    assert_eq!(client.owners()[&b].pending, 0);
    assert!(client.publication(b, leaf_hash(&second))?.confirmed);
    client
        .refresh(&network, 0, Selection::Owner(a), || Some(1), |_| {})
        .await?;
    assert!(client.publication(a, leaf_hash(&first))?.confirmed);

    // Both rotations use the same predecessor. The later one changes only history.
    let winner = client.prepare_publish(key_a.software()?, Publication::Rotate)?;
    let loser = client.prepare_publish(key_a.software()?, Publication::Rotate)?;
    let revoke = client.revoke_certificate(key_b.software()?)?;
    events.extend([winner.as_slice(), loser.as_slice(), revoke.as_bytes()]);
    let (full, body) = replay(&events);
    let cert = certificate(&body, 2);
    store.replay(&cert, 2, &events[2..], &[], 2)?;
    store.prune(RETENTION + 2)?;
    assert!(reader.at(2)?.is_none());
    assert_eq!(snapshot.leaf(a)?, initial.leaf(a)?);
    assert_eq!(reader.current()?.unwrap().body(), &body);
    let missing = directory::router(reader)
        .oneshot(Request::get(expired).body(axum::body::Body::empty())?)
        .await?;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert_eq!(missing.headers()["cache-control"], "no-store");

    client
        .refresh(&network, 0, Selection::All, || Some(2), |_| {})
        .await?;
    drop(client);
    let client = ClientStore::open(&path, config.clone())?;
    let mut cold = ClientStore::create(tmp.path().join("cold"), config)?;
    cold.pin_contact("first", a)?;
    cold.pin_contact("second", b)?;
    cold.refresh(&network, 0, Selection::Contacts, || Some(2), |_| {})
        .await?;
    for id in ids {
        let owner = &client.owners()[&id];
        assert_eq!(owner.checkpoint.as_deref(), Some(cert.as_slice()));
        assert_eq!(owner.audit.entry.as_ref().unwrap().leaf, full.leaf(id)?);
        assert_eq!(Some(&owner.audit), client.contact(id));
        assert_eq!(client.contact(id), cold.contact(id));
        assert!(owner.unresolved.is_empty());
        assert_eq!(owner.pending, 0);
    }
    let won = client.publication(a, leaf_hash(&winner))?;
    let lost = client.publication(a, leaf_hash(&loser))?;
    assert!(won.flags.included && won.flags.effective && won.current && won.confirmed);
    assert!(lost.flags.included && !lost.flags.effective && !lost.current && !lost.confirmed);
    assert_eq!(
        client.logged_revocation(b),
        Some(leaf_hash(revoke.as_bytes()))
    );
    task.abort();
    Ok(())
}
