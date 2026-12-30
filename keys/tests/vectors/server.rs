use super::{
    EVENTS, Vector,
    checkpoints::{DATA, VECTORS},
    client_support::{CLIENT, witness},
    mldsa_sign_with_rnd,
    support::server::{SavedPublication, Store, policy},
};
use actual_trash_keys::{
    Error as EventError,
    checkpoint::WitnessedCheckpoint,
    log::{Error, Publisher},
};
use verified_garbage::mldsa87::SigningKey87;

const SERVER: Vector = Vector(include_str!("../../../vectors/log-server.txt"));

#[test]
fn admission_and_published_prefixes() {
    let mut damaged = EVENTS.bytes_vec("rotate");
    *damaged.last_mut().unwrap() ^= 1;
    let attempts = [
        vec![255],
        EVENTS.bytes_vec("initial"),
        EVENTS.bytes_vec("initial"),
        EVENTS.bytes_vec("wrong_previous"),
        damaged,
        CLIENT.bytes_vec("peer_publish"),
        EVENTS.bytes_vec("rotate"),
        EVENTS.bytes_vec("revoke"),
        CLIENT.bytes_vec("peer_revoke"),
        EVENTS.bytes_vec("revoke"),
    ];
    let statuses = SERVER.bytes::<20>("statuses");
    let roots = SERVER.bytes::<320>("roots");
    let hashes = SERVER.bytes::<320>("hashes");
    let mut store = Store::default();
    let mut saved = SavedPublication::default();
    let mut publisher = saved.recover();
    let mut frames = Vec::new();
    let mut count = 0;
    for (raw, expected) in attempts.iter().zip(statuses.as_chunks::<2>().0) {
        let status = match store.submit(raw) {
            Ok(()) => {
                count += 1;
                frames.extend_from_slice(&(raw.len() as u32).to_be_bytes());
                frames.extend_from_slice(raw);
                if count == 2 || count == 5 {
                    publish(&store, &mut saved, &mut publisher, count);
                }
                200
            }
            Err(Error::Event(EventError::Conflict)) => 409,
            Err(Error::Event(_)) => 400,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(status, u16::from_be_bytes(*expected));
        assert_eq!(store.frontier.size(), count as u64);
        if count != 0 {
            assert_eq!(store.frontier.root(), roots.as_chunks::<64>().0[count - 1]);
            let path = format!("/tile/entries/0.p/{count}");
            assert_eq!(store.get(&publisher, &path).unwrap(), frames);
            let path = format!("/tile/0/0.p/{count}");
            assert_eq!(store.get(&publisher, &path).unwrap(), &hashes[..count * 64]);
        }
    }
    // The first two admissions are still served byte for byte after growth.
    let prefix = attempts[1].len() + attempts[5].len() + 8;
    assert_eq!(
        store.get(&publisher, "/tile/entries/0.p/2").unwrap(),
        &frames[..prefix]
    );
    assert_eq!(
        store.get(&publisher, "/tile/0/0.p/2").unwrap(),
        &hashes[..128]
    );
    assert_eq!(
        store.get(&publisher, "/tile/entries/0"),
        Err(Error::NotFound)
    );
}

fn publish(
    store: &Store,
    saved: &mut SavedPublication,
    publisher: &mut Publisher<'static>,
    size: usize,
) {
    let expected = SERVER.bytes_vec(&format!("checkpoint_{size}"));
    let old = saved.published.clone();
    let operator = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let request = publisher.begin(&store.frontier).unwrap();
    let sig = mldsa_sign_with_rnd(
        &operator,
        request.context(),
        request.message(),
        &SERVER.bytes(&format!("log_{size}_rnd")),
    );
    assert_eq!(&expected[..136], request.message());
    assert_eq!(&expected[136..4763], sig.as_slice());
    assert!(!request.commit(&sig, |a, b| saved.replace(a, b)).unwrap());
    for (entry, i) in expected[4765..].as_chunks::<4691>().0.iter().zip([2, 0]) {
        *publisher = saved.recover();
        assert_eq!(
            store.get(publisher, "/checkpoint"),
            old.as_deref().ok_or(Error::NotFound)
        );
        let id = witness(i);
        let wire = publisher
            .request(id, None, |_| panic!("genesis needs no tiles"))
            .unwrap();
        assert_eq!(&wire[..9], &[0; 9]);
        assert_eq!(&wire[9..], &expected[..4763]);
        if size == 5 {
            let retry = publisher
                .request(id, Some(&SERVER.bytes::<8>("stale_2")), |t| {
                    store.hash_tile(t)
                })
                .unwrap();
            assert_eq!(retry, SERVER.bytes_vec("cosign_2_5"));
        }
        assert_eq!(id.as_bytes(), &entry[..64]);
        assert_eq!(
            publisher
                .accept(id, &entry[64..], |a, b| saved.replace(a, b))
                .unwrap(),
            i == 0
        );
    }
    *publisher = saved.recover();
    let bytes = store.get(publisher, "/checkpoint").unwrap();
    assert_eq!(bytes, expected);
    let cp = WitnessedCheckpoint::parse(bytes)
        .unwrap()
        .verify(&DATA.log, &policy(), None)
        .unwrap();
    assert_eq!(cp.body().root(), &store.frontier.root());
}
