use super::{ClientStore, Deployment};
use crate::sync::key_events::{
    checkpoints::DATA,
    client::{CLIENT, HISTORY, response, stream, witness},
    log::Log,
};
use actual_trash_keys::client::{Error, Freshness, Reason, Reply};

#[test]
fn budget_deferral_preserves_lag_across_reopen_until_catch_up() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client");
    let pins = Deployment {
        log: (&DATA.log, "https://log.test"),
        witnesses: DATA
            .keys
            .iter()
            .zip(["https://a.test", "https://b.test", "https://c.test"])
            .collect(),
        threshold: 2,
        faults: 0,
    };
    let mut log = Log::default();
    log.append(&HISTORY.entries[0]);
    log.append(&HISTORY.entries[1]);
    for _ in 2..12 {
        log.append(&[0xff]);
    }
    let mut store = ClientStore::create(&path, pins.clone()).unwrap();
    let sender = store.generate_identity().unwrap();
    let recipient = HISTORY.peer;
    let catch_up = |store: &mut ClientStore<'_>, size| {
        let cp = CLIENT.bytes_vec(&format!("checkpoint_lag_{size}"));
        store
            .ingest(&cp, size, |mut round| {
                for i in 0..3 {
                    round = round.observe(witness(i), Reply::Direct(&response(&cp, i)))?;
                }
                stream(round.checks(None)?.verify(|_| None)?, &log, 501)
            })
            .unwrap();
        let client = store.client().unwrap();
        assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
        assert_eq!(client.snapshot().last_verified_sync_time, Some(size));
        assert!(client.recipients(sender, [recipient], |_| false).is_ok());
    };
    catch_up(&mut store, 10);
    let views = || ["view.0", "view.1"].map(|name| std::fs::read(path.join(name)).unwrap());
    let committed = views();
    let mut expected = store.client.snapshot().clone();
    let cp = CLIENT.bytes_vec("checkpoint_lag_11");
    let ahead = CLIENT.bytes_vec("checkpoint_lag_12");
    for (newer, fail) in [(true, true), (true, false), (false, false)] {
        let mut round = store.client.begin(&cp).unwrap();
        for i in 0..3 {
            let reply = if newer && i == 0 { &ahead } else { &cp };
            round = round
                .observe(witness(i), Reply::Direct(&response(reply, i)))
                .unwrap();
        }
        let ingest = round
            .checks(newer.then_some(&cp))
            .unwrap()
            .verify(|tile| log.hash_tile(tile))
            .unwrap();
        assert_eq!(ingest.cached_prefix_len(), expected.partial_tile.len());
        let result = ingest.defer(|status| !fail && store.storage.defer(status).is_ok());
        drop(store);
        store = ClientStore::open(&path, pins.clone()).unwrap();
        if fail {
            assert_eq!(result, Err(Error::CommitFailed));
        } else {
            result.unwrap();
            std::assert_matches!(
                store.client.recipients(sender, [recipient], |_| false),
                Err(Error::WitnessLag)
            );
            expected.freshness = Some(Freshness::NotFresh(Reason::WitnessLagDeferred));
        }
        assert_eq!(store.client.snapshot(), &expected);
        assert_eq!(views(), committed);
    }
    catch_up(&mut store, 12);
}
