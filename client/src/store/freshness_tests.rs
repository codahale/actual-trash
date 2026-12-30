use super::{ClientStore, Deployment};
use crate::sync::key_events::{
    checkpoints::DATA,
    client::{HISTORY, stream},
};
use actual_trash_keys::client::{Error, Freshness, Reason};

#[test]
fn budget_deferral_preserves_observation_and_view_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client");
    let pins = Deployment {
        log: (&DATA.log, "https://log.test"),
        witnesses: DATA.keys.iter().collect(),
        threshold: 2,
        faults: 0,
    };
    let mut store = ClientStore::create(&path, pins.clone()).unwrap();
    let sender = store.generate_identity().unwrap();
    let recipient = HISTORY.peer;
    let catch_up = |store: &mut ClientStore<'_>, size: usize| {
        store
            .ingest(
                &HISTORY.checkpoints[size],
                || Some(100),
                |ingest| stream(ingest, &HISTORY.log, 501),
            )
            .unwrap();
        let client = store.client().unwrap();
        assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
        assert_eq!(client.snapshot().last_verified_sync_time, Some(1));
        assert!(client.recipients(sender, [recipient], |_| false).is_ok());
    };
    catch_up(&mut store, 2);
    let views = || ["view.0", "view.1"].map(|name| std::fs::read(path.join(name)).unwrap());
    let committed = views();
    let mut expected = store.client.snapshot().clone();
    for fail in [true, false, false] {
        let ingest = store
            .client
            .begin(&HISTORY.checkpoints[3], || Some(302))
            .unwrap();
        assert_eq!(ingest.cached_prefix_len(), expected.partial_tile.len());
        let result = ingest.defer(|status| !fail && store.storage.defer(status).is_ok());
        drop(store);
        store = ClientStore::open(&path, pins.clone()).unwrap();
        if fail {
            assert_eq!(result, Err(Error::CommitFailed));
        } else {
            result.unwrap();
            assert!(
                store
                    .client
                    .recipients(sender, [recipient], |_| false)
                    .is_ok()
            );
            expected.freshness = Some(Freshness::NotFresh(Reason::BudgetDeferred));
        }
        assert_eq!(store.client.snapshot(), &expected);
        assert_eq!(views(), committed);
    }
    catch_up(&mut store, 5);
}
