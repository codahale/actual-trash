use super::*;
use crate::storage::{Role, Store};
use actual_trash_keys::{SigningRequest, directory::Directory, tlog::Frontier};
use verified_garbage::mldsa87::SigningKey87;

fn signed(seed: u8, revoke: bool) -> Vec<u8> {
    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let request = if revoke {
        SigningRequest::revoke(key.verifying_key())
    } else {
        SigningRequest::publish(key.verifying_key(), None, None).unwrap()
    };
    let signature = key.sign(request.message(), request.context()).unwrap();
    request.finish(&signature).unwrap()
}

#[test]
fn exact_budget_shortening_and_fixed_recovery() -> Result<()> {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
    let pins = Pins::new(log.verifying_key(), [witness.verifying_key()], 1, 0)?;
    let dir = tempfile::tempdir()?;
    let store = Store::create(&dir.path().join("log"), Role::Log, pins)?;
    let pins = &store.pins;
    let genesis = State::genesis(pins);
    let raw = [
        signed(3, false),
        signed(4, false),
        signed(3, true),
        signed(3, false),
        signed(5, false),
    ];
    let tx = store.owned.write()?;
    let mut frontier = Frontier::default();
    let mut reference = Directory::default();
    for bytes in &raw {
        events::append(&tx, &mut frontier, bytes)?;
        reference.append(&Event::parse(bytes).unwrap().verify().unwrap())?;
    }
    tx.commit()?;
    let db = store.owned.db.begin_read()?;
    let first = Batch::select(&db, &genesis, 2, pins, MAX_BATCH_BYTES)?;
    let tx = store.owned.write()?;
    let base = first.install(&db, &tx, &genesis)?;
    drop(db);
    tx.commit()?;
    let db = store.owned.db.begin_read()?;
    let full = Batch::select(&db, &base, 5, pins, MAX_BATCH_BYTES)?;
    assert_eq!(
        full.body,
        Body::from_replay(genesis.body.log_id(), &frontier, &reference)?
    );
    assert!(full.data.starts_with(&raw[2..].concat()));
    let limit = full.data.len();
    let cap = limit + MAX_BATCH_BYTES - pins.validation_budget(&full.body);
    let exact = Batch::select(&db, &base, 5, pins, cap)?;
    assert_eq!(exact.data, full.data);
    let shorter = Batch::select(&db, &base, 5, pins, cap - 1)?;
    assert_eq!(shorter.body.tree_size(), 4);
    assert!(Batch::build(&db, &base, 5, true, |_| limit - 1).is_err());
    // The reserve must survive an increase in target header length too.
    let split = Batch::build(&db, &base, 5, false, |b| {
        if b == &base.body { limit } else { limit - 8 }
    })?;
    assert_eq!(split.data, shorter.data);
    let recovered = Batch::recover(&db, &base, &shorter.body, pins)?;
    assert_eq!(recovered.data, shorter.data);
    let tx = store.owned.write()?;
    let installed = recovered.install(&db, &tx, &base)?;
    drop(db);
    tx.commit()?;
    let db = store.owned.db.begin_read()?;
    let last = Batch::select(&db, &installed, 5, pins, cap - 1)?;
    assert_eq!(last.body, full.body);
    assert!(last.data.starts_with(&raw[4]));
    Ok(())
}

#[test]
fn refuse_corrupt_reservations_and_changed_bytes() -> Result<()> {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
    let pins = Pins::new(log.verifying_key(), [witness.verifying_key()], 1, 0)?;
    let dir = tempfile::tempdir()?;
    let store = Store::create(&dir.path().join("log"), Role::Log, pins)?;
    let pins = &store.pins;
    let base = State::genesis(pins);
    let tx = store.owned.write()?;
    let mut frontier = Frontier::default();
    let mut raw = signed(3, true);
    events::append(&tx, &mut frontier, &raw)?;
    *raw.last_mut().unwrap() ^= 1;
    events::append(&tx, &mut frontier, &raw)?;
    tx.commit()?;
    let db = store.owned.db.begin_read()?;
    assert!(Batch::select(&db, &base, 0, pins, MAX_BATCH_BYTES).is_err());
    assert!(Batch::select(&db, &base, 2, pins, MAX_BATCH_BYTES).is_err());
    assert!(Batch::build(&db, &base, u64::MAX, true, |_| 65536).is_err());
    let mut batch = Batch::select(&db, &base, 1, pins, MAX_BATCH_BYTES)?;
    let mut wrong = batch.body.encode();
    wrong[72] ^= 1;
    assert!(Batch::recover(&db, &base, &Body::parse(&wrong)?, pins).is_err());
    batch.data = raw.into();
    let tx = store.owned.write()?;
    assert!(batch.install(&db, &tx, &base).is_err());
    Ok(())
}
