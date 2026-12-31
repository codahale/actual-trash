use super::*;
use crate::thin::{ClientStore, Publication, StoredSigner};
use actual_trash_identity::SigningKey87;

#[test]
fn abandoned_receiver_seeds_are_removed_on_reopen_and_before_save() -> Result<()> {
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
    let deployment = Deployment {
        log: (log.verifying_key(), "https://log.test"),
        witnesses: vec![witness.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec!["https://directory.test"],
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, deployment.clone())?;
    let id = store.generate_identity()?;
    let StoredSigner::Software(key) = store.signer(id)? else {
        panic!()
    };
    store.prepare_publish(&*key, Publication::Rotate)?;
    let receiver = store.owners()[&id].receivers[0].clone();
    let contains_seed = |bytes: &[u8]| bytes.windows(64).any(|w| w == receiver.seed.as_slice());
    let original = read(&path)?;
    assert!(contains_seed(&original));
    let abandon = |bytes: &[u8]| -> Result<PathBuf> {
        let _guard = lock(&path)?;
        let mut tmp = stage(&path)?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        let (_, leftover) = tmp.keep().unwrap();
        Ok(leftover)
    };

    let unrelated = path.join(".tmpOther");
    fs::write(&unrelated, b"unrelated")?;
    let leftover = abandon(&original)?;
    let reopened = ClientStore::open(&path, deployment.clone())?;
    assert!(!leftover.try_exists()?);
    assert_eq!(reopened.owners()[&id].receivers.len(), 1);

    // The first handle remains current across another writer's interrupted save.
    let leftover = abandon(&original[..original.len() - 1])?;
    store.discard_receiver(id, &receiver.key)?;
    assert!(!leftover.try_exists()?);
    assert!(!contains_seed(&read(&path)?));
    assert!(
        ClientStore::open(&path, deployment)?.owners()[&id]
            .receivers
            .is_empty()
    );
    assert_eq!(fs::read(unrelated)?, b"unrelated");
    Ok(())
}
