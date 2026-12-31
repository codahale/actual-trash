use super::*;
use crate::thin::{Deployment, Publication, StoredSigner, net::tests::deployment};
use actual_trash_keys::{
    certificate::{Body, CosignResponse},
    directory::{Directory, Prefix, verify_group},
    tlog::{Frontier, leaf_hash},
};
use std::{cell::Cell, path::Path, process::Command};
use verified_garbage::mldsa87::SigningKey87;

thread_local! { pub(super) static CRASH:Cell<bool>=const {Cell::new(false)}; }

fn config() -> Deployment<'static> {
    deployment("https://log.test", "https://directory.test")
}

fn opening(
    store: &mut ClientStore<'_>,
    id: Identity,
    key: &SigningKey87,
) -> Result<(Openings, Leaf, Vec<u8>)> {
    let raw = store.prepare_publish(key, Publication::SigningOnly)?;
    let mut tree = Directory::default();
    tree.append(&Event::parse(&raw)?.verify()?)?;
    let mut frontier = Frontier::default();
    frontier.append(leaf_hash(&raw))?;
    let log = SigningKey87::from_seed(&[1; 32]).unwrap();
    let witness = SigningKey87::from_seed(&[2; 32]).unwrap();
    let body = Body::from_replay(Identity::from(log.verifying_key()), &frontier, &tree)?;
    let sig = log.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 1u64.to_be_bytes().to_vec();
    reply.extend(
        witness
            .sign(&body.timestamped(1), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let cert = config().pins()?.assemble(
        &body,
        &sig,
        &[(
            Identity::from(witness.verifying_key()),
            CosignResponse::parse(&reply)?,
        )]
        .into(),
    )?;
    store.restore_pin(&cert, Some(frontier))?;
    let group = Prefix::new(id, 0)?;
    let bucket = verify_group(
        1,
        tree.root(),
        tree.population(),
        group,
        &tree.group_proof(group)?,
    )?
    .pop()
    .unwrap();
    let openings = bucket.openings();
    let (leaf, proof) = tree.next_opening(&mut openings.clone())?.unwrap();
    Ok((openings, leaf, proof))
}

fn interrupt(path: &Path, owner: bool) -> Result<()> {
    let mut store = ClientStore::open(path, config())?;
    let id = store.contacts()["me"];
    let StoredSigner::Software(key) = store.signer(id)? else {
        panic!()
    };
    CRASH.set(true);
    if owner {
        let (mut openings, leaf, proof) = opening(&mut store, id, &key)?;
        store.open_leaf(&mut openings, &leaf, &proof)?;
    } else {
        let revoke = store.revoke_certificate(&*key)?;
        store.verify_event(Event::parse(revoke.as_bytes())?)?;
    }
    panic!("verification was not interrupted")
}

#[test]
fn crash_immediately_after_verification() -> Result<()> {
    const CHILD: &str = "ACTUAL_TRASH_INTERRUPT_PROTECTION";
    if let Some(path) = std::env::var_os(CHILD) {
        return interrupt(
            Path::new(&path),
            std::env::var_os("INTERRUPT_OWNER").is_some(),
        );
    }
    for owner in [true, false] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("store");
        let mut stale = ClientStore::create(&path, config())?;
        let id = stale.generate_identity()?;
        stale.pin_contact("me", id)?;
        let mut child = Command::new(std::env::current_exe()?);
        child.env(CHILD, &path).args([
            "--exact",
            "thin::protection::tests::crash_immediately_after_verification",
        ]);
        if owner {
            child.env("INTERRUPT_OWNER", "1");
        }
        assert_eq!(child.status()?.code(), Some(73));
        assert!(matches!(stale.check(), Err(Error::Stale)));
        for _ in 0..2 {
            let mut restored = ClientStore::open(&path, config())?;
            let own = &restored.owners()[&id];
            assert_eq!(own.pending, u64::from(owner));
            assert!(own.audit.size.is_none());
            assert!(own.audit.freshness.observed.is_none());
            assert!(
                own.publications
                    .values()
                    .all(|f| !f.included && !f.effective)
            );
            assert!(restored.contact(id).unwrap().size.is_none());
            assert_eq!(restored.revocation(id).is_some(), !owner);
            let key = restored.signer(id)?;
            assert!(matches!(
                restored.prepare_publish(key.software().unwrap(), Publication::Rotate),
                Err(Error::Restricted | Error::Revoked)
            ));
        }
    }
    Ok(())
}

#[test]
fn invalid_evidence_installs_no_protection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, config())?;
    let id = store.generate_identity()?;
    let StoredSigner::Software(key) = store.signer(id)? else {
        panic!()
    };
    let (mut openings, mut leaf, proof) = opening(&mut store, id, &key)?;
    leaf.head[0] ^= 1;
    assert!(store.open_leaf(&mut openings, &leaf, &proof).is_err());
    let mut bad = store.revoke_certificate(&*key)?.as_bytes().to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert!(store.verify_event(Event::parse(&bad)?).is_err());
    let restored = ClientStore::open(&path, config())?;
    assert!(!restored.owners()[&id].restricted());
    assert!(restored.revocation(id).is_none());
    Ok(())
}

#[test]
fn torn_pin_and_frontier_preserve_pending_owner_and_authorizations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, config())?;
    let id = store.generate_identity()?;
    let StoredSigner::Software(key) = store.signer(id)? else {
        panic!()
    };
    let (mut openings, leaf, proof) = opening(&mut store, id, &key)?;
    store.open_leaf(&mut openings, &leaf, &proof)?;
    let cert = store.checkpoint().unwrap().to_vec();
    let profile = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("profile"))?;
    let len = profile.metadata()?.len();
    profile.set_len(len - 1)?;
    let mut restored = ClientStore::open(&path, config())?;
    assert_eq!(restored.checkpoint(), Some(cert.as_slice()));
    assert!(restored.profile.pin.frontier.is_none());
    assert!(matches!(
        restored.authorize_pin_reset(),
        Err(Error::Configuration)
    ));
    profile.set_len(len - 65)?;
    let mut lost = ClientStore::open(&path, config())?;
    assert!(lost.checkpoint().is_none());
    lost.authorize_pin_reset()?;
    let mut recovering = ClientStore::open(&path, config())?;
    assert!(recovering.profile.pin.reset);
    assert_eq!(recovering.profile.pin.highest, Some(1));
    assert_eq!(recovering.owners()[&id].pending, 1);
    assert_eq!(
        recovering.owners()[&id].publications,
        store.owners()[&id].publications
    );
    recovering.restore_pin(&cert, None)?;
    assert!(matches!(
        recovering.prepare_publish(&*key, Publication::Rotate),
        Err(Error::Restricted)
    ));
    Ok(())
}
