use super::*;
use crate::{
    Messages, Mode,
    thin::{
        Deployment, Network, Publication, Selection, Status, StoredSigner,
        net::tests::{MAP, Origin, binary_response, deployment, sign_checkpoint, split_checkpoint},
        storage::fault::{self, Point},
    },
};
use actual_trash_keys::{
    directory::{Directory, Prefix, verify_group},
    tlog::{Frontier, leaf_hash},
};
use std::{cell::Cell, path::Path, process::Command, time::Duration};
use verified_garbage::mldsa87::SigningKey87;

thread_local! { pub(super) static CRASH:Cell<bool>=const {Cell::new(false)}; }

fn config() -> Deployment<'static> {
    deployment("https://log.test", "https://directory.test")
}

fn certificate(tree: &Directory, frontier: &Frontier) -> Result<Vec<u8>> {
    sign_checkpoint(&Body::from_replay(
        Identity::from(config().log.0),
        frontier,
        tree,
    )?)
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
    let cert = certificate(&tree, &frontier)?;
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
fn recover_all_group_positions_after_crash_and_pin_loss() -> Result<()> {
    const CHILD: &str = "ACTUAL_TRASH_INTERRUPT_GROUP";
    let ids = [0x80, 0xa0].map(|byte| Identity::from_bytes([byte; 64]));
    let group = Prefix::new(ids[0], 2)?;
    let proof = MAP.bytes_vec("owners_group");
    if let Some(path) = std::env::var_os(CHILD) {
        let mut store = ClientStore::open(Path::new(&path), config())?;
        let cert = config().pins()?.verify(store.checkpoint().unwrap())?;
        let body = cert.body().clone();
        CRASH.set(true);
        store.open_group(&body, group, &proof)?;
        panic!("group verification was not interrupted");
    }

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, config())?;
    for id in ids {
        store.register_own(id)?;
    }
    let (cert, frontier) = split_checkpoint("owners_root", 7)?;
    store.restore_pin(&cert, Some(frontier))?;
    let body = config().pins()?.verify(&cert)?.body().clone();
    // A delayed group check must use each owner's current audit and
    // preserve a higher position observed in the meantime.
    let mut newer = store.profile.clone();
    newer.owners.get_mut(&ids[0]).unwrap().audit.size = Some(2);
    newer.owners.get_mut(&ids[1]).unwrap().pending = 4;
    let evidence = Evidence::Group(Box::new((body.clone(), group, proof.clone())));
    assert!(evidence.apply(&mut newer));
    assert_eq!(newer.owners[&ids[0]].pending, 0);
    assert_eq!(newer.owners[&ids[1]].pending, 4);
    // Both terminals parse before the final proof byte. Neither may
    // trigger a position check if the complete group fails to verify.
    let mut damaged = proof;
    *damaged.last_mut().unwrap() ^= 1;
    assert!(matches!(
        store.open_group(&body, group, &damaged),
        Err(Error::InvalidProof)
    ));
    for id in ids {
        assert_eq!(store.owners()[&id].pending, 0);
    }
    let child = Command::new(std::env::current_exe()?)
        .env(CHILD, &path)
        .args([
            "--exact",
            "thin::protection::tests::recover_all_group_positions_after_crash_and_pin_loss",
        ])
        .status()?;
    assert_eq!(child.code(), Some(73));
    assert!(matches!(store.check(), Err(Error::Stale)));

    // Tear the separately stored certificate and frontier. Recovery
    // must need only the durable intent and the existing owner state.
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("profile"))?;
    file.set_len(file.metadata()?.len() - (cert.len() + 3 * 64) as u64)?;
    drop(file);
    fault::arm(Point::BeforePersist, 0);
    assert!(matches!(
        ClientStore::open(&path, config()),
        Err(Error::Io(_))
    ));
    fault::arm(Point::AfterPersist, 0);
    assert!(matches!(
        ClientStore::open(&path, config()),
        Err(Error::CommitUnknown(_))
    ));
    for _ in 0..2 {
        let recovered = ClientStore::open(&path, config())?;
        assert!(recovered.checkpoint().is_none());
        for (id, position) in ids.into_iter().zip([2, 3]) {
            let owner = &recovered.owners()[&id];
            assert_eq!(owner.pending, position);
            assert_eq!(owner.audit, store.owners()[&id].audit);
        }
    }
    Ok(())
}

#[test]
fn invalid_evidence_installs_no_protection() -> Result<()> {
    for tag in [2, 3] {
        assert!(matches!(
            Evidence::decode(&[tag, 0xaa, 0x55]),
            Err(Error::Corrupt)
        ));
    }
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
    drop(profile); // Windows needs the handle closed before reset replaces the profile.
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

fn assert_stale(store: &mut ClientStore<'_>, key: &SigningKey87, raw: &[u8]) {
    let id = Identity::from(key.verifying_key());
    let messages = Messages::new(store, Mode::Interactive, || Some(2), 30);
    assert!(matches!(
        messages.sign(key, std::io::empty()),
        Err(crate::Error::Policy(Error::Stale))
    ));
    assert!(matches!(
        store.prepare_publish(key, Publication::SigningOnly),
        Err(Error::Stale)
    ));
    assert!(matches!(store.retry(id, leaf_hash(raw)), Err(Error::Stale)));
}

// Start at a completed audit and contact observation so the checks below
// catch a reset of earlier coverage as well as a premature advancement.
async fn observe_genesis(
    origin: &mut Origin,
    network: &Network,
    store: &mut ClientStore<'_>,
    id: Identity,
) -> Result<()> {
    let tree = Directory::default();
    let cert = certificate(&tree, &Frontier::default())?;
    let proof = tree.group_proof(Prefix::new(id, 0)?)?;
    let route = format!("/proof/{}/-", Identity::from(tree.root().digest));
    let (result, ()) = tokio::join!(
        store.refresh(network, 0, Selection::All, || Some(1), |_| {}),
        async {
            origin.respond("/checkpoint", binary_response(cert)).await;
            origin.respond(&route, binary_response(proof)).await;
        }
    );
    let report = result?;
    assert_eq!(report.contacts[&id], Status::Verified);
    assert_eq!(report.audits[0].status, Status::Verified);
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Write {
    Pin,
    Intent,
    Protection,
}

async fn interrupt_write(write: Write, point: Point, revoke: bool) -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let cfg = deployment("http://log.test", &url);
    let network = Network::new(&cfg, &[])?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("store");
    let mut store = ClientStore::create(&path, cfg.clone())?;
    let id = store.generate_identity()?;
    store.pin_contact("me", id)?;
    observe_genesis(&mut origin, &network, &mut store, id).await?;
    let signer = store.signer(id)?;
    let key = signer.software()?;
    let raw = store.prepare_publish(key, Publication::SigningOnly)?;
    let hash = leaf_hash(&raw);
    assert_eq!(store.retry(id, hash)?, raw);
    let before = store.profile.clone();
    let mut older = ClientStore::open(&path, cfg.clone())?;

    // Either a standalone Revoke or the authenticated owner opening for
    // this pending Publish must be the first decisive check after pinning.
    let event = if revoke {
        store.revoke_certificate(key)?.as_bytes().to_vec()
    } else {
        raw.clone()
    };
    let mut tree = Directory::default();
    tree.append(&Event::parse(&event)?.verify()?)?;
    let mut frontier = Frontier::default();
    let root = leaf_hash(&event);
    frontier.append(root)?;
    let cert = certificate(&tree, &frontier)?;
    let digest = Identity::from(tree.root().digest);
    let proof = tree.group_proof(Prefix::new(id, 0)?)?;
    let mut opening = event.clone();
    opening.extend(0u64.to_be_bytes());
    if revoke {
        opening.extend(1u64.to_be_bytes());
    }
    opening.extend(tree.leaf(id)?.head);
    opening.extend([0, 0]); // singleton at the root

    let serve = async {
        origin
            .respond("/checkpoint", binary_response(cert.clone()))
            .await;
        origin
            .respond("/extension/0/1", binary_response(root.to_vec()))
            .await;
        if write != Write::Pin {
            origin
                .respond(&format!("/proof/{digest}/-"), binary_response(proof))
                .await;
            origin
                .respond(&format!("/bucket/-/{digest}/1"), binary_response(opening))
                .await;
        }
    };
    let samples = Cell::new(0);
    let clock = || {
        samples.set(samples.get() + 1);
        Some(2)
    };
    fault::arm(
        point,
        match write {
            Write::Pin => 0,
            Write::Intent => 1,
            Write::Protection => 2,
        },
    );
    let (result, ()) = tokio::join!(
        store.refresh(&network, 0, Selection::All, clock, |_| {}),
        serve
    );
    drop(origin);
    let replaced = point == Point::AfterPersist;
    match result {
        Err(Error::Io(_)) => assert!(!replaced),
        Err(Error::CommitUnknown(_)) => assert!(replaced),
        other => panic!("unexpected refresh result {other:?}"),
    }
    assert_eq!(samples.get(), usize::from(write != Write::Pin));
    let pinned = replaced || write != Write::Pin;
    let protected = write == Write::Protection || write == Write::Intent && replaced;
    if pinned {
        assert_stale(&mut older, key, &raw);
    }
    if replaced || write == Write::Protection {
        assert_stale(&mut store, key, &raw);
    }

    // Interrupt recovery too. An outstanding intent must not yield a
    // usable handle if the recovery write itself fails.
    if (write == Write::Intent && replaced) || (write == Write::Protection && !replaced) {
        fault::arm(point, 0);
        assert!(matches!(
            ClientStore::open(&path, cfg.clone()),
            Err(Error::Io(_) | Error::CommitUnknown(_))
        ));
    }
    for _ in 0..2 {
        let mut recovered = ClientStore::open(&path, cfg.clone())?;
        let pin = &recovered.profile.pin;
        assert_eq!(pin.highest, Some(u64::from(pinned)));
        if pinned {
            assert_eq!(recovered.checkpoint(), Some(cert.as_slice()));
            assert_eq!(pin.frontier.as_ref(), Some(&frontier));
        } else {
            assert_eq!(pin.certificate, before.pin.certificate);
            assert_eq!(pin.frontier, before.pin.frontier);
        }
        let own = &recovered.owners()[&id];
        let old = &before.owners[&id];
        assert_eq!(recovered.profile.contacts, before.contacts);
        assert_eq!(own.audit, old.audit);
        assert_eq!(own.checkpoint, old.checkpoint);
        assert_eq!(own.publications, old.publications);
        assert_eq!(own.unresolved, old.unresolved);
        assert_eq!(own.recovery, old.recovery);
        assert_eq!(own.pending, u64::from(protected && !revoke));
        assert_eq!(
            recovered.revocation(id),
            (protected && revoke).then_some(event.as_slice())
        );
        let messages = Messages::new(&recovered, Mode::Interactive, || Some(2), 30);
        if protected {
            assert!(matches!(
                messages.sign(key, std::io::empty()),
                Err(crate::Error::Policy(Error::Restricted | Error::Revoked))
            ));
            assert!(matches!(
                recovered.prepare_publish(key, Publication::SigningOnly),
                Err(Error::Restricted | Error::Revoked)
            ));
            assert!(matches!(
                recovered.retry(id, hash),
                Err(Error::Restricted | Error::Revoked)
            ));
        } else {
            assert!(messages.sign(key, std::io::empty()).is_ok());
            assert_eq!(recovered.retry(id, hash)?, raw);
        }
    }
    Ok(())
}

#[tokio::test]
async fn pin_and_protection_writes_recover_at_both_sides_of_replacement() -> Result<()> {
    for point in [Point::BeforePersist, Point::AfterPersist] {
        for (write, revoke) in [
            (Write::Pin, false),
            (Write::Intent, false),
            (Write::Protection, false),
            (Write::Intent, true),
            (Write::Protection, true),
        ] {
            tokio::time::timeout(
                Duration::from_secs(10),
                interrupt_write(write, point, revoke),
            )
            .await
            .unwrap()?;
        }
    }
    Ok(())
}
