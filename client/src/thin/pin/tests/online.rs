use super::*;
use crate::thin::{
    Network,
    net::tests::{Origin, binary_response},
};
use std::time::Duration;
use tokio::time::timeout;

fn proof(start: u64, end: u64) -> Vec<u8> {
    cover(start, end)
        .unwrap()
        .flat_map(|(at, h)| replay(at, at + (1 << h)).root())
        .collect()
}

async fn fetch(
    origin: &mut Origin,
    store: &mut ClientStore<'_>,
    checkpoint: &[u8],
    extensions: &[(&str, Vec<u8>)],
) -> Result<Body> {
    let network = Network::new(&store.deployment, &[])?;
    let session = network.directory(&store.deployment, 0)?;
    timeout(Duration::from_secs(10), async {
        let mut bytes = Default::default();
        let (result, ()) = tokio::join!(pin(store, &session, &mut bytes), async {
            origin
                .respond("/checkpoint", binary_response(checkpoint.to_vec()))
                .await;
            for (path, bytes) in extensions {
                origin.respond(path, binary_response(bytes.clone())).await;
            }
        });
        result.map(|certificate| certificate.body().clone())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn bootstrap_renew_and_extend_directly_across_skipped_checkpoints() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, deployment(&url))?;
    let id = Identity::from([7; 64]);
    store.pin_contact("friend", id)?;
    let old = signed(100, [1; 4]);
    let mut wrong = proof(0, 100);
    wrong[0] ^= 1;
    assert!(
        fetch(
            &mut origin,
            &mut store,
            &old,
            &[("/extension/0/100", wrong)]
        )
        .await
        .is_err()
    );
    let mut store = ClientStore::open(&path, deployment(&url))?;
    assert!(store.profile.pin.highest.is_none());
    fetch(
        &mut origin,
        &mut store,
        &old,
        &[("/extension/0/100", proof(0, 100))],
    )
    .await?;
    let mut store = ClientStore::open(&path, deployment(&url))?;
    assert_eq!(store.checkpoint(), Some(old.as_slice()));
    assert_eq!(store.profile.pin.frontier, Some(replay(0, 100)));
    assert_eq!(store.contact(id).unwrap().freshness, Freshness::default());
    let renewal = signed(100, [2000; 4]);
    fetch(&mut origin, &mut store, &renewal, &[]).await?;
    assert_eq!(store.checkpoint(), Some(renewal.as_slice()));
    let mut stale = ClientStore::open(&path, deployment(&url))?;
    let new = signed(140, [1; 4]);
    fetch(
        &mut origin,
        &mut store,
        &new,
        &[("/extension/100/140", proof(100, 140))],
    )
    .await?;
    let smaller = signed(120, [2200; 4]);
    assert!(matches!(
        fetch(
            &mut origin,
            &mut stale,
            &smaller,
            &[("/extension/100/120", proof(100, 120))]
        )
        .await,
        Err(Error::Stale)
    ));
    let mut store = ClientStore::open(&path, deployment(&url))?;
    assert!(fetch(&mut origin, &mut store, &smaller, &[]).await.is_err());
    assert_eq!(store.checkpoint(), Some(new.as_slice()));
    assert_eq!(store.profile.pin.frontier, Some(replay(0, 140)));
    assert_eq!(store.contact(id).unwrap().freshness, Freshness::default());
    Ok(())
}

#[tokio::test]
async fn rebuild_missing_frontier_through_retained_checkpoint() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, deployment(&url))?;
    let old = signed(100, [1; 4]);
    store.restore_pin(&old, None)?;
    let new = signed(150, [1; 4]);
    let mut wrong = proof(0, 100);
    wrong[0] ^= 1;
    assert!(
        fetch(
            &mut origin,
            &mut store,
            &new,
            &[("/extension/0/100", wrong)]
        )
        .await
        .is_err()
    );
    let mut store = ClientStore::open(&path, deployment(&url))?;
    assert_eq!(store.checkpoint(), Some(old.as_slice()));
    assert!(store.profile.pin.frontier.is_none());
    fetch(
        &mut origin,
        &mut store,
        &new,
        &[
            ("/extension/0/100", proof(0, 100)),
            ("/extension/100/150", proof(100, 150)),
        ],
    )
    .await?;
    let store = ClientStore::open(&path, deployment(&url))?;
    assert_eq!(store.checkpoint(), Some(new.as_slice()));
    assert_eq!(store.profile.pin.frontier, Some(replay(0, 150)));
    Ok(())
}

#[tokio::test]
async fn reset_requires_highest_surviving_owner_and_detects_changed_pending_position() -> Result<()>
{
    check_reset(false).await?;
    check_reset(true).await
}

async fn check_reset(recover_owner: bool) -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, deployment(&url))?;
    let owner = store.generate_identity()?;
    let older = store.generate_identity()?;
    store.update(|profile| {
        profile.pin.highest = Some(150);
        for (id, n) in [(older, 80), (owner, 100)] {
            let record = profile.owners.get_mut(&id).unwrap();
            record.audit.size = Some(n);
            record.audit.entry = Some(Entry::empty(id));
            record.audit.freshness.status = Some(Status::StaleCheckpoint);
            record.checkpoint = Some(signed(n, [1; 4]).into());
        }
        profile.owners.get_mut(&owner).unwrap().pending = 120;
        Ok(())
    })?;
    assert!(matches!(
        store.profile.pinned_body(&store.deployment.pins()?),
        Err(Error::PinLost)
    ));
    store.authorize_pin_reset()?;
    if recover_owner {
        store.begin_recovery(owner)?;
    }
    let mut store = ClientStore::open(&path, deployment(&url))?;
    if recover_owner {
        assert_eq!(
            store.owners()[&owner].audit,
            crate::thin::Coverage::default()
        );
        assert_eq!(
            store
                .profile
                .pinned_body(&store.deployment.pins()?)?
                .tree_size(),
            100
        );
    }
    assert!(
        fetch(&mut origin, &mut store, &signed(149, [2; 4]), &[])
            .await
            .is_err()
    );
    let new = signed(150, [1; 4]);
    let mut extensions = [
        ("/extension/0/100", proof(0, 100)),
        ("/extension/100/150", proof(100, 150)),
    ];
    extensions[1].1[0] ^= 1;
    assert!(
        fetch(&mut origin, &mut store, &new, &extensions)
            .await
            .is_err()
    );
    extensions[1].1[0] ^= 1;
    let mut winner = ClientStore::open(&path, deployment(&url))?;
    assert!(winner.profile.pin.reset);
    assert!(winner.checkpoint().is_none());
    winner.update(|profile| {
        profile.owners.get_mut(&owner).unwrap().pending = 140;
        Ok(())
    })?;
    assert!(matches!(
        fetch(&mut origin, &mut store, &new, &extensions).await,
        Err(Error::Stale)
    ));
    fetch(&mut origin, &mut winner, &new, &extensions).await?;
    let restored = ClientStore::open(&path, deployment(&url))?;
    assert!(!restored.profile.pin.reset);
    assert_eq!(restored.checkpoint(), Some(new.as_slice()));
    assert_eq!(restored.profile.pin.frontier, Some(replay(0, 150)));
    assert_eq!(restored.owners()[&owner].pending, 140);
    assert_eq!(
        restored.owners()[&owner].audit.size,
        (!recover_owner).then_some(100)
    );
    assert_eq!(restored.owners()[&older].audit.size, Some(80));
    Ok(())
}

#[tokio::test]
async fn concurrent_observation_restarts_the_bucket_clock() -> Result<()> {
    use crate::thin::{Selection, Status};
    use actual_trash_keys::directory::{Directory, Prefix};
    use std::cell::Cell;
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let cfg = deployment(&url);
    let network = Network::new(&cfg, &[])?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("client");
    let mut store = ClientStore::create(&path, cfg.clone())?;
    let id = Identity::from([9; 64]);
    store.pin_contact("contact", id)?;
    let tree = Directory::default();
    let group = tree.group_proof(Prefix::new(id, 0)?)?;
    let route = format!("/proof/{}/-", Identity::from(tree.root().digest));
    let steps = Cell::new(0);
    let sample = || {
        let step = steps.get();
        steps.set(step + 1);
        if step == 0 {
            let mut other = ClientStore::open(&path, cfg.clone()).unwrap();
            other
                .update(|p| {
                    let contact = p.contacts.get_mut(&id).unwrap();
                    contact.size = Some(0);
                    contact.entry = Some(Entry::empty(id));
                    contact.freshness = Freshness {
                        observed: Some(860),
                        local: Some(950),
                        status: Some(Status::Verified),
                    };
                    Ok(())
                })
                .unwrap();
        }
        Some([900, 980, 990][step])
    };
    let serve = async {
        origin
            .respond("/checkpoint", binary_response(signed(0, [860; 4])))
            .await;
        origin.respond(&route, binary_response(group.clone())).await;
        origin
            .respond("/checkpoint", binary_response(signed(0, [970; 4])))
            .await;
        origin.respond(&route, binary_response(group)).await;
        Ok::<(), Error>(())
    };
    let (result, served) = timeout(Duration::from_secs(10), async {
        tokio::join!(
            store.refresh(&network, 0, Selection::Contacts, sample, |_| {}),
            serve
        )
    })
    .await
    .unwrap();
    served?;
    assert_eq!(result?.contacts[&id], Status::Verified);
    assert_eq!(steps.get(), 3);
    let record = store.contact(id).unwrap();
    assert_eq!(record.freshness.local, Some(990));
    assert_eq!(record.freshness.observed, Some(970));
    Ok(())
}
