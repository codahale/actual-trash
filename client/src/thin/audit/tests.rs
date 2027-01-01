use super::*;
use crate::thin::{
    Deployment, Network,
    net::tests::{Origin, binary_response},
};
use actual_trash_keys::{
    DecapsulationKey1024, SigningRequest, State,
    certificate::{Body, CosignResponse},
    directory::Directory,
    tlog::Frontier,
};
use std::sync::LazyLock;
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());
static OWNER: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[3; 32]).unwrap());

fn deployment(url: &str) -> Deployment<'_> {
    Deployment {
        log: (LOG.verifying_key(), "http://log.test"),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec![url],
    }
}

fn signed(request: SigningRequest<'_>) -> Vec<u8> {
    let sig = OWNER.sign(request.message(), request.context()).unwrap();
    request.finish(&sig).unwrap()
}

fn signing_then_encryption() -> Result<(Vec<u8>, Vec<u8>, DecapsulationKey1024)> {
    let vk = OWNER.verifying_key();
    let first = signed(SigningRequest::publish(vk, None, None)?);
    let base = State::Active {
        seq: 0,
        ek: None,
        leaf_hash: leaf_hash(&first),
    };
    let key = DecapsulationKey1024::from_seed(&[7; 64]).unwrap();
    let second = signed(SigningRequest::publish(vk, Some(&base), Some(&key))?);
    Ok((first, second, key))
}

#[test]
fn history_only_checks_the_completed_size_and_pending_position() -> Result<()> {
    let id = Identity::from(OWNER.verifying_key());
    let (_, second, _) = signing_then_encryption()?;
    let event = Event::parse(&second)?.verify()?;
    let mut target = Entry::empty(id);
    assert_eq!(target.leaf.apply(101, &event)?, Effect::HistoryOnly);
    let mut owner = Owner::default();
    owner.audit.size = Some(100);
    owner.audit.entry = Some(Entry::empty(id));
    assert!(Replay::new(&owner, id, &target, 120).is_err());
    owner.pending = 115;
    assert!(Replay::new(&owner, id, &target, 120).is_err());
    owner.pending = 102;
    let mut replay = Replay::new(&owner, id, &target, 120)?;
    assert!(replay.append(&owner, 99, &event).is_err());
    assert!(replay.append(&owner, 102, &event).is_err());
    replay.append(&owner, 101, &event)?;
    assert!(replay.append(&owner, 101, &event).is_err());
    assert_eq!(replay.entry, target);
    assert_eq!(replay.unknown, [(101, leaf_hash(&second))]);
    assert!(!replay.publications[&leaf_hash(&second)]);
    owner.audit.size = Some(120);
    owner.audit.entry = Some(target.clone());
    assert!(Replay::new(&owner, id, &target, 130).is_err());
    owner.pending = 0;
    Replay::new(&owner, id, &target, 130)?;
    target.leaf.head[0] ^= 1;
    assert!(Replay::new(&owner, id, &target, 130).is_err());
    Ok(())
}

fn authorize(store: &mut ClientStore<'_>, id: Identity, hash: Hash) -> Result<()> {
    store.update(|p| {
        let owner = p.owners.get_mut(&id).unwrap();
        owner.publications.entry(hash).or_default().authorized = true;
        Ok(())
    })
}

// Supply a pinned checkpoint and the authenticated owner target as if
// returned by the bucket refresh. Build the wire history from full replay.
fn stage(store: &mut ClientStore<'_>, raw: &[&[u8]]) -> Result<(Entry, String, Vec<u8>)> {
    let id = Identity::from(OWNER.verifying_key());
    let prior = &store.owners()[&id].audit;
    let old = prior.entry.as_ref().map_or(0, |e| e.leaf.modified);
    let mut directory = Directory::default();
    let mut frontier = Frontier::default();
    let mut history = Vec::new();
    let mut key = None;
    for (i, bytes) in raw.iter().enumerate() {
        let event = Event::parse(bytes)?.verify()?;
        frontier.append(leaf_hash(bytes))?;
        let effect = directory.append(&event)?;
        if effect == Effect::Effective {
            key = event.encapsulation_key().cloned().map(Box::new);
        }
        if effect != Effect::RepeatedRevoke && i as u64 >= prior.size.unwrap_or(0) {
            history.extend_from_slice(&(bytes.len() as u32 + 8).to_be_bytes());
            history.extend_from_slice(&(i as u64).to_be_bytes());
            history.extend_from_slice(bytes);
        }
    }
    let leaf = directory.leaf(id)?;
    let path = format!("/audit/{old}/{}", leaf.modified);
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, &directory)?;
    let signature = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 100u64.to_be_bytes().to_vec();
    reply.extend_from_slice(
        &WITNESS
            .sign(&body.timestamped(100), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let pair = (
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&reply)?,
    );
    let cert = store
        .deployment
        .pins()?
        .assemble(&body, &signature, &[pair].into())?;
    store.update(|p| {
        p.pin.highest = Some(frontier.size());
        p.pin.certificate = Some(cert.into());
        p.pin.frontier = Some(frontier);
        p.owners.get_mut(&id).unwrap().pending = leaf.modified;
        Ok(())
    })?;
    Ok((Entry { leaf, key }, path, history))
}

async fn audit_staged(
    store: &mut ClientStore<'_>,
    session: &Session<'_>,
    id: Identity,
    target: Entry,
    clock: &dyn Fn() -> Option<u64>,
    sample: Option<u64>,
) -> Result<AuditReport> {
    let bytes = store.profile.pin.certificate.clone().unwrap();
    let certificate = store.deployment.pins()?.verify(&bytes)?;
    audit(store, session, id, target, &certificate, clock, sample).await
}

#[tokio::test]
async fn audit_uses_history_positions_across_a_repeated_revocation() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let deployment = deployment(&url);
    let network = Network::new(&deployment, &[])?;
    let session = network.directory(&deployment, 0)?;
    let dir = tempfile::tempdir()?;
    let mut store = ClientStore::create(dir.path().join("owner"), deployment)?;
    let vk = OWNER.verifying_key();
    let id = Identity::from(vk);
    store.register_own(id)?;
    let revoke = signed(SigningRequest::revoke(vk));
    let later = signed(SigningRequest::publish(vk, None, None)?);
    let events: [&[u8]; 3] = [&revoke, &revoke, &later];
    // At size two the repeated revocation leaves the history at position one.
    for (size, expected) in [(2, "/audit/0/1"), (3, "/audit/1/3")] {
        let (target, path, wire) = stage(&mut store, &events[..size])?;
        assert_eq!(path, expected);
        origin
            .exchange(
                expected,
                binary_response(wire),
                audit_staged(&mut store, &session, id, target, &|| Some(100), Some(100)),
            )
            .await?;
    }
    let flags = &store.owners()[&id].publications[&leaf_hash(&later)];
    assert!(flags.included && !flags.effective);
    Ok(())
}

#[tokio::test]
async fn effects_occurrences_and_verified_recovery() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let deployment = deployment(&url);
    let network = Network::new(&deployment, &[])?;
    let session = network.directory(&deployment, 0)?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("owner");
    let mut store = ClientStore::create(&file, deployment.clone())?;
    let vk = OWNER.verifying_key();
    let id = Identity::from(vk);
    store.register_own(id)?;
    let (first, second, key) = signing_then_encryption()?;
    let hash = leaf_hash(&first);
    let rotation = leaf_hash(&second);
    let competitor = signed(SigningRequest::publish(vk, None, None)?);
    let conflict = leaf_hash(&competitor);
    // The later rotation appears before its predecessor, then twice after.
    let raw: [&[u8]; 6] = [&second, &first, &competitor, &second, &first, &second];
    authorize(&mut store, id, hash)?;
    let (target, path, wire) = stage(&mut store, &raw)?;
    let report = origin
        .exchange(
            &path,
            binary_response(wire),
            audit_staged(
                &mut store,
                &session,
                id,
                target.clone(),
                &|| Some(401),
                Some(400),
            ),
        )
        .await?;
    assert_eq!(report.status, Status::StaleCheckpoint);
    assert_eq!(
        report.unknown,
        [(0, rotation), (2, conflict), (3, rotation), (5, rotation)]
    );
    assert!(!report.missing_receiver);
    drop(store);
    let mut store = ClientStore::open(&file, deployment)?;
    let owner = &store.owners()[&id];
    assert!(owner.recovery && owner.restricted());
    assert_eq!(owner.pending, 0);
    assert_eq!(owner.unresolved.len(), 4);
    assert!(owner.publications[&hash].effective);
    assert!(owner.publications[&rotation].effective);
    assert!(owner.publications[&conflict].included);
    assert!(!owner.publications[&conflict].effective);
    authorize(&mut store, id, rotation)?;
    // An unchanged head needs no network request. An unverified commit
    // cannot resolve even restored authorizations.
    let report = audit_staged(
        &mut store,
        &session,
        id,
        target.clone(),
        &|| None,
        Some(401),
    )
    .await?;
    assert_eq!(report.status, Status::ClockError);
    assert!(report.missing_receiver);
    assert_eq!(store.owners()[&id].unresolved.len(), 4);
    let report = audit_staged(
        &mut store,
        &session,
        id,
        target.clone(),
        &|| Some(103),
        Some(100),
    )
    .await?;
    assert_eq!(report.status, Status::Verified);
    assert_eq!(store.owners()[&id].unresolved, [(2, conflict)].into());
    assert!(store.owners()[&id].recovery);
    authorize(&mut store, id, conflict)?;
    store.import_receiver(id, &key)?;
    let report = audit_staged(&mut store, &session, id, target, &|| Some(105), Some(104)).await?;
    assert!(!report.missing_receiver);
    assert!(!store.owners()[&id].restricted());
    Ok(())
}

#[tokio::test]
async fn partial_or_substituted_history_cannot_advance_audit() -> Result<()> {
    let mut origin = Origin::new().await;
    let url = origin.url.clone();
    let deployment = deployment(&url);
    let network = Network::new(&deployment, &[])?;
    let session = network.directory(&deployment, 0)?;
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("owner");
    let mut store = ClientStore::create(&file, deployment.clone())?;
    let vk = OWNER.verifying_key();
    let id = Identity::from(vk);
    store.register_own(id)?;
    let (first, second, _) = signing_then_encryption()?;
    let revoke = signed(SigningRequest::revoke(vk));
    let later = signed(SigningRequest::publish(vk, None, None)?);
    let (initial, path, wire) = stage(&mut store, &[&first, &second])?;
    assert_eq!(wire.len(), 16_178);
    origin
        .exchange(
            &path,
            binary_response(wire),
            audit_staged(
                &mut store,
                &session,
                id,
                initial.clone(),
                &|| Some(100),
                Some(100),
            ),
        )
        .await?;
    let old = store.owners()[&id].audit.clone();
    let (target, path, wire) = stage(&mut store, &[&first, &second, &revoke, &later])?;
    assert!(Replay::new(&store.owners()[&id], id, &initial, 4).is_err());
    let first_record = revoke.len() + 12;
    assert_eq!(first_record, 7_232);
    let mut misframed = wire[..first_record].to_vec();
    misframed[..4].copy_from_slice(&(8 + Event::MAX_SIZE as u32).to_be_bytes());
    let alter = |index, value| {
        let mut out = wire.clone();
        out[index] = value;
        out
    };
    for bad in [
        misframed,
        Vec::new(),
        alter(0, 1),
        alter(11, 1),
        alter(11, 4),
        wire[..first_record].to_vec(),
        wire[..wire.len() - 1].to_vec(),
        [wire.as_slice(), &[0]].concat(),
        [
            wire[..first_record].to_vec(),
            alter(11, 3)[..first_record].to_vec(),
        ]
        .concat(),
    ] {
        assert!(
            origin
                .exchange(
                    &path,
                    binary_response(bad),
                    audit_staged(
                        &mut store,
                        &session,
                        id,
                        target.clone(),
                        &|| Some(101),
                        Some(101)
                    )
                )
                .await
                .is_err()
        );
        let owner = &store.owners()[&id];
        assert_eq!(store.revocation(id), Some(revoke.as_slice()));
        assert_eq!(owner.audit, old);
        assert_eq!(owner.pending, 4);
        assert!(!owner.publications.contains_key(&leaf_hash(&later)));
    }
    // An unrelated tracked contact's revocation is still binding when
    // it appears in the wrong history and the owner audit fails.
    let other = SigningKey87::from_seed(&[4; 32]).unwrap();
    let contact = Identity::from(other.verifying_key());
    store.pin_contact("other", contact)?;
    let request = SigningRequest::revoke(other.verifying_key());
    let signature = other.sign(request.message(), request.context()).unwrap();
    let unrelated = request.finish(&signature)?;
    let mut wrong = wire.clone();
    wrong[12..first_record].copy_from_slice(&unrelated);
    assert!(
        origin
            .exchange(
                &path,
                binary_response(wrong),
                audit_staged(
                    &mut store,
                    &session,
                    id,
                    target.clone(),
                    &|| Some(101),
                    Some(101)
                )
            )
            .await
            .is_err()
    );
    drop(store);
    let mut store = ClientStore::open(&file, deployment)?;
    assert_eq!(store.revocation(id), Some(revoke.as_slice()));
    assert_eq!(store.revocation(contact), Some(unrelated.as_slice()));
    assert_eq!(store.owners()[&id].pending, 4);
    let report = origin
        .exchange(
            &path,
            binary_response(wire),
            audit_staged(&mut store, &session, id, target, &|| Some(102), Some(100)),
        )
        .await?;
    assert_eq!(report.unknown, [(3, leaf_hash(&later))]);
    let owner = &store.owners()[&id];
    assert_eq!(owner.unresolved.len(), 3);
    assert!(owner.publications[&leaf_hash(&first)].effective);
    assert!(!owner.publications[&leaf_hash(&later)].effective);
    assert_eq!(owner.pending, 0);
    Ok(())
}
