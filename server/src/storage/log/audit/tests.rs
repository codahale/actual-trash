use super::*;
use actual_trash_keys::{
    Identity, SigningRequest,
    certificate::{Body, CosignResponse},
};
use std::sync::LazyLock;
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[7; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[8; 32]).unwrap());

fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), [WITNESS.verifying_key()], 1, 0).unwrap()
}

fn signed(seed: u8, revoke: bool) -> Vec<u8> {
    let key = SigningKey87::from_seed(&[seed; 32]).unwrap();
    let req = if revoke {
        SigningRequest::revoke(key.verifying_key())
    } else {
        SigningRequest::publish(key.verifying_key(), None, None).unwrap()
    };
    let sig = key.sign(req.message(), req.context()).unwrap();
    req.finish(&sig).unwrap()
}

fn certificate(body: &Body) -> Vec<u8> {
    let signature = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 0u64.to_be_bytes().to_vec();
    reply.extend_from_slice(
        &WITNESS
            .sign(&body.timestamped(0), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let pair = (
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&reply).unwrap(),
    );
    pins().assemble(body, &signature, &[pair].into()).unwrap()
}

fn database() -> Result<(Database, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    let db = Database::create(dir.path().join("source"))?;
    let tx = db.begin_write()?;
    map::init(&tx)?;
    events::init(&tx)?;
    tx.commit()?;
    Ok((db, dir))
}

#[test]
fn historical_certificate_and_unpublished_suffix() -> Result<()> {
    let (db, _dir) = database()?;
    let mut state = State::genesis(&pins());
    let mut admitted = Frontier::default();
    let genesis = certificate(&state.body);
    let mut archived = Vec::new();
    replay(&db.begin_read()?, &pins(), &admitted, None, None)?;
    assert!(replay(&db.begin_read()?, &pins(), &admitted, None, Some(&genesis)).is_err());
    // Replay must not depend on these exact publication boundaries.
    for raw in [
        vec![signed(1, true)],
        vec![signed(1, true), signed(2, false)],
        vec![signed(1, false), signed(3, false)],
    ] {
        let tx = db.begin_write()?;
        for bytes in &raw {
            events::append(&tx, &mut admitted, bytes)?;
        }
        let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
        state = reduce(&db.begin_read()?, &tx, &state, admitted.clone(), batch)?;
        if admitted.size() == 1 {
            archived = certificate(&state.body);
        }
        tx.commit()?;
    }
    let tx = db.begin_write()?;
    map::prune(&tx, 3)?;
    events::append(&tx, &mut admitted, &signed(4, false))?;
    tx.commit()?;
    let read = db.begin_read()?;
    for known in [&genesis, &archived, &certificate(&state.body)] {
        replay(&read, &pins(), &admitted, Some(&state), Some(known))?;
    }
    let mut different = pins().verify(&archived)?.body().encode();
    different[72] ^= 1;
    let fork = certificate(&Body::parse(&different)?);
    assert!(
        matches!(replay(&read, &pins(), &admitted, Some(&state), Some(&fork)), Err(Error::Audit(s)) if s.contains("retained"))
    );
    archived.pop();
    assert!(replay(&read, &pins(), &admitted, Some(&state), Some(&archived)).is_err());
    let tx = db.begin_write()?;
    let mut invalid = signed(5, false);
    *invalid.last_mut().unwrap() ^= 1;
    events::append(&tx, &mut admitted, &invalid)?;
    tx.commit()?;
    assert!(
        matches!(replay(&db.begin_read()?, &pins(), &admitted, Some(&state), None), Err(Error::Audit(s)) if s.contains("event 6"))
    );
    Ok(())
}

#[test]
fn detect_inconsistent_derived_indexes() -> Result<()> {
    let (db, _dir) = database()?;
    let mut admitted = Frontier::default();
    let raw = [signed(1, true), signed(2, false)];
    let tx = db.begin_write()?;
    for bytes in &raw {
        events::append(&tx, &mut admitted, bytes)?;
    }
    let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
    let state = reduce(
        &db.begin_read()?,
        &tx,
        &State::genesis(&pins()),
        admitted.clone(),
        batch,
    )?;
    tx.commit()?;
    let audit = || replay(&db.begin_read()?, &pins(), &admitted, Some(&state), None);
    audit()?;

    let tx = db.begin_write()?;
    tx.open_table(events::OWNERS)?.insert(1, &[1; 64])?;
    tx.commit()?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("owner history")));
    let tx = db.begin_write()?;
    let id = Event::parse(&raw[1]).unwrap().identity();
    tx.open_table(events::OWNERS)?.insert(1, id.as_bytes())?;
    let rank = tx.open_table(map::RANKS)?.remove(2)?.unwrap().value();
    tx.commit()?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("paths")));
    let tx = db.begin_write()?;
    tx.open_table(map::RANKS)?.insert(2, rank)?;
    tx.open_table(events::SUBTREES)?.insert((1, 1), &[0; 64])?;
    tx.commit()?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("subtree")));
    let tx = db.begin_write()?;
    tx.open_table(events::SUBTREES)?
        .insert((1, 1), &admitted.root())?;
    tx.open_table(events::EVENT_HASHES)?
        .remove((&leaf_hash(&raw[0]), 0))?;
    tx.open_table(events::EVENT_HASHES)?
        .insert((&[0; 64], 0), ())?;
    tx.commit()?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("deduplication")));
    Ok(())
}

#[test]
fn replay_crosses_scratch_batch_without_reusing_versions() -> Result<()> {
    let (db, _dir) = database()?;
    let mut admitted = Frontier::default();
    // A single publication spans two audit batches. The second batch
    // changes a path that was already present at the first boundary.
    let mut raw = (0..=255).map(|i| signed(i, false)).collect::<Vec<_>>();
    raw.push(signed(0, true));
    let tx = db.begin_write()?;
    for bytes in &raw {
        events::append(&tx, &mut admitted, bytes)?;
    }
    let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
    let state = reduce(
        &db.begin_read()?,
        &tx,
        &State::genesis(&pins()),
        admitted.clone(),
        batch,
    )?;
    tx.commit()?;
    replay(&db.begin_read()?, &pins(), &admitted, Some(&state), None)?;
    let tx = db.begin_write()?;
    events::append(&tx, &mut admitted, &raw[0])?;
    tx.commit()?;
    assert!(matches!(
        replay(&db.begin_read()?, &pins(), &admitted, Some(&state), None),
        Err(Error::Audit(s)) if s.contains("deduplication")
    ));
    Ok(())
}
