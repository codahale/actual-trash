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

fn database() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    map::init(&db)?;
    events::init(&db)?;
    Ok(db)
}

#[test]
fn historical_certificate_and_unpublished_suffix() -> Result<()> {
    let mut db = database()?;
    let mut state = State::genesis(&pins());
    let mut admitted = Frontier::default();
    let genesis = certificate(&state.body);
    let mut archived = Vec::new();
    replay(&db, &pins(), &admitted, None, None)?;
    assert!(replay(&db, &pins(), &admitted, None, Some(&genesis)).is_err());
    // Replay must not depend on these exact publication boundaries.
    for raw in [
        vec![signed(1, true)],
        vec![signed(1, true), signed(2, false)],
        vec![signed(1, false), signed(3, false)],
    ] {
        let tx = db.transaction()?;
        for bytes in &raw {
            events::append(&tx, &mut admitted, bytes)?;
        }
        let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
        state = reduce(&tx, &state, admitted.clone(), batch)?;
        if admitted.size() == 1 {
            archived = certificate(&state.body);
        }
        tx.commit()?;
    }
    let tx = db.transaction()?;
    map::prune(&tx, 3)?;
    events::append(&tx, &mut admitted, &signed(4, false))?;
    tx.commit()?;

    for known in [&genesis, &archived, &certificate(&state.body)] {
        replay(&db, &pins(), &admitted, Some(&state), Some(known))?;
    }
    let mut different = pins().verify(&archived)?.body().encode();
    different[72] ^= 1;
    let fork = certificate(&Body::parse(&different)?);
    assert!(
        matches!(replay(&db, &pins(), &admitted, Some(&state), Some(&fork)), Err(Error::Audit(s)) if s.contains("retained"))
    );
    archived.pop();
    assert!(replay(&db, &pins(), &admitted, Some(&state), Some(&archived)).is_err());
    let tx = db.transaction()?;
    let mut invalid = signed(5, false);
    *invalid.last_mut().unwrap() ^= 1;
    events::append(&tx, &mut admitted, &invalid)?;
    tx.commit()?;
    assert!(
        matches!(replay(&db, &pins(), &admitted, Some(&state), None), Err(Error::Audit(s)) if s.contains("event 6"))
    );
    Ok(())
}

#[test]
fn detect_inconsistent_derived_indexes() -> Result<()> {
    let mut db = database()?;
    let mut admitted = Frontier::default();
    let raw = [signed(1, true), signed(2, false)];
    let tx = db.transaction()?;
    for bytes in &raw {
        events::append(&tx, &mut admitted, bytes)?;
    }
    let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
    let state = reduce(&tx, &State::genesis(&pins()), admitted.clone(), batch)?;
    tx.commit()?;
    let audit = || replay(&db, &pins(), &admitted, Some(&state), None);
    audit()?;

    db.execute(
        "UPDATE history SET owner = ? WHERE idx = ?",
        rusqlite::params![[1u8; 64], key(1)],
    )?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("owner history")));
    let id = Event::parse(&raw[1]).unwrap().identity();
    db.execute(
        "UPDATE history SET owner = ? WHERE idx = ?",
        rusqlite::params![id.as_bytes(), key(1)],
    )?;
    let path = map::encode(state.first.unwrap());
    let fork: Vec<u8> =
        db.query_row("SELECT data FROM map_nodes WHERE path = ?", [path], |row| {
            row.get(0)
        })?;
    let mut damaged = fork.clone();
    damaged[15] ^= 1;
    let replace = "UPDATE map_nodes SET data = ? WHERE path = ?";
    db.execute(replace, rusqlite::params![damaged, path])?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("paths")));
    db.execute(replace, rusqlite::params![fork, path])?;
    db.execute(
        "UPDATE subtrees SET hash = zeroblob(64) WHERE idx = ? AND height = 1",
        [key(1)],
    )?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("subtree")));
    db.execute(
        "UPDATE subtrees SET hash = ? WHERE idx = ? AND height = 1",
        rusqlite::params![admitted.root(), key(1)],
    )?;
    db.execute(
        "UPDATE events SET hash = zeroblob(64) WHERE idx = ?",
        [key(0)],
    )?;
    assert!(matches!(audit(), Err(Error::Audit(s)) if s.contains("deduplication")));
    Ok(())
}

#[test]
fn replay_crosses_scratch_batch_without_reusing_versions() -> Result<()> {
    let mut db = database()?;
    let mut admitted = Frontier::default();
    // A single publication spans two audit batches. The second batch
    // changes a path that was already present at the first boundary.
    let mut raw = (0..=255).map(|i| signed(i, false)).collect::<Vec<_>>();
    raw.push(signed(0, true));
    let tx = db.transaction()?;
    for bytes in &raw {
        events::append(&tx, &mut admitted, bytes)?;
    }
    let batch = raw.iter().map(|r| Event::parse(r).unwrap()).collect();
    let state = reduce(&tx, &State::genesis(&pins()), admitted.clone(), batch)?;
    tx.commit()?;
    replay(&db, &pins(), &admitted, Some(&state), None)?;
    let tx = db.transaction()?;
    events::append(&tx, &mut admitted, &raw[0])?;
    tx.commit()?;
    assert!(matches!(
        replay(&db, &pins(), &admitted, Some(&state), None),
        Err(Error::Audit(s)) if s.contains("deduplication")
    ));
    Ok(())
}
