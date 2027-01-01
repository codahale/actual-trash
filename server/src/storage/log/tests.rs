pub(super) mod group_crash;
use super::*;
use actual_trash_keys::{Event, SigningRequest, directory::Leaf};

fn published(key: &SigningKey87) -> Vec<u8> {
    let r = SigningRequest::publish(key.verifying_key(), None, None).unwrap();
    let sig = key.sign(r.message(), r.context()).unwrap();
    r.finish(&sig).unwrap()
}

fn admit(log: &Log, raw: &[u8]) -> u64 {
    let verified = Event::parse(raw).unwrap().verify().unwrap();
    log.admit(&verified, Limits::default(), 1).unwrap()
}

fn confirm(log: &Log, round: &Round, key: &SigningKey87, time: u64) {
    let id = Identity::from(key.verifying_key());
    assert!(
        log.collect(&round.body, id, &reply(&round.body, key, time))
            .unwrap()
    );
}

#[tokio::test]
async fn submission_waits_for_durable_append() -> Result<()> {
    use axum::{body::to_bytes, extract::Request};
    use std::time::Duration;
    use tower::ServiceExt;

    let dir = tempfile::tempdir()?;
    let (config, _, owner) = fixture(dir.path());
    config.initialize()?;
    let log = Arc::new(Log::open(config.clone())?);
    let app = router(log.clone(), None, Limits::default());
    let raw = published(&owner);
    let submit = || {
        let request = Request::post("/submit/event")
            .header("content-type", actual_trash_https::BINARY)
            .body(axum::body::Body::from(raw.clone()))
            .unwrap();
        app.clone().oneshot(request)
    };

    // Occupy SQLite's single write transaction. Only the admission worker can
    // take the log writer lock, and it cannot append until we release the transaction.
    let blocker = log.owned.write()?;
    let pending = submit();
    tokio::pin!(pending);
    tokio::select! {
        biased;
        reply = &mut pending => panic!("premature response: {reply:?}"),
        result = tokio::time::timeout(Duration::from_secs(5), async {
            while log.writer.try_lock().is_ok() {
                tokio::task::yield_now().await;
            }
        }) => result.expect("admission did not reach the writer"),
    }
    drop(blocker);
    // Simulate losing the first acknowledgement and retry the exact bytes.
    assert_eq!(pending.await.unwrap().status(), 200);
    assert_eq!(log.lock()?.head.admitted.size(), 1);
    let reply = submit().await.unwrap();
    assert_eq!(reply.status(), 200);
    assert!(to_bytes(reply.into_body(), 0).await.unwrap().is_empty());
    drop(app);
    drop(log);
    assert_eq!(config.audit(None)?.admitted, 1);
    Ok(())
}

#[test]
fn queued_first_uploads_defer_growth_but_allow_renewal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config)?;
    let (genesis, initial) = log.prepare_round(&key, false, true)?.unwrap();
    confirm(&log, &genesis, &witness, 1);
    admit(&log, &published(&witness));
    assert!(log.prepare_round(&key, false, false)?.is_none());
    let (renewal, payload) = log.prepare_round(&key, true, false)?.unwrap();
    assert!(renewal.renewal && payload.is_none());
    assert_eq!(renewal.body, genesis.body);
    assert_eq!(
        log.build_request(&genesis, None, false, initial.as_ref())?,
        log.request(&renewal, None, false)?
    );
    assert_eq!(log.prepare(&key, false)?.unwrap().body.tree_size(), 1);
    Ok(())
}

#[test]
fn newest_replies_survive_concurrent_publication_and_late_renewal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut config, key, d) = fixture(dir.path());
    let [a, b, c] = [2, 3, 4].map(|n| SigningKey87::from_seed(&[n; 32]).unwrap());
    config
        .witnesses
        .extend([&a, &b, &c].map(|k| k.verifying_key().clone()));
    config.threshold = 3;
    config.faults = 1;
    config.initialize()?;
    let pins = config.pins()?;
    let log = Log::open(config.clone())?;
    let owner = SigningKey87::from_seed(&[23; 32]).unwrap();
    let raw = published(&owner);
    assert_eq!(admit(&log, &raw), 0);
    let genesis = log.prepare(&key, false)?.unwrap();
    for w in [&a, &b] {
        confirm(&log, &genesis, w, 1);
    }
    assert!(log.snapshot()?.is_none());
    confirm(&log, &genesis, &c, 1);
    let first = log.prepare(&key, false)?.unwrap();
    let bad = reply(&genesis.body, &a, 1);
    assert!(!log.collect(&first.body, Identity::from(a.verifying_key()), &bad)?);
    assert!(!log.collect(
        &first.body,
        Identity::from(b.verifying_key()),
        &reply(&first.body, &a, 1)
    )?);
    confirm(&log, &first, &a, 1);
    std::thread::scope(|scope| {
        for (w, t) in [(&b, 998), (&b, 500), (&c, 999), (&c, 999)] {
            let (log, first) = (&log, &first);
            scope.spawn(move || confirm(log, first, w, t));
        }
    });
    assert!(log.prepare(&key, false)?.is_none());
    let frozen = log.snapshot()?.unwrap();
    let early = pins.verify(frozen.certificate())?;
    assert!(early.observed_at(1000).is_none());
    assert_eq!(early.replies().len(), 3);
    let renew = log.prepare(&key, true)?.unwrap();
    assert!(renew.renewal);
    let conflicting = published(&owner);
    assert_ne!(conflicting, raw);
    assert_eq!(admit(&log, &conflicting), 1);
    let (second, initial) = log.prepare_round(&key, false, true)?.unwrap();
    assert!(log.request(&renew, None, false)?.is_none());
    let small = log.request(&second, Some(0), false)?.unwrap();
    confirm(&log, &first, &d, 1000);
    let latest = log.snapshot()?.unwrap();
    let late = pins.verify(latest.certificate())?;
    assert_eq!(late.replies().len(), 4);
    assert_eq!(late.signature(), early.signature());
    assert_eq!(late.observed_at(1000), Some(998));
    let updated = log.request(&second, Some(0), false)?.unwrap();
    assert_eq!(updated.len(), small.len() + CosignResponse::SIZE);
    let validation = &initial.as_ref().unwrap().validation;
    assert!(validation.starts_with(&conflicting));
    assert!(small.ends_with(validation) && updated.ends_with(validation));
    // A queued first upload uses all replies available at dispatch.
    assert_eq!(
        log.build_request(&second, Some(0), false, initial.as_ref())?,
        Some(updated)
    );
    for w in [&a, &b, &c] {
        confirm(&log, &second, w, 1001);
    }
    confirm(&log, &first, &a, 2000);
    let current = log.snapshot()?.unwrap();
    assert_eq!(current.body(), &second.body);
    // After publication the original base certificate and proof are still
    // available for a queued first upload, never for a retry.
    assert!(log.request(&second, Some(0), false)?.is_none());
    assert_eq!(
        log.build_request(&second, Some(0), false, initial.as_ref())?,
        Some(small)
    );
    assert_eq!(frozen.body(), &first.body);
    assert_eq!(
        current.interval(0, 2)?,
        [raw.clone(), conflicting.clone()].concat()
    );
    let id = Identity::from(owner.verifying_key());
    let leaf = current.leaf(id)?;
    assert_eq!(leaf.modified, 2);
    let mut history = Vec::new();
    assert!(
        current.history(id, &Leaf::empty(id).head, &leaf.head, |i, raw| {
            history.push((i, raw.to_vec()));
            Ok(())
        })?
    );
    assert_eq!(history, [(0, raw), (1, conflicting)]);
    let archived = frozen.certificate().to_vec();
    drop((frozen, current, latest, log));
    assert_eq!(config.audit(Some(&archived))?.published, Some(2));
    Ok(())
}

// Interrupt publication after the single witness's reply is durable.
fn save_quorum(log: &Log, witness: &SigningKey87) -> Result<Arc<Signature>> {
    let mut writer = log.lock()?;
    let mut next = writer.head.clone();
    let pending = next.pending.as_mut().unwrap();
    pending.replies.insert(
        Identity::from(witness.verifying_key()),
        reply(&pending.body, witness, 1).into(),
    );
    let signature = pending.signature.clone().unwrap();
    writer.commit(log.owned.write()?, next)?;
    Ok(signature)
}

#[test]
fn reopen_publishes_expired_genesis_quorum_without_exposing_admissions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, w) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config.clone())?;
    let genesis = log.prepare(&key, false)?.unwrap();
    assert_eq!(admit(&log, &published(&w)), 0);
    assert_eq!(admit(&log, &published(&key)), 1);
    let signature = save_quorum(&log, &w)?;
    assert!(log.snapshot()?.is_none());
    drop(log);

    let log = Log::open(config.clone())?;
    let snapshot = log.snapshot()?.unwrap();
    assert_eq!(snapshot.body(), &genesis.body);
    let cert = config.pins()?.verify(snapshot.certificate())?;
    assert_eq!(cert.signature(), signature.as_ref());
    assert_eq!(cert.observed_at(1000), None);
    assert!(snapshot.event(0).is_err());
    assert!(snapshot.event(1).is_err());
    let id = Identity::from(w.verifying_key());
    assert_eq!(snapshot.leaf(id)?, Leaf::empty(id));
    drop((snapshot, log));
    assert_eq!(
        config.audit(None)?,
        Report {
            admitted: 2,
            published: Some(0),
            pending: None
        }
    );
    Ok(())
}

#[test]
fn restart_after_each_reservation_signature_and_saved_quorum() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, w) = fixture(dir.path());
    config.initialize()?;
    assert_eq!(
        config.audit(None)?,
        Report {
            admitted: 0,
            published: None,
            pending: Some(0)
        }
    );
    let log = Log::open(config.clone())?;
    let first = published(&w);
    let suffix = published(&key);
    assert_eq!(admit(&log, &first), 0);
    let genesis = log.prepare(&key, true)?.unwrap();
    let bytes = log.request(&genesis, None, false)?.unwrap();
    drop(log);
    let log = Log::open(config.clone())?;
    let again = log.prepare(&key, false)?.unwrap();
    assert_eq!(log.request(&again, None, false)?.unwrap(), bytes);
    confirm(&log, &again, &w, 1);

    // Interrupt between the reservation and signing, then admit a suffix.
    let target = {
        let mut writer = log.lock()?;
        let db = log.owned.db.begin_read()?;
        let (base, _) = snapshot::current(&db)?.unwrap();
        let batch = Batch::select(&db, &base, 1, &config.pins()?, log.max_batch_bytes)?;
        let mut next = writer.head.clone();
        let target = batch.body.clone();
        next.pending = Some(Proposal::advance(batch));
        writer.commit(log.owned.write()?, next)?;
        target
    };
    assert_eq!(admit(&log, &suffix), 1);
    drop(log);
    assert_eq!(
        config.audit(None)?,
        Report {
            admitted: 2,
            published: Some(0),
            pending: Some(1)
        }
    );
    let log = Log::open(config.clone())?;
    assert_eq!(admit(&log, &suffix), 1);
    let signed = log.prepare(&key, false)?.unwrap();
    assert_eq!(signed.body, target);
    let request = log.request(&signed, None, false)?.unwrap();
    drop(log);
    let log = Log::open(config.clone())?;
    let recovered = log.prepare(&key, false)?.unwrap();
    assert!(recovered.recovered);
    assert_eq!(log.request(&recovered, None, false)?.unwrap(), request);
    let probe = log.request(&recovered, Some(0), true)?.unwrap();
    assert_eq!(probe.len(), 4868);
    assert_eq!(probe[..8], 1u64.to_be_bytes());
    assert_eq!(probe[8..], request[8..4868]);

    // A quorum in an interrupted publication must complete at reopen,
    // with no signing key, clock or network.
    let signature = save_quorum(&log, &w)?;
    drop(log);
    let log = Log::open(config.clone())?;
    let snapshot = log.snapshot()?.unwrap();
    assert_eq!(snapshot.body(), &target);
    assert_eq!(
        config.pins()?.verify(snapshot.certificate())?.signature(),
        signature.as_ref()
    );
    assert_eq!(snapshot.event(0)?, first);
    assert!(snapshot.event(1).is_err());
    assert!(log.request(&recovered, None, false)?.is_none());
    let next = log.prepare(&key, false)?.unwrap();
    assert_eq!(next.base, 1);
    assert_eq!(next.body.tree_size(), 2);
    confirm(&log, &next, &w, 2);
    assert_eq!(log.snapshot()?.unwrap().event(1)?, suffix);
    drop((snapshot, log));
    assert_eq!(
        config.audit(None)?,
        Report {
            admitted: 2,
            published: Some(2),
            pending: None
        }
    );
    Ok(())
}

#[test]
fn lower_batch_limit_preserves_pending_request_across_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, w) = fixture(dir.path());
    config.initialize()?;
    for limit in [Log::MIN_BATCH_BYTES - 1, MAX_BATCH_BYTES + 1] {
        assert!(matches!(
            Log::open_with_batch_limit(config.clone(), limit),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput
        ));
    }
    let cap = Log::MIN_BATCH_BYTES + 64 * 1024;
    let log = Log::open_with_batch_limit(config.clone(), cap)?;
    let genesis = log.prepare(&key, false)?.unwrap();
    confirm(&log, &genesis, &w, 1);
    // Stage a backlog just beyond the configured limit in one write.
    let count = cap.div_ceil(Event::SIZES[1]);
    {
        let mut writer = log.lock()?;
        let mut next = writer.head.clone();
        let tx = log.owned.write()?;
        for _ in 0..count {
            events::append(&tx, &mut next.admitted, &published(&w))?;
        }
        writer.commit(tx, next)?;
    }
    let round = log.prepare(&key, false)?.unwrap();
    let wire = log.request(&round, None, false)?.unwrap();
    assert!(round.body.tree_size() < count as u64);
    assert!(wire.len() + config.pins()?.max_catchup_len() <= cap);
    assert!(wire.len() > Log::MIN_BATCH_BYTES);
    drop(log);

    let log = Log::open_with_batch_limit(config, Log::MIN_BATCH_BYTES)?;
    let recovered = log.prepare(&key, false)?.unwrap();
    assert!(recovered.recovered);
    assert_eq!(log.request(&recovered, None, false)?.unwrap(), wire);
    confirm(&log, &recovered, &w, 2);
    assert_eq!(log.snapshot()?.unwrap().body(), &round.body);
    let suffix = log.prepare(&key, false)?.unwrap();
    assert_eq!(suffix.base, round.body.tree_size());
    assert_eq!(suffix.body.tree_size(), count as u64);
    Ok(())
}

#[test]
fn rollback_cannot_discard_a_reservation_or_later_admission() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, w) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config.clone())?;
    let genesis = log.prepare(&key, false)?.unwrap();
    confirm(&log, &genesis, &w, 1);
    admit(&log, &published(&w));
    drop(log);
    let earlier = dir.path().join("before");
    std::fs::copy(&config.db, &earlier)?;
    let log = Log::open(config.clone())?;
    let target = log.prepare(&key, false)?.unwrap();
    drop(log);
    let reserved = dir.path().join("reserved");
    std::fs::copy(&config.db, &reserved)?;
    let log = Log::open(config.clone())?;
    admit(&log, &published(&key));
    drop(log);
    let current = dir.path().join("current");
    std::fs::copy(&config.db, &current)?;
    for stale in [earlier, reserved] {
        std::fs::copy(stale, &config.db)?;
        assert!(matches!(Log::open(config.clone()), Err(Error::Rollback)));
        assert!(config.audit(None).is_err());
    }
    std::fs::copy(current, &config.db)?;
    let log = Log::open(config.clone())?;
    assert_eq!(log.prepare(&key, false)?.unwrap().body, target.body);
    Ok(())
}

#[test]
fn recovery_validates_even_a_guarded_pending_record() -> Result<()> {
    for failure in ["signature", "reply", "body"] {
        let dir = tempfile::tempdir()?;
        let (config, key, w) = fixture(dir.path());
        config.initialize()?;
        let log = Log::open(config.clone())?;
        let genesis = log.prepare(&key, false)?.unwrap();
        confirm(&log, &genesis, &w, 1);
        admit(&log, &published(&w));
        let target = log.prepare(&key, false)?.unwrap();
        {
            let mut writer = log.lock()?;
            let mut next = writer.head.clone();
            let pending = next.pending.as_mut().unwrap();
            match failure {
                "signature" => Arc::make_mut(pending.signature.as_mut().unwrap())[42] ^= 1,
                "reply" => {
                    pending.replies.insert(
                        Identity::from(w.verifying_key()),
                        reply(&genesis.body, &w, 1).into(),
                    );
                }
                _ => {
                    // A valid but different root, with the same size and pins.
                    let b = &target.body;
                    let mut wrong = *b.log_root();
                    wrong[0] ^= 1;
                    pending.body = Body::from_parts(
                        b.log_id(),
                        b.tree_size(),
                        wrong,
                        b.directory_root(),
                        b.population().clone(),
                    )?;
                    pending.signature = None;
                }
            }
            writer.commit(log.owned.write()?, next)?;
        }
        drop(log);
        let guard = std::fs::read(&config.independent)?;
        assert!(Log::open(config.clone()).is_err(), "{failure}");
        assert!(config.audit(None).is_err(), "{failure}");
        assert_eq!(guard, std::fs::read(&config.independent)?);
    }
    Ok(())
}

#[test]
fn last_snapshot_keeps_exclusive_ownership_through_wal_close() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config.clone())?;
    let genesis = log.prepare(&key, false)?.unwrap();
    confirm(&log, &genesis, &witness, 1);
    let snapshot = log.snapshot()?.unwrap();
    drop(log);
    assert!(config.audit(None).is_err());
    assert!(Log::open(config.clone()).is_err());
    assert_eq!(snapshot.body(), &genesis.body);
    drop(snapshot);
    assert_eq!(config.audit(None)?.published, Some(0));
    Ok(())
}

#[test]
fn queued_upload_keeps_bytes_without_retaining_staged_changes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (config, key, witness) = fixture(dir.path());
    config.initialize()?;
    let log = Log::open(config)?;
    let genesis = log.prepare(&key, false)?.unwrap();
    confirm(&log, &genesis, &witness, 1);
    admit(&log, &published(&witness));
    let (round, initial) = log.prepare_round(&key, false, true)?.unwrap();
    let initial = initial.unwrap();
    let request = log.request(&round, None, false)?.unwrap();
    let staged = {
        let writer = log.lock()?;
        Arc::downgrade(
            writer
                .head
                .pending
                .as_ref()
                .unwrap()
                .batch
                .as_ref()
                .unwrap(),
        )
    };
    admit(&log, &published(&key));
    assert!(staged.upgrade().is_some());
    confirm(&log, &round, &witness, 2);
    assert!(staged.upgrade().is_none());
    assert_eq!(
        log.build_request(&round, None, false, Some(&initial))?
            .unwrap(),
        request
    );
    Ok(())
}
