use super::{BODY, FILES, FRAME, HISTORY, KEYS, PEER, Untouched, owner, signer, sync};
use crate::key_events::{
    EVENTS,
    checkpoints::{DATA, VECTORS},
    client::{response, stream, witness},
    log::Log,
    vector::mldsa_sign_with_rnd,
};
use actual_trash_client::{Error, KeyUse, Messages, Mode, Signers};
use actual_trash_keys::{
    checkpoint::{CheckpointBody, CheckpointBuilder, WitnessPolicy},
    client::{Client, Error as PolicyError, Freshness, Reason, Reply, Sender},
};
use actual_trash_messages::{DecapsulationKey1024, SigningKey87};
use std::{
    assert_matches,
    io::{self, Cursor, Read},
};

fn advance(client: &mut Client<'_>, log: &mut Log, event: &str) {
    let raw = EVENTS.bytes_vec(event);
    client.authorize_publish(&raw, |_, _| true).unwrap();
    log.append(&raw);
    let log_key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let body = CheckpointBody::from_frontier(&DATA.log, &log.frontier);
    let request = body.signing_request(&DATA.log).unwrap();
    let sig = mldsa_sign_with_rnd(&log_key, request.context(), request.message(), &[7; 32]);
    let cp = CheckpointBuilder::new(request.finish(&sig).unwrap());
    let ingest = client
        .begin(cp.as_bytes())
        .unwrap()
        .checks(None)
        .unwrap()
        .verify(|tile| log.hash_tile(tile))
        .unwrap();
    let report = stream(ingest, log, 601)
        .unwrap()
        .commit(10, |_| true)
        .unwrap();
    assert!(report.confirmed.contains(&HISTORY.owner));
}

#[test]
fn pending_rotation_and_retained_keys() {
    let id = HISTORY.owner;
    let mut client = Client::new(&DATA.log, WitnessPolicy::new([], 0, 0).unwrap());
    client.register_own(id, None);
    let mut log = Log::default();
    let old = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
    let new = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_1")).unwrap();
    let keys = [(id, &old), (id, &new)];
    let check = |client: &Client<'_>, frame: &[u8], usage| {
        let view = Messages::new(client, [], keys, Mode::Interactive, 100, 1);
        let mut copy = Vec::new();
        let report = view.decrypt(frame, &mut copy).unwrap().report;
        assert_eq!(report.receiver, Some((id, usage)));
        assert_eq!(report.status, Sender::Valid);
        assert_eq!(
            report.freshness,
            Some(Freshness::NotFresh(Reason::NoWitnesses))
        );
        assert_eq!(report.last_verified_sync_time, None);
        assert_eq!(copy, *BODY);
        assert_eq!(view.authenticate(frame).unwrap().report, report);
        let mut reader = view.decrypt_reader(Cursor::new(frame)).unwrap();
        assert_eq!(reader.report, report);
        let mut copy = Vec::new();
        reader.value.read_to_end(&mut copy).unwrap();
        assert_eq!(copy, *BODY);
    };

    advance(&mut client, &mut log, "initial");
    let view = Messages::new(&client, [], keys, Mode::Interactive, 100, 1);
    let mut first = Vec::new();
    let sent = view
        .encrypt(signer(), &[id], BODY.as_slice(), &mut first)
        .unwrap();
    assert_eq!(
        sent.report.freshness,
        Some(Freshness::NotFresh(Reason::NoWitnesses))
    );
    check(&client, &first, KeyUse::Active);

    client
        .authorize_publish(&HISTORY.entries[5], |_, _| true)
        .unwrap();
    let mut second = Vec::new();
    actual_trash_messages::encrypt(
        signer(),
        &[(id, new.encapsulation_key())],
        BODY.as_slice(),
        &mut second,
    )
    .unwrap();
    check(&client, &first, KeyUse::Active);
    check(&client, &second, KeyUse::Pending);
    let pending_only = Messages::new(&client, [], [keys[1]], Mode::Interactive, 100, 1);
    assert_matches!(
        pending_only.encrypt(signer(), &[id], Untouched, Untouched),
        Err(Error::Policy(PolicyError::NoEncryptionKey))
    );

    advance(&mut client, &mut log, "rotate");
    check(&client, &first, KeyUse::Retired);
    check(&client, &second, KeyUse::Active);
    advance(&mut client, &mut log, "retire_after_rotate");
    check(&client, &first, KeyUse::Retired);
    check(&client, &second, KeyUse::Retired);
    let view = Messages::new(&client, [], keys, Mode::Interactive, 100, 1);
    assert_matches!(
        view.encrypt(signer(), &[id], Untouched, Untouched),
        Err(Error::Policy(PolicyError::NoEncryptionKey))
    );
    assert!(view.sign(signer(), io::empty()).is_ok());
}

fn observe(client: &mut Client<'_>, ahead: bool) {
    let h = &*HISTORY;
    let mut round = client.begin(&h.checkpoints[2]).unwrap();
    if ahead {
        round = round
            .observe(witness(0), Reply::Direct(&response(&h.checkpoints[3], 0)))
            .unwrap();
    }
    let ingest = round
        .checks(None)
        .unwrap()
        .verify(|tile| h.log.hash_tile(tile))
        .unwrap();
    stream(ingest, &h.log, 401)
        .unwrap()
        .commit(90, |_| true)
        .unwrap();
}

#[test]
fn shortfall_and_lag_preserve_last_verified_time() {
    let h = &*HISTORY;
    let mut client = owner();
    client.register_own(h.peer, Some(Box::new(PEER.encapsulation_key().clone())));
    observe(&mut client, false);
    let view = Messages::new(&client, [], [(h.peer, &*PEER)], Mode::Interactive, 100, 5);
    assert_eq!(
        view.authenticate(FRAME.as_slice()).unwrap().report.status,
        Sender::Unchecked
    );
    assert_matches!(
        view.encrypt(signer(), &[h.peer], Untouched, Untouched),
        Err(Error::Policy(PolicyError::Unchecked))
    );
    sync(&mut client, 2, 50, 4096);
    for reason in [Reason::WitnessShortfall, Reason::WitnessLag] {
        observe(&mut client, reason == Reason::WitnessLag);
        let view = Messages::new(&client, [], [(h.peer, &*PEER)], Mode::Interactive, 100, 5);
        let report = view.authenticate(FRAME.as_slice()).unwrap().report;
        assert_eq!(report.status, Sender::Valid);
        assert!(report.stale);
        assert_eq!(report.freshness, Some(Freshness::NotFresh(reason)));
        assert_eq!(report.last_verified_sync_time, Some(50));
        let verified = view
            .verify(Signers::Known, io::empty(), FILES[0].indexed.as_slice())
            .unwrap();
        assert_eq!(verified.report.freshness, report.freshness);
        assert!(verified.report.stale);
        if reason == Reason::WitnessLag {
            assert_matches!(
                view.encrypt(signer(), &[h.peer], Untouched, Untouched),
                Err(Error::Policy(PolicyError::WitnessLag))
            );
        } else {
            let sent = view
                .encrypt(signer(), &[h.peer], io::empty(), io::sink())
                .unwrap();
            assert_eq!(sent.report, verified.report);
        }
    }
}

#[test]
fn direct_signer_absent_from_log_and_local_signing_only() {
    let mut alice = crate::key_events::client::new_client();
    let view = Messages::new(&alice, [], [], Mode::Interactive, 10, 5);
    assert!(matches!(
        view.sign(signer(), Untouched),
        Err(Error::Policy(PolicyError::OwnStateMismatch))
    ));
    alice.register_own(HISTORY.owner, None);
    let view = Messages::new(&alice, [], [], Mode::Interactive, 10, 5);
    let flat = view.sign(signer(), BODY.as_slice()).unwrap().value;
    let mut verifier = crate::key_events::client::new_client();
    sync(&mut verifier, 0, 10, 401);
    let direct = Signers::Only(HISTORY.owner);
    let check = |client: &Client<'_>| {
        Messages::new(client, [], [], Mode::Interactive, 10, 5).verify(
            direct,
            BODY.as_slice(),
            flat.as_slice(),
        )
    };
    assert_eq!(check(&verifier).unwrap().report.status, Sender::Valid);
    verifier.import_revoke(&HISTORY.entries[8]).unwrap();
    sync(&mut verifier, 1, 15, 401);
    assert_matches!(check(&verifier), Err(Error::Revoked(id)) if id == HISTORY.owner);
    alice.import_revoke(&HISTORY.entries[8]).unwrap();
    let view = Messages::new(&alice, [], [], Mode::Interactive, 10, 5);
    assert!(matches!(
        view.sign(signer(), Untouched),
        Err(Error::Policy(PolicyError::Revoked))
    ));
}
