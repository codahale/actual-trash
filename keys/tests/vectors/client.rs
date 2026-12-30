use super::{
    KEYS,
    client_support::{CLIENT, HISTORY, new_client, sync},
};
use actual_trash_keys::{
    State,
    client::{Contact, Error, Sender},
};

#[test]
fn multi_identity_history() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    client
        .authorize_publish(&h.entries[0], |id, _| id == h.owner)
        .unwrap();
    let leaves = CLIENT.bytes_vec("active_own_leaves");
    let mut invalid = Vec::new();
    for size in 0..=9 {
        let report = sync(&mut client, size, size as u64, 113);
        let state = client.snapshot();
        assert_eq!(state.checkpoint.as_ref().unwrap(), &h.checkpoints[size]);
        assert_eq!(state.last_verified_sync_time, Some(size as u64));
        for index in report.invalid_entries {
            invalid.extend_from_slice(&index.to_be_bytes());
        }
        assert_eq!(report.confirmed.contains(&h.owner), size == 1);
        assert_eq!(report.own_alerts.contains(&h.owner), size >= 4);
        if (1..9).contains(&size) {
            let State::Active { seq, leaf_hash, ek } = &state.identities[&h.owner] else {
                panic!()
            };
            let i = match size {
                1..=5 => 0,
                6 => 1,
                _ => 2,
            };
            assert_eq!(*seq, i as u64);
            assert_eq!(leaf_hash.as_slice(), &leaves[i * 64..(i + 1) * 64]);
            let key = if size == 6 { "ek_1" } else { "ek_0" };
            assert_eq!(
                ek.as_ref().unwrap().as_bytes().as_slice(),
                KEYS.bytes_vec(key)
            );
        }
        match size {
            0..=1 => assert_eq!(client.contact(h.peer), Contact::NoEncryptionKey),
            2..=7 => {
                let State::Active {
                    seq: 0, leaf_hash, ..
                } = &state.identities[&h.peer]
                else {
                    panic!()
                };
                assert_eq!(*leaf_hash, CLIENT.bytes("active_peer_leaf"));
                std::assert_matches!(client.contact(h.peer), Contact::Ready(_));
            }
            _ => assert_eq!(client.resolve_sender(h.peer), Sender::Revoked),
        }
        if size == 7 {
            assert!(!client.own_state_matches(h.owner));
            assert_eq!(
                client.recipients(h.owner, [h.peer], |_| true),
                Err(Error::OwnStateMismatch)
            );
        }
    }
    assert_eq!(invalid, CLIENT.bytes_vec("invalid_indices"));
    let mut records = Vec::new();
    for (i, hash) in &client.snapshot().own[&h.owner].unreviewed {
        records.extend_from_slice(&i.to_be_bytes());
        records.extend_from_slice(hash);
    }
    assert_eq!(records, CLIENT.bytes_vec("unreviewed"));
    assert_eq!(client.resolve_sender(h.owner), Sender::Revoked);
    assert_eq!(client.snapshot().frontier, h.log.frontier);
}
