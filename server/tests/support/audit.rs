use crate::{
    key_events::{
        HISTORY as EVENTS, NAMES, allowed,
        checkpoints::DATA,
        client::{HISTORY, witness},
        server::policy,
    },
    storage::ROUNDS,
};
use actual_trash_keys::{
    State,
    tlog::{Frontier, HashTile, leaf_hash},
};
use actual_trash_server::{LogStore, Replay, audit_log};
use std::fs;

/// Valid prefixes with independently selected publication state, retained
/// evidence and a damaged or missing journal record.
pub fn check_snapshot([prefix, round, evidence, fault, hi, lo]: [u8; 6]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    let n = 2 + usize::from(prefix % 4);
    let (published, pending) = match round % 5 {
        0 => (None, None),
        1 => (None, Some(2)),
        2 if n == 5 => (Some(2), Some(5)),
        3 if n == 5 => (Some(5), None),
        _ => (Some(2), None),
    };
    let len = || fs::metadata(&path).unwrap().len() as usize;
    let mut boundaries = vec![len()];
    for (i, &event) in [0, 1, 5, 8, 7][..n].iter().enumerate() {
        log.submit(&HISTORY.entries[event]).unwrap();
        boundaries.push(len());
        let size = Some(i as u64 + 1);
        if size == published || size == pending {
            let cp = &ROUNDS[usize::from(i == 4)];
            log.begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
                .unwrap();
            boundaries.push(len());
            log.accept(witness(2), &cp[4829..9456]).unwrap();
            boundaries.push(len());
            if size == published {
                log.accept(witness(0), cp.last_chunk::<4627>().unwrap())
                    .unwrap();
                boundaries.push(len());
            }
        }
    }
    let frontier = log.frontier().unwrap();
    drop(log);
    let offset = usize::from(u16::from_be_bytes([hi, lo]));
    let damage = fault % 12;
    let mut bytes = fs::read(&path).unwrap();
    let index = usize::from(lo) % (boundaries.len() - 1);
    let start = boundaries[index];
    let end = boundaries[index + 1];
    match damage {
        0..=2 => (),
        3 => bytes[offset % boundaries[0]] ^= 1,
        4 => bytes[start + offset % (end - start)] ^= 1 << (hi & 7),
        5 => {
            bytes.drain(start..end - 1);
        }
        6 => bytes.extend_from_within(start..end),
        7 => bytes[start] ^= 128,
        8 => bytes[start + 2] = 0,
        9 => bytes[start + 10] ^= 1,
        10 => bytes.truncate(start + 1 + offset % (end - start - 1)),
        _ => *bytes.last_mut().unwrap() ^= 1,
    }
    fs::write(&path, &bytes).unwrap();
    let (retained, valid) = match if damage <= 2 { evidence % 7 } else { 0 } {
        0 => (None, true),
        i @ 1..=3 => (
            Some(HISTORY.checkpoints[usize::from(i - 1)].as_slice()),
            published.is_some(),
        ),
        4 => (Some(ROUNDS[1].as_slice()), published == Some(5)),
        5 => (Some(HISTORY.fork.as_slice()), false),
        _ => (Some(&ROUNDS[0][..offset % ROUNDS[0].len()]), false),
    };
    let result = audit_log(&path, &DATA.log, policy(), retained);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    if damage > 2 || !valid {
        assert!(
            result.is_err(),
            "accepted damaged snapshot {damage} or invalid evidence {evidence}"
        );
    } else {
        let report = result.unwrap();
        assert_eq!(report.size, n as u64);
        assert_eq!(report.root, frontier.root());
        assert_eq!(report.published, published);
        assert_eq!(report.pending, pending);
        assert_eq!(report.revoked, n.saturating_sub(3));
        assert_eq!(report.active, 2 - report.revoked);
    }
}

/// The low nibble selects an event. The next three bits select a fault.
/// A failed step must leave the replay at its previous verified prefix.
pub fn check_replay(ops: &[u8]) {
    let mut audit = Replay::new(&DATA.log, policy(), None).unwrap();
    let mut frontier = Frontier::default();
    let mut last = [None; 2];
    let mut offset = 133;
    for &op in ops {
        let (who, name, raw) = match usize::from(op & 15) {
            i @ 0..12 => (0, NAMES[i], &EVENTS[i]),
            12 => (1, "register", &HISTORY.entries[1]),
            13 => (1, "revoke", &HISTORY.entries[7]),
            14 => (0, "initial", &EVENTS[1]),
            _ => (0, "revoke", &EVENTS[11]),
        };
        let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(raw);
        let fault = (op >> 4) & 7;
        match fault {
            1 => *frame.last_mut().unwrap() ^= 1,
            2 => frame[3] ^= 1,
            3 => frame.push(0),
            4 => frame.truncate(usize::from(op >> 7) * 3),
            5 => frame[4] = 255,
            _ => {}
        }
        let index = frontier.size();
        // The event payload starts with a nine-byte exempt quota charge.
        let payload = [&[0; 9][..], &frame].concat();
        let step = audit.push_event(offset, &payload);
        if (1..=5).contains(&fault) || !allowed(name, last[who]) {
            std::assert_matches!(step, Err(actual_trash_server::Error::Audit(message))
                if message.starts_with(&format!("event {index} (")));
            assert_eq!(audit.size(), index);
        } else {
            offset += 11 + payload.len() as u64 + 64;
            last[who] = Some(name);
            let hash = leaf_hash(raw);
            frontier.append(hash).unwrap();
            let tile = HashTile::for_size(index + 1, 0, 0).unwrap();
            assert_eq!(step.unwrap(), [(tile, hash)]);
            let id = [HISTORY.owner, HISTORY.peer][who];
            match &audit.identities()[&id] {
                State::Active { leaf_hash, .. } => {
                    assert_ne!(name, "revoke");
                    assert_eq!(*leaf_hash, hash);
                }
                State::Revoked => assert_eq!(name, "revoke"),
            }
        }
        assert_eq!(audit.identities().len(), last.iter().flatten().count());
    }
    let report = audit.report().unwrap();
    let revoked = last.iter().filter(|&&s| s == Some("revoke")).count();
    assert_eq!(report.size, frontier.size());
    assert_eq!(report.root, frontier.root());
    assert_eq!(report.revoked, revoked);
    assert_eq!(report.active, last.iter().flatten().count() - revoked);
}
