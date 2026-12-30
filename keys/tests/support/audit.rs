//! Independent predecessor model over the signed fixture histories.
use super::{
    HISTORY, NAMES, allowed, checkpoints::DATA, client::HISTORY as CLIENT, server::policy,
};
use actual_trash_keys::{
    State,
    log::{
        Publication,
        audit::{Auditor, Error},
    },
    tlog::{Frontier, HashTile, leaf_hash},
};

/// The low nibble selects an event. The next three bits select a fault.
/// A failed step must leave the replay at its previous verified prefix.
pub fn check_replay(ops: &[u8]) {
    let mut audit = Auditor::new(&DATA.log, policy(), Publication::default(), None).unwrap();
    let mut frontier = Frontier::default();
    let mut last = [None; 2];
    for &op in ops {
        let (who, name, raw) = match usize::from(op & 15) {
            i @ 0..12 => (0, NAMES[i], &HISTORY[i]),
            12 => (1, "register", &CLIENT.entries[1]),
            13 => (1, "revoke", &CLIENT.entries[7]),
            14 => (0, "initial", &HISTORY[1]),
            _ => (0, "revoke", &HISTORY[11]),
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
        let step = audit.push(&frame);
        if (1..=5).contains(&fault) || !allowed(name, last[who]) {
            std::assert_matches!(step, Err(Error::Event { index: i, .. }) if i == index);
        } else {
            last[who] = Some(name);
            let hash = leaf_hash(raw);
            frontier.append(hash).unwrap();
            let tile = HashTile::for_size(index + 1, 0, 0).unwrap();
            assert_eq!(step.unwrap(), [(tile, hash)]);
            let id = [CLIENT.owner, CLIENT.peer][who];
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
    let report = audit.finish(&frontier).unwrap();
    let revoked = last.iter().filter(|&&s| s == Some("revoke")).count();
    assert_eq!(report.size, frontier.size());
    assert_eq!(report.root, frontier.root());
    assert_eq!(report.revoked, revoked);
    assert_eq!(report.active, last.iter().flatten().count() - revoked);
}
