//! Independent history model shared by the quota proptests and fuzzers.
use crate::key_events::{
    HISTORY as EVENTS,
    checkpoints::DATA,
    client::HISTORY,
    server::{Store, policy},
};
use actual_trash_keys::{
    Event, State,
    log::{
        self, Submission,
        admission::{Class, Counts, Limits},
    },
};
use actual_trash_server::{Error, LogStore};
use std::num::NonZeroU32;

pub fn limits(global: u8, individual: u8, width: u32) -> Limits {
    Limits {
        window_seconds: NonZeroU32::new(width).unwrap(),
        publications: NonZeroU32::new(global.into()),
        per_identity: NonZeroU32::new(individual.into()),
    }
}

// Keep the actual list of admissions in the newest charged epoch.
#[derive(Default)]
struct Model {
    epoch: u64,
    accepted: Vec<u8>,
}

impl Model {
    fn charge(&mut self, policy: Limits, now: u64, id: u8, priority: bool) -> Result<(), u64> {
        if priority || (policy.publications.is_none() && policy.per_identity.is_none()) {
            return Ok(());
        }
        let width = u64::from(policy.window_seconds.get());
        if now / width > self.epoch {
            self.epoch = now / width;
            self.accepted.clear();
        }
        let used = self.accepted.iter().filter(|&&i| i == id).count();
        if policy
            .publications
            .is_some_and(|n| self.accepted.len() >= n.get() as usize)
            || policy
                .per_identity
                .is_some_and(|n| used >= n.get() as usize)
        {
            let end = ((u128::from(self.epoch) + 1) * u128::from(width)).min(1u128 << 64);
            return Err((end - u128::from(now)).min(u128::from(u64::MAX)) as u64);
        }
        self.accepted.push(id);
        Ok(())
    }
}

pub fn check_policy(policy: Limits, steps: impl IntoIterator<Item = (u8, u64)>) {
    let mut model = Model::default();
    let mut counts = Counts::default();
    let mut identities = [0; 4];
    let active = State::Active {
        seq: 0,
        ek: None,
        leaf_hash: [0; 64],
    };
    for (op, now) in steps {
        let id = op & 3;
        let revoke = op & 4 != 0;
        let current = (op & 8 != 0).then_some(&active);
        let class = Class::classify(revoke, current);
        let priority = op & 12 == 12;
        assert_eq!(class == Class::ActiveRevoke, priority);
        assert_eq!(class == Class::Publish, !revoke);
        counts.identity = identities[usize::from(id)];
        let actual = policy.admit(class, now, counts);
        assert_eq!(actual.map(|_| ()), model.charge(policy, now, id, priority));
        if let Ok(next) = actual {
            if next.through != counts.through {
                identities.fill(0);
            }
            counts = next;
            identities[usize::from(id)] = next.identity;
        }
        assert_eq!(counts.total as usize, model.accepted.len());
        for (i, &n) in identities.iter().enumerate() {
            assert_eq!(
                n as usize,
                model
                    .accepted
                    .iter()
                    .filter(|&&id| usize::from(id) == i)
                    .count()
            );
        }
    }
}

fn raw(op: u8) -> Vec<u8> {
    let mut bytes = match usize::from(op & 15) {
        i @ 0..=8 => HISTORY.entries[i].clone(),
        9 => EVENTS[0].clone(),  // signing only
        10 => EVENTS[2].clone(), // enable encryption
        11 => EVENTS[3].clone(), // retire encryption
        12 => HISTORY.entries[0].clone(),
        13 => HISTORY.entries[1].clone(),
        14 => HISTORY.entries[7].clone(),
        _ => HISTORY.entries[8].clone(),
    };
    if op & 16 != 0 {
        *bytes.last_mut().unwrap() ^= 1;
    }
    bytes
}

fn status(error: log::Error) -> (u16, u64) {
    match error {
        log::Error::Event(actual_trash_keys::Error::Conflict) => (409, 0),
        log::Error::Event(_) => (400, 0),
        e => panic!("unexpected protocol error: {e}"),
    }
}

pub fn check_recovery(policy_limits: Limits, steps: &[(u8, u8)]) -> Vec<(u16, u64, u64)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut disk = LogStore::create(&path, &DATA.log, policy()).unwrap();
    let mut model = Model::default();
    let mut log = Store::default();
    let mut trace = Vec::new();
    for &(op, time) in steps {
        if op & 128 != 0 {
            drop(disk);
            disk = LogStore::open(&path, &DATA.log, policy()).unwrap();
        }
        let now = u64::from(time);
        let bytes = raw(op);
        let expected = match Submission::prepare(&bytes, |id| log.identities.get(&id)) {
            Err(e) => status(e),
            Ok(verified) => {
                let id = verified.identity();
                let priority =
                    Event::parse(&bytes).unwrap().is_revoke() && log.identities.contains_key(&id);
                match model.charge(policy_limits, now, u8::from(id == HISTORY.owner), priority) {
                    Ok(()) => {
                        log.commit(verified, true).unwrap();
                        (200, 0)
                    }
                    Err(delay) => (429, delay),
                }
            }
        };
        let result = disk
            .prepare(&bytes)
            .and_then(|s| disk.commit_limited(s, policy_limits, || now));
        let actual = match result {
            Ok(()) => (200, 0),
            Err(Error::RateLimited(delay)) => (429, delay),
            Err(Error::Log(e)) => status(e),
            Err(e) => panic!("unexpected log storage error: {e}"),
        };
        assert_eq!(actual, expected);
        let head = disk.frontier().unwrap();
        assert_eq!(head, log.frontier);
        for id in [HISTORY.owner, HISTORY.peer] {
            assert_eq!(disk.identity(id).unwrap().as_ref(), log.identities.get(&id));
        }
        trace.push((actual.0, actual.1, head.size()));
    }
    trace
}
