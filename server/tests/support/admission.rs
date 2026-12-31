//! Independent admission windows, ordered occurrences and quorum checks shared
//! by the server properties and fuzz targets.
use crate::{
    key_events::{CLIENT, HISTORY, vector::mldsa_sign_with_rnd},
    storage::{LOG, config, signed},
};
use actual_trash_keys::{
    Event, Identity, SigningRequest, VerifyingKey87,
    certificate::Body,
    directory::Directory,
    tlog::{Frontier, leaf_hash},
};
use actual_trash_server::{
    Error,
    storage::log::{Config, Limits, Log},
};
use std::{collections::BTreeMap, fs, num::NonZeroU32, path::Path, sync::LazyLock};
use verified_garbage::mldsa87::SigningKey87;

// Capture each fixed initial state once. Each schedule opens its own pair
// of complete files and exercises the production commit path after that.
struct Image {
    db: Vec<u8>,
    record: Vec<u8>,
}

impl Image {
    fn capture(setup: impl FnOnce(&Config)) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        config.initialize().unwrap();
        setup(&config);
        Self {
            db: fs::read(config.db).unwrap(),
            record: fs::read(config.independent).unwrap(),
        }
    }

    fn restore(&self, root: &Path) -> Config {
        let config = config(root);
        fs::write(&config.db, &self.db).unwrap();
        fs::write(&config.independent, &self.record).unwrap();
        config
    }
}

static EMPTY: LazyLock<Image> = LazyLock::new(|| Image::capture(|_| ()));

pub fn limits(global: u8, individual: u8, width: u32) -> Limits {
    Limits {
        window_seconds: NonZeroU32::new(width).unwrap(),
        publications: NonZeroU32::new(global.into()),
        revocations: NonZeroU32::new(global.into()),
        per_identity: NonZeroU32::new(individual.into()),
        per_ip: None,
    }
}

#[derive(Default)]
struct Window {
    epoch: u64,
    accepted: Vec<Identity>,
}

impl Window {
    // Keep a list of successful admissions, independently for each lane.
    fn charge(&mut self, policy: Limits, now: u64, event: Event<'_>) -> Result<(), u64> {
        let limit = if event.is_revoke() {
            policy.revocations
        } else {
            policy.publications
        };
        if limit.is_none() && policy.per_identity.is_none() {
            return Ok(());
        }
        let width = u64::from(policy.window_seconds.get());
        if now / width > self.epoch {
            self.epoch = now / width;
            self.accepted.clear();
        }
        let id = event.identity();
        let used = self.accepted.iter().filter(|&&i| i == id).count();
        if limit.is_some_and(|n| self.accepted.len() >= n.get() as usize)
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

#[derive(Default)]
struct Admissions {
    windows: [Window; 2],
    entries: Vec<Vec<u8>>,
}

impl Admissions {
    fn submit(
        &mut self,
        disk: &Log,
        policy: Limits,
        now: u64,
        raw: &[u8],
        valid: bool,
    ) -> (u16, u64, u64) {
        let event = Event::parse(raw).and_then(Event::verify);
        assert_eq!(event.is_ok(), valid);
        let size = self.entries.len() as u64;
        let Ok(verified) = event else {
            return (400, 0, size);
        };
        let actual = disk.admit(&verified, policy, now);
        if let Some(index) = self.entries.iter().position(|prior| prior == raw) {
            assert_eq!(actual.unwrap(), index as u64);
            return (200, 0, size);
        }
        let event = verified.event();
        match self.windows[usize::from(event.is_revoke())].charge(policy, now, event) {
            Ok(()) => {
                assert_eq!(actual.unwrap(), size);
                self.entries.push(raw.to_vec());
                (200, 0, size + 1)
            }
            Err(delay) => {
                assert!(matches!(actual, Err(Error::RateLimited(n)) if n==delay));
                (429, delay, size)
            }
        }
    }

    fn check(&self, config: &Config, disk: Log) {
        assert!(disk.snapshot().unwrap().is_none());
        drop(disk);
        let report = config.audit(None).unwrap();
        assert_eq!(report.admitted, self.entries.len() as u64);
        assert_eq!(report.published, None);
        assert_eq!(report.pending, Some(0));
    }
}

// Four identities, both event types and two independently signed encodings
// of each proposal. Repeated steps also exercise exact-byte deduplication.
static POLICY: LazyLock<[Vec<u8>; 16]> = LazyLock::new(|| {
    std::array::from_fn(|i| {
        let key = SigningKey87::from_seed(&[40 + (i as u8 & 3); 32]).unwrap();
        let request = if i & 4 != 0 {
            SigningRequest::revoke(key.verifying_key())
        } else {
            SigningRequest::publish(key.verifying_key(), None, None).unwrap()
        };
        let signature =
            mldsa_sign_with_rnd(&key, request.context(), request.message(), &[i as u8; 32]);
        request.finish(&signature).unwrap()
    })
});

pub fn check_policy(policy: Limits, steps: impl IntoIterator<Item = (u8, u64)>) {
    let mut steps = steps.into_iter().peekable();
    if steps.peek().is_none() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let disk = Log::open(EMPTY.restore(dir.path())).unwrap();
    let mut model = Admissions::default();
    for (op, now) in steps {
        model.submit(&disk, policy, now, &POLICY[usize::from(op & 15)], true);
    }
    assert!(disk.snapshot().unwrap().is_none());
}

fn raw(op: u8) -> Vec<u8> {
    let mut bytes = match op & 15 {
        0 | 2 | 12 => HISTORY[1].clone(),
        1 | 13 => CLIENT.bytes_vec("peer_publish"),
        3 => HISTORY[10].clone(),
        4 => vec![255],
        5 => HISTORY[4].clone(),
        6 => HISTORY[6].clone(),
        7 | 14 => CLIENT.bytes_vec("peer_revoke"),
        8 | 15 => HISTORY[11].clone(),
        9 => HISTORY[0].clone(),
        10 => HISTORY[2].clone(),
        11 => HISTORY[3].clone(),
        _ => unreachable!(),
    };
    if op & 16 != 0 {
        *bytes.last_mut().unwrap() ^= 1;
    }
    bytes
}

pub fn check_recovery(policy: Limits, steps: &[(u8, u8)]) -> Vec<(u16, u64, u64)> {
    if steps.is_empty() {
        return Vec::new();
    }
    let dir = tempfile::tempdir().unwrap();
    let config = EMPTY.restore(dir.path());
    let mut disk = Log::open(config.clone()).unwrap();
    let mut model = Admissions::default();
    let mut trace = Vec::new();
    for &(op, time) in steps {
        if op & 128 != 0 {
            drop(disk);
            disk = Log::open(config.clone()).unwrap();
        }
        trace.push(model.submit(
            &disk,
            policy,
            u64::from(time),
            &raw(op),
            op & 16 == 0 && op & 15 != 4,
        ));
    }
    model.check(&config, disk);
    trace
}

pub fn check_admission(ops: &[u8]) {
    if ops.is_empty() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = EMPTY.restore(dir.path());
    let disk = Log::open(config.clone()).unwrap();
    let mut model = Admissions::default();
    for &op in ops {
        let mut bytes = if op & 64 == 0 {
            HISTORY[usize::from(op & 15) % HISTORY.len()].clone()
        } else {
            raw(op & 15)
        };
        if op & 16 != 0 {
            *bytes.last_mut().unwrap() ^= 1;
        }
        if op & 128 != 0 {
            if op & 1 == 0 {
                bytes.push(0);
            } else {
                bytes.pop();
            }
        }
        let valid = op & (16 | 128) == 0 && !(op & 64 != 0 && op & 15 == 4);
        let status = model.submit(&disk, Limits::default(), 0, &bytes, valid);
        if op & 32 != 0 {
            assert_eq!(
                model.submit(&disk, Limits::default(), 1, &bytes, valid),
                status
            );
        }
    }
    model.check(&config, disk);
}

static PENDING: LazyLock<Image> = LazyLock::new(|| {
    Image::capture(|config| {
        let log = Log::open(config.clone()).unwrap();
        let genesis = log.prepare(&LOG, false).unwrap().unwrap();
        for (i, witness) in config.witnesses.iter().take(config.threshold).enumerate() {
            let id = Identity::from(witness);
            assert!(
                log.collect(&genesis.body, id, &signed(&genesis.body, i as u8 + 1, 0))
                    .unwrap()
            );
        }
        for raw in &HISTORY[..2] {
            let event = Event::parse(raw).unwrap().verify().unwrap();
            log.admit(&event, Limits::default(), 0).unwrap();
        }
        log.prepare(&LOG, false).unwrap().unwrap();
    })
});

/// Mix valid, damaged, misattributed, repeated and late replies with restarts
/// and retries. The signed prefix contains competing initial publications.
pub fn check_publication(ops: &[u8]) {
    if ops.is_empty() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = PENDING.restore(dir.path());
    let pins = config.pins().unwrap();
    let mut log = Log::open(config.clone()).unwrap();
    let genesis = Body::genesis(&config.log);
    let mut frontier = Frontier::default();
    let mut directory = Directory::default();
    for raw in &HISTORY[..2] {
        let verified = Event::parse(raw).unwrap().verify().unwrap();
        frontier.append(leaf_hash(raw)).unwrap();
        directory.append(&verified).unwrap();
    }
    let round = log.prepare(&LOG, false).unwrap().unwrap();
    assert_eq!(
        round.body,
        Body::from_replay(Identity::from(&config.log), &frontier, &directory).unwrap()
    );
    let request = log.request(&round, None, false).unwrap().unwrap();
    let mut seen = BTreeMap::<Identity, u64>::new();
    for &op in ops {
        match (op >> 2) & 7 {
            0..=3 => {
                let i = usize::from(op & 3);
                let key = &config.witnesses[i % 3];
                let id = if i == 3 {
                    Identity::from(&config.log)
                } else {
                    Identity::from(key)
                };
                let time = u64::from(op >> 4);
                let body = if op & 4 == 0 { &round.body } else { &genesis };
                let mut bytes = signed(body, (i % 3) as u8 + 1, time);
                if op & 8 != 0 {
                    bytes[usize::from(op)] ^= 1;
                }
                let valid = i != 3 && op & 12 == 0;
                assert_eq!(log.collect(&round.body, id, &bytes).unwrap(), valid);
                if valid {
                    let max = seen.entry(id).or_default();
                    *max = (*max).max(time);
                }
            }
            4 | 5 => {
                let probe = op & 4 != 0;
                let wire = log
                    .request(&round, Some(u64::from(op >> 5)), probe)
                    .unwrap();
                if seen.len() >= config.threshold {
                    assert!(wire.is_none());
                } else if probe {
                    let wire = wire.unwrap();
                    assert_eq!(&wire[..8], &round.body.tree_size().to_be_bytes());
                    assert_eq!(&wire[8..], &request[8..wire.len()]);
                    assert_eq!(
                        wire.len(),
                        8 + round.body.encoded_len() + VerifyingKey87::SIGNATURE_SIZE + 1
                    );
                } else {
                    assert_eq!(wire.unwrap(), request);
                }
            }
            6 => {
                drop(log);
                log = Log::open(config.clone()).unwrap();
            }
            _ => {
                assert_eq!(
                    log.prepare(&LOG, true).unwrap().unwrap().renewal,
                    seen.len() >= config.threshold
                );
            }
        }
        let published = seen.len() >= config.threshold;
        let current = log.snapshot().unwrap().unwrap();
        if published {
            assert_eq!(current.body(), &round.body);
            let cert = pins.verify(current.certificate()).unwrap();
            let actual = cert
                .replies()
                .iter()
                .map(|(&id, sig)| (id, sig.timestamp()))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(actual, seen);
            assert_eq!(current.interval(0, 2).unwrap(), HISTORY[..2].concat());
        } else {
            assert_eq!(current.body(), &genesis);
            let pending = log.prepare(&LOG, false).unwrap().unwrap();
            assert_eq!(pending.signed, seen.keys().copied().collect());
            assert_eq!(
                log.request(&pending, None, false).unwrap().unwrap(),
                request
            );
        }
    }
}
