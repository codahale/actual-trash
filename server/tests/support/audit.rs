//! Offline audit cases shared by the server property tests and fuzz targets.

use crate::key_events::{
    CLIENT, HISTORY,
    certificates::{self, DATA},
    vector::mldsa_sign_with_rnd,
};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, CosignResponse},
    directory::Directory,
    tlog::{Frontier, leaf_hash},
};
use actual_trash_server::storage::log::{Config, Limits, Log, Report};
use std::{fs, path::Path, sync::LazyLock};
use verified_garbage::mldsa87::SigningKey87;

pub static LOG: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&DATA.bytes("log_seed")).unwrap());
static WITNESSES: LazyLock<[SigningKey87; 4]> = LazyLock::new(|| {
    std::array::from_fn(|i| SigningKey87::from_seed(&DATA.bytes(&format!("w{i}_seed"))).unwrap())
});
static REFERENCE: LazyLock<Vec<Vec<u8>>> = LazyLock::new(certificates::history);
static ARCHIVED: LazyLock<[Vec<u8>; 6]> =
    LazyLock::new(|| std::array::from_fn(|n| certificate(&certificates::expected(n))));

pub fn config(root: &Path) -> Config {
    Config {
        db: root.join("log.db"),
        independent: root.join("record"),
        log: certificates::LOG.clone(),
        witnesses: certificates::KEYS.to_vec(),
        threshold: 3,
        faults: 1,
    }
}

pub fn reply(body: &Body, index: usize, time: u64) -> (Identity, Vec<u8>) {
    let key = &WITNESSES[index];
    let mut raw = time.to_be_bytes().to_vec();
    let sig = mldsa_sign_with_rnd(
        key,
        Body::WITNESS_CONTEXT,
        &body.timestamped(time),
        &[0; 32],
    );
    raw.extend_from_slice(sig.as_slice());
    (Identity::from(key.verifying_key()), raw)
}

pub fn certificate(body: &Body) -> Vec<u8> {
    // Independent evidence can use a different log signature and subset.
    let sig = mldsa_sign_with_rnd(&LOG, Body::LOG_CONTEXT, &body.encode(), &[0; 32]);
    let evidence = [1, 2, 3].map(|i| reply(body, i, 1));
    let replies = evidence
        .iter()
        .map(|(id, raw)| (*id, CosignResponse::parse(raw).unwrap()))
        .collect();
    certificates::pins().assemble(body, &sig, &replies).unwrap()
}

pub fn admit(log: &Log, raw: &[u8]) -> u64 {
    let verified = Event::parse(raw).unwrap().verify().unwrap();
    log.admit(&verified, Limits::default(), 0).unwrap()
}

pub fn advance(log: &Log, size: usize, replies: usize) {
    let round = log.prepare(&LOG, false).unwrap().unwrap();
    assert_eq!(round.body, certificates::expected(size));
    for i in 0..replies {
        let (id, raw) = reply(&round.body, i, 1);
        assert!(log.collect(&round.body, id, &raw).unwrap());
    }
}

// Build each state once. Test cases copy only closed databases and never
// depend on filesystem timing or the physical placement of SQLite pages.
struct Image {
    database: Vec<u8>,
    record: Vec<u8>,
    report: Report,
}

impl Image {
    fn capture(
        config: &Config,
        log: Log,
        admitted: u64,
        published: Option<u64>,
        pending: Option<u64>,
    ) -> Self {
        drop(log);
        Self {
            database: fs::read(&config.db).unwrap(),
            record: fs::read(&config.independent).unwrap(),
            report: Report {
                admitted,
                published,
                pending,
            },
        }
    }

    fn install(&self, config: &Config, record: &[u8]) {
        fs::write(&config.db, &self.database).unwrap();
        fs::write(&config.independent, record).unwrap();
    }
}

static IMAGES: LazyLock<[Image; 5]> = LazyLock::new(|| {
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    let raw = &*REFERENCE;
    c.initialize().unwrap();
    let open = || Log::open(c.clone()).unwrap();
    let genesis = Image::capture(&c, open(), 0, None, Some(0));
    let log = open();
    advance(&log, 0, 1);
    assert_eq!(admit(&log, &raw[0]), 0);
    let pending_genesis = Image::capture(&c, log, 1, None, Some(0));
    let log = open();
    advance(&log, 0, 3);
    assert_eq!(admit(&log, &raw[1]), 1);
    advance(&log, 2, 1);
    assert_eq!(admit(&log, &raw[2]), 2);
    let first = Image::capture(&c, log, 3, Some(0), Some(2));
    let log = open();
    advance(&log, 2, 3);
    advance(&log, 3, 2);
    assert_eq!(admit(&log, &raw[3]), 3);
    assert_eq!(admit(&log, &raw[4]), 4);
    let second = Image::capture(&c, log, 5, Some(2), Some(3));
    let log = open();
    advance(&log, 3, 3);
    advance(&log, 5, 3);
    let latest = Image::capture(&c, log, 5, Some(5), None);
    [genesis, pending_genesis, first, second, latest]
});

/// Vary the selected reservation, independent record, policy and retained
/// certificate. An audit must never repair an interrupted write.
pub fn check_snapshot([prefix, round, evidence, fault, hi, lo]: [u8; 6]) {
    let dir = tempfile::tempdir().unwrap();
    let mut c = config(dir.path());
    let which = usize::from(prefix) % IMAGES.len();
    let image = &IMAGES[which];
    let offset = usize::from(u16::from_be_bytes([hi, lo]));
    let mut record = image.record.clone();
    let mut retained = match evidence % 6 {
        0 => None,
        1 => Some(DATA.bytes_vec("quorum_0")),
        2 => Some(DATA.bytes_vec("all_0")),
        3 => Some(DATA.bytes_vec("quorum_12")),
        _ => Some(ARCHIVED[usize::from(round) % ARCHIVED.len()].clone()),
    };
    let damage = fault % 12;
    let n = record.len();
    match damage {
        0..=3 => (),
        4 => record[offset % n] ^= 1 << (hi & 7),
        5 => record.truncate(offset % n),
        6 => record.push(lo),
        7 => record.rotate_left(n / 2),
        8 => {
            let other = (which + 1 + usize::from(round) % (IMAGES.len() - 1)) % IMAGES.len();
            record.clone_from(&IMAGES[other].record);
        }
        9 => c.threshold = 4,
        _ => {
            let cert = retained.get_or_insert_with(|| DATA.bytes_vec("all_0"));
            let at = offset % cert.len();
            if damage == 10 {
                cert.truncate(at);
            } else {
                cert[at] ^= 1 << (hi & 7);
            }
        }
    }
    image.install(&c, &record);
    let valid = damage <= 3
        && retained.as_ref().is_none_or(|bytes| {
            let size = u64::from_be_bytes(bytes[64..72].try_into().unwrap());
            image.report.published.is_some_and(|n| n >= size)
        });
    let result = c.audit(retained.as_deref());
    assert_eq!(fs::read(&c.independent).unwrap(), record);
    if valid {
        assert_eq!(result.unwrap(), image.report);
    } else {
        assert!(
            result.is_err(),
            "accepted snapshot {which}, damage {damage}, evidence {evidence}"
        );
    }
}

/// Build a signed candidate history in memory. Check the real offline
/// replay against the exact raw prefix, including correctly signed forks.
pub fn check_replay(ops: &[u8]) {
    let reference = &REFERENCE[..5];
    let mut admitted = Vec::new();
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    for &op in ops {
        let mut raw = match usize::from(op & 15) {
            i @ 0..12 => HISTORY[i].clone(),
            12 => CLIENT.bytes_vec("peer_publish"),
            13 => CLIENT.bytes_vec("peer_revoke"),
            14 => reference[admitted.len() % reference.len()].clone(),
            _ => admitted
                .last()
                .cloned()
                .unwrap_or_else(|| reference[0].clone()),
        };
        let fault = (op >> 4) & 7;
        match fault {
            1 => *raw.last_mut().unwrap() ^= 1,
            2 => raw.truncate(raw.len() - 1),
            3 => raw.push(0),
            4 => raw.truncate(usize::from(op >> 7) * 3),
            5 => raw[0] = 255,
            _ => (),
        }
        let verified = Event::parse(&raw).and_then(Event::verify);
        if (1..=5).contains(&fault) {
            assert!(verified.is_err());
        } else if !admitted.contains(&raw) {
            tree.append(&verified.unwrap()).unwrap();
            frontier.append(leaf_hash(&raw)).unwrap();
            admitted.push(raw);
        }
    }
    let body = Body::from_replay(Identity::from(&*certificates::LOG), &frontier, &tree).unwrap();
    let evidence = certificate(&body);
    let dir = tempfile::tempdir().unwrap();
    let c = config(dir.path());
    let image = IMAGES.last().unwrap();
    image.install(&c, &image.record);
    let result = c.audit(Some(&evidence));
    if reference.starts_with(&admitted) {
        assert_eq!(result.unwrap(), image.report);
    } else {
        assert!(result.is_err());
    }
}
