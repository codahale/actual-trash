//! Independent snapshot mutations and restart models shared with libFuzzer.
use crate::key_events::{HISTORY, certificates, vector::Vector};
use actual_trash_client::thin::{ClientStore, Deployment, Error};
use actual_trash_keys::{Identity, leaf_hash, tlog::Frontier};
use std::{collections::BTreeMap, fs, io::Write, path::Path, sync::LazyLock};
use tempfile::{NamedTempFile, tempdir};
use verified_garbage::hashes::sha512::Sha512;

pub const LOCAL: Vector = Vector(include_str!("../../../vectors/client-local.txt"));
pub const BACKUPS: Vector = Vector(include_str!("../../../vectors/authorizations.txt"));

pub fn owner() -> Identity {
    Identity::from_bytes(LOCAL.bytes("owner"))
}

pub fn contact() -> Identity {
    Identity::from_bytes(LOCAL.bytes("contact"))
}

pub fn event(index: usize) -> &'static [u8] {
    &HISTORY[[1, 4, 5, 11][index]]
}

pub fn deployment(directory: &str) -> Deployment<'_> {
    Deployment {
        log: (&certificates::LOG, "http://log.test"),
        witnesses: certificates::KEYS.iter().collect(),
        threshold: 3,
        faults: 1,
        directories: vec![directory],
    }
}

pub fn pins() -> Deployment<'static> {
    deployment("http://dir.test")
}

pub fn create(path: &Path) -> ClientStore<'static> {
    let mut store = ClientStore::create(path, pins()).unwrap();
    store.register_own(owner()).unwrap();
    store
}

pub fn reopen(path: &Path) -> ClientStore<'static> {
    ClientStore::open(path, pins()).unwrap()
}

pub fn frontier(size: usize) -> Frontier {
    let mut f = Frontier::default();
    for i in 0..size {
        f.append(leaf_hash(event(i))).unwrap();
    }
    f
}

pub static CHECKPOINTS: LazyLock<[Vec<u8>; 4]> =
    LazyLock::new(|| std::array::from_fn(|i| LOCAL.bytes_vec(&format!("checkpoint_{}", i + 1))));

/// Reframe a trusted test payload, independently reproducing the checksum.
/// The replaceable certificate and frontier are outside the durable records.
#[derive(Clone)]
pub struct Fixture {
    pub header: Vec<u8>,
    pub payload: Vec<u8>,
    pub intent: Vec<u8>,
    pub certificate: Vec<u8>,
    pub roots: Vec<u8>,
}

impl Fixture {
    pub fn read(path: &Path) -> Self {
        let bytes = fs::read(path.join("profile")).unwrap();
        let mut input = bytes.as_slice();
        let header = input.split_off(..5 + 64 + 16).unwrap().to_vec();
        assert_eq!(&header[..5], b"ATTC\x01");
        let len = |data: &mut &[u8]| {
            u64::from_be_bytes(data.split_off(..8).unwrap().try_into().unwrap()) as usize
        };
        let size = len(&mut input);
        let payload = input.split_off(..size).unwrap().to_vec();
        let size = len(&mut input);
        let intent = input.split_off(..size).unwrap().to_vec();
        let size = len(&mut input);
        let hashes = input.split_off(..128).unwrap();
        let certificate = input.split_off(..size).unwrap().to_vec();
        let roots = input.to_vec();
        assert_eq!(&hashes[..64], &Sha512::digest(&certificate));
        let fixture = Self {
            header,
            payload,
            intent,
            certificate,
            roots,
        };
        assert_eq!(fixture.encode(), bytes);
        fixture
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.clone();
        for field in [&self.payload, &self.intent] {
            out.extend((field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        out.extend((self.certificate.len() as u64).to_be_bytes());
        out.extend(Sha512::digest(&self.certificate));
        out.extend(Sha512::digest(&out));
        out.extend_from_slice(&self.certificate);
        out.extend_from_slice(&self.roots);
        out
    }

    pub fn save(&self, path: &Path) {
        for (name, contents) in [("lock", Vec::new()), ("profile", self.encode())] {
            let mut file = NamedTempFile::new_in(path).unwrap();
            file.write_all(&contents).unwrap();
            file.persist(path.join(name)).unwrap();
        }
    }
}

static TEMPLATE: LazyLock<Fixture> = LazyLock::new(|| {
    let dir = tempdir().unwrap();
    let path = dir.path().join("profile");
    let mut store = create(&path);
    store.pin_contact("peer", contact()).unwrap();
    store
        .import_authorizations(owner(), &BACKUPS.bytes_vec("initial"))
        .unwrap();
    store
        .restore_pin(&CHECKPOINTS[0], Some(frontier(1)))
        .unwrap();
    Fixture::read(&path)
});

pub fn check_records(input: &[u8]) {
    let (&op, data) = input.split_first().unwrap_or((&0, &[]));
    let mode = op % 16;
    let mut f = TEMPLATE.clone();
    // Header with a saved size, one nickname, no revocations, one uncovered
    // contact, no shared certificates, one recovering owner and one hash.
    const CONTACT: usize = 10 + 8 + 8 + 4 + 64 + 8 + 8;
    const OWNER: usize = CONTACT + 64 + 4 + 8 + 8;
    const PENDING: usize = OWNER + 64 + 4 + 8;
    const AUTHORIZED_ENCRYPTION: usize = PENDING + 8 + 1;
    const FLAGS: usize = AUTHORIZED_ENCRYPTION + 1 + 8 + 64;
    assert_eq!(f.payload[AUTHORIZED_ENCRYPTION], 0);
    assert_eq!(f.payload[FLAGS], 1);
    let value = data
        .iter()
        .take(8)
        .fold(0u64, |acc, &n| acc << 8 | u64::from(n));
    let damage = |bytes: &mut [u8]| {
        let pos = value as usize % bytes.len();
        for (byte, mask) in bytes[pos..].iter_mut().zip(data.iter().copied().chain([1])) {
            *byte ^= mask.max(1);
        }
    };
    match mode {
        0 => f.payload.truncate(value as usize % f.payload.len()),
        1 => damage(&mut f.certificate),
        2 => damage(&mut f.roots),
        3 => damage(&mut f.header[5..69]),
        4 => f.payload[1..9].copy_from_slice(&value.max(2).to_be_bytes()),
        5 => f.payload[9] = op.max(2),
        6 => f.payload[10..18].fill(255),
        7 => damage(&mut f.payload[CONTACT..CONTACT + 64]),
        8 => f.payload[PENDING..PENDING + 8].copy_from_slice(&value.max(2).to_be_bytes()),
        9 => f.payload[FLAGS] = 0b101,
        10 => f.payload[FLAGS] = 0b010,
        11 => {
            f.intent.push(0xff); // unknown recovery intent
            f.intent.extend(data);
        }
        12 | 13 => {
            f.intent.push(1);
            f.intent.extend(event(3));
            if mode == 13 {
                damage(&mut f.intent[1..]);
            }
        }
        14 => f.payload.extend(data.iter().copied().chain([0])),
        _ => {}
    }
    let dir = tempdir().unwrap();
    f.save(dir.path());
    let result = ClientStore::open(dir.path(), pins());
    match mode {
        1 | 4 => {
            let mut store = result.unwrap();
            assert!(store.checkpoint().is_none());
            store.authorize_pin_reset().unwrap();
            assert!(reopen(dir.path()).owners()[&owner()].recovery);
        }
        2 | 12 | 13 | 15 => {
            let store = result.unwrap();
            assert_eq!(store.checkpoint().unwrap(), &CHECKPOINTS[0]);
            assert_eq!(store.revocation(owner()), (mode == 12).then(|| event(3)));
            assert_eq!(
                store.export_authorizations(owner()).unwrap(),
                BACKUPS.bytes_vec("initial")
            );
            assert!(Fixture::read(dir.path()).intent.is_empty());
        }
        3 => assert!(matches!(result, Err(Error::Configuration))),
        _ => assert!(
            matches!(result, Err(Error::Corrupt)),
            "mode {mode} {:?}",
            result.err()
        ),
    }
}

/// Replay a model of loss of the pin, failed restoration and out-of-band
/// revocation. Neither pin recovery path may drop independent owner state.
pub fn check_recovery(ops: &[u8]) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let mut highest = None;
    let mut lost = false;
    let mut reset = false;
    let mut revoked = false;
    let mut backup = BACKUPS.bytes_vec("empty");
    for (step, &op) in ops.iter().enumerate() {
        let index = usize::from(op >> 4) % CHECKPOINTS.len();
        match op % 8 {
            0 | 1 => {
                let roots = (op & 1 == 1).then(|| frontier(index + 1));
                let result = store.restore_pin(&CHECKPOINTS[index], roots);
                if highest.is_some_and(|n| n != index) {
                    assert!(matches!(result, Err(Error::InvalidBackup)));
                } else {
                    result.unwrap();
                    highest = Some(index);
                    lost = false;
                    reset = false;
                }
            }
            2 if highest.is_some() && !lost => {
                let mut bytes = fs::read(path.join("profile")).unwrap();
                let snapshot = Fixture::read(&path);
                bytes.truncate(bytes.len() - snapshot.roots.len() - snapshot.certificate.len());
                fs::write(path.join("profile"), bytes).unwrap();
                store = reopen(&path);
                lost = true;
            }
            3 => {
                let result = store.authorize_pin_reset();
                assert_eq!(result.is_ok(), lost && !reset);
                reset |= lost;
            }
            4 => {
                let mut damage = CHECKPOINTS[index].clone();
                *damage.last_mut().unwrap() ^= 1;
                assert!(store.restore_pin(&damage, None).is_err());
            }
            5 => {
                store.import_revoke(event(3)).unwrap();
                revoked = true;
            }
            6 => {
                backup = BACKUPS.bytes_vec("initial");
                store.import_authorizations(owner(), &backup).unwrap();
            }
            _ => store.begin_recovery(owner()).unwrap(),
        }
        if op & 128 != 0 || step + 1 == ops.len() {
            store = reopen(&path);
        }
        let expected = highest.filter(|_| !lost).map(|n| CHECKPOINTS[n].as_slice());
        assert_eq!(store.checkpoint(), expected);
        assert_eq!(store.revocation(owner()), revoked.then(|| event(3)));
        assert_eq!(store.export_authorizations(owner()).unwrap(), backup);
        assert!(store.owners()[&owner()].restricted());
    }
}

/// Interleave two writers. A stale writer cannot install a different
/// nickname, overlook a revocation, or undo a local removal.
pub fn check_state(ops: &[u8]) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let mut names = BTreeMap::new();
    let mut revoked = false;
    for (step, &op) in ops.iter().enumerate() {
        let name = ["A", "a", "B", "Zoë"][usize::from((op >> 2) & 3)];
        let id = if op & 16 == 0 { owner() } else { contact() };
        let mut previous = (op & 32 != 0).then(|| reopen(&path));
        let changed = match op % 4 {
            0 | 1 => {
                let expected = names.get(name).is_none_or(|&old| old == id);
                assert_eq!(store.pin_contact(name, id).is_ok(), expected);
                if expected {
                    names.insert(name.to_owned(), id);
                }
                expected
            }
            2 => {
                let expected = names.get(name) == Some(&id);
                assert_eq!(store.remove_contact(name, id).is_ok(), expected);
                if expected {
                    names.remove(name);
                }
                expected
            }
            _ => {
                store.import_revoke(event(3)).unwrap();
                revoked = true;
                true
            }
        };
        if let Some(other) = previous.as_mut() {
            if changed {
                assert!(matches!(other.pin_contact("stale", id), Err(Error::Stale)));
            } else {
                assert_eq!(
                    other.export_authorizations(owner()).unwrap(),
                    BACKUPS.bytes_vec("empty")
                );
            }
        }
        if op & 128 != 0 || step + 1 == ops.len() {
            store = reopen(&path);
        }
        assert_eq!(store.contacts(), &names);
        for id in [owner(), contact()] {
            assert_eq!(
                store.contact(id).is_some(),
                names.values().any(|&n| n == id)
            );
        }
        assert_eq!(store.revocation(owner()), revoked.then(|| event(3)));
    }
}
