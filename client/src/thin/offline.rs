//! Persisted, independently signed test profiles and controls shared by
//! property tests and the offline message and signature fuzzers.

use super::vector::Vector;
use super::{
    ClientStore, Coverage, Deployment, Entry, Freshness, Owner, Pin, Profile, Receiver,
    SavedSigner, Status,
};
use crate::{Error, KeyUse, Messages, Mode, Outcome, Sender, Signers};
use actual_trash_keys::{
    Event, Identity,
    certificate::{Body, CosignResponse},
    directory::{Directory, Effect},
    tlog::{Frontier, leaf_hash},
};
use actual_trash_messages::{DecapsulationKey1024, SigningKey87};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    ops::Deref,
    rc::Rc,
    sync::LazyLock,
};
use zeroize::Zeroizing;

pub(super) const KEYS: Vector = Vector(include_str!("../../../vectors/keys.txt"));
const EVENTS: Vector = Vector(include_str!("../../../vectors/key-events.txt"));
const CLIENT: Vector = Vector(include_str!("../../../vectors/client.txt"));
pub(super) const VECTOR: Vector = Vector(include_str!("../../../vectors/client-messages.txt"));
const EMPTY: Vector = Vector(include_str!("../../../vectors/sign-0.txt"));
const MULTI: Vector = Vector(include_str!("../../../vectors/sign-1048577.txt"));

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[33; 32]).unwrap());
static WITNESS: LazyLock<SigningKey87> =
    LazyLock::new(|| SigningKey87::from_seed(&[35; 32]).unwrap());

fn deployment() -> Deployment<'static> {
    Deployment {
        log: (LOG.verifying_key(), "https://log.test"),
        witnesses: vec![WITNESS.verifying_key()],
        threshold: 1,
        faults: 0,
        directories: vec!["https://directory.test"],
    }
}

#[cfg(test)]
pub(super) fn signer() -> &'static SigningKey87 {
    static KEY: LazyLock<SigningKey87> =
        LazyLock::new(|| SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap());
    &KEY
}
pub(super) static FRAME: LazyLock<Vec<u8>> = LazyLock::new(|| VECTOR.bytes_vec("message"));
pub(super) static BODY: LazyLock<Vec<u8>> = LazyLock::new(|| VECTOR.bytes_vec("plaintext"));

pub(super) struct History {
    pub owner: Identity,
    pub peer: Identity,
    pub entries: Vec<Vec<u8>>,
}
pub(super) static HISTORY: LazyLock<History> = LazyLock::new(|| History {
    owner: Identity::from_bytes(KEYS.bytes("id")),
    peer: Identity::from_bytes(CLIENT.bytes("peer_id")),
    entries: vec![
        EVENTS.bytes_vec("initial"),
        CLIENT.bytes_vec("peer_publish"),
        EVENTS.bytes_vec("initial"),
        EVENTS.bytes_vec("wrong_previous"),
        EVENTS.bytes_vec("skipped"),
        EVENTS.bytes_vec("rotate"),
        EVENTS.bytes_vec("reuse"),
        CLIENT.bytes_vec("peer_revoke"),
        EVENTS.bytes_vec("revoke"),
    ],
});

fn certified(tree: &Directory, frontier: Frontier) -> Pin {
    let body = Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, tree).unwrap();
    let signature = LOG.sign(&body.encode(), Body::LOG_CONTEXT).unwrap();
    let mut reply = 10u64.to_be_bytes().to_vec();
    reply.extend(
        WITNESS
            .sign(&body.timestamped(10), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    let replies = [(
        Identity::from(WITNESS.verifying_key()),
        CosignResponse::parse(&reply).unwrap(),
    )];
    let cert = deployment()
        .pins()
        .unwrap()
        .assemble(&body, &signature, &replies.into())
        .unwrap();
    Pin {
        highest: Some(frontier.size()),
        frontier: Some(frontier),
        certificate: Some(cert.into()),
        reset: false,
    }
}

fn receiver(seed: [u8; 64]) -> Receiver {
    let dk = DecapsulationKey1024::from_seed(&seed).unwrap();
    Receiver {
        key: Box::new(dk.encapsulation_key().clone()),
        seed: Zeroizing::new(seed),
        retired: None,
    }
}

fn profile(local: Identity, size: Option<usize>) -> Profile {
    let h = &*HISTORY;
    let sender = local == h.owner;
    let remote = if sender { h.peer } else { h.owner };
    let mut owner = Owner {
        retention: 2,
        ..Owner::default()
    };
    let mut p = Profile::default();
    p.names.insert("contact".into(), remote);
    p.contacts.insert(remote, Coverage::default());
    if sender {
        owner.signer = Some(SavedSigner::Software(Zeroizing::new(
            KEYS.bytes("mldsa_seed"),
        )));
    }
    // The receiving fixture retains its prepublication key from the start.
    if !sender || size.is_some_and(|n| n >= 1) {
        let raw = &h.entries[usize::from(!sender)];
        owner
            .publications
            .entry(leaf_hash(raw))
            .or_default()
            .authorized = true;
        owner.retries.insert(leaf_hash(raw), raw.clone());
        owner.authorized_encryption = true;
        let seed = if sender {
            KEYS.bytes("kem_seed_0")
        } else {
            VECTOR.bytes("peer_kem_seed")
        };
        owner.receivers.push(receiver(seed));
    }
    if let Some(size) = size {
        let mut tree = Directory::default();
        let mut frontier = Frontier::default();
        for (i, raw) in h.entries[..size].iter().enumerate() {
            let event = Event::parse(raw).unwrap();
            let hash = leaf_hash(raw);
            frontier.append(hash).unwrap();
            let effect = tree.append(&event.verify().unwrap()).unwrap();
            if event.is_revoke() {
                p.revocations.insert(event.identity(), vec![raw.clone()]);
            } else if event.identity() == local {
                let flags = owner.publications.entry(hash).or_default();
                flags.included = true;
                flags.effective |= effect == Effect::Effective;
                if !flags.authorized {
                    owner.unresolved.insert((i as u64, hash));
                }
            }
        }
        let coverage = |id| {
            let leaf = tree.leaf(id).unwrap();
            let key = leaf
                .value
                .index()
                .and_then(|i| {
                    Event::parse(&h.entries[i as usize])
                        .unwrap()
                        .verify()
                        .unwrap()
                        .encapsulation_key()
                        .cloned()
                })
                .map(Box::new);
            Coverage {
                size: Some(size as u64),
                entry: Some(Entry { leaf, key }),
                freshness: Freshness {
                    status: Some(Status::Verified),
                    observed: Some(10),
                    local: Some(10),
                },
            }
        };
        p.contacts.insert(remote, coverage(remote));
        owner.audit = coverage(local);
        p.pin = certified(&tree, frontier);
        owner.checkpoint = p.pin.certificate.clone();
        owner.reconcile();
    }
    p.owners.insert(local, owner);
    p
}

pub(super) struct Fixture {
    pub store: ClientStore<'static>,
    dir: tempfile::TempDir,
}

impl Deref for Fixture {
    type Target = ClientStore<'static>;
    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

impl Fixture {
    pub fn new(local: Identity, size: Option<usize>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile");
        let mut store = ClientStore::create(&path, deployment()).unwrap();
        store
            .update(|p| {
                *p = profile(local, size);
                Ok(())
            })
            .unwrap();
        let mut f = Self { store, dir };
        f.store = f.reopen();
        f
    }
    pub fn reopen(&self) -> ClientStore<'static> {
        ClientStore::open(self.dir.path().join("profile"), deployment()).unwrap()
    }
}

// Keep the fuzz hot path read-only. Each test thread cleans up its stores.
pub(super) fn state(index: usize, tracked: bool, have_key: bool) -> Rc<Fixture> {
    type Cases = BTreeMap<(usize, bool, bool), Rc<Fixture>>;
    thread_local! {
        static CASES: RefCell<Cases> = const { RefCell::new(BTreeMap::new()) };
    }
    CASES.with_borrow_mut(|states| {
        states
            .entry((index, tracked, have_key))
            .or_insert_with(|| {
                let h = &*HISTORY;
                let mut f = Fixture::new(h.peer, [Some(2), None, Some(2), Some(9)][index]);
                if index == 2 {
                    f.store.import_revoke(&h.entries[8]).unwrap();
                }
                if !tracked {
                    f.store.remove_contact("contact", h.owner).unwrap();
                }
                if !have_key {
                    f.store
                        .update(|p| {
                            let peer = p.owners.get_mut(&h.peer).unwrap();
                            peer.receivers.clear();
                            peer.retries.clear();
                            Ok(())
                        })
                        .unwrap();
                }
                Rc::new(f)
            })
            .clone()
    })
}

fn scenario(index: usize, flags: u8, has_key: bool) -> (Rc<Fixture>, Sender, Mode) {
    let tracked = flags & 2 == 0;
    let status = match index {
        0 if tracked => Sender::Valid,
        0 | 1 => Sender::Unchecked,
        _ => Sender::Revoked,
    };
    let mode = if flags & 1 != 0 {
        Mode::Automated
    } else {
        Mode::Interactive
    };
    (state(index, tracked, has_key), status, mode)
}

fn allowed(status: Sender, automated: bool) -> bool {
    status == Sender::Valid || (status == Sender::Unchecked && !automated)
}

fn check<T>(result: &Result<Outcome<T>, Error>, ok: bool, status: Sender, opaque: bool) {
    assert_eq!(result.is_ok(), ok);
    match result {
        Ok(out) => {
            assert_eq!(out.report.signer, HISTORY.owner);
            assert_eq!(out.report.status, status);
        }
        Err(err) if opaque => std::assert_matches!(err, Error::Rejected),
        Err(err) => assert!(!matches!(err, Error::Rejected)),
    }
}

// A caller-visible writer. Even a flush is observable. Allow a fault after
// a short write or during flush, and check every delivered byte in order.
struct Output<'a> {
    expected: Option<&'a [u8]>,
    written: usize,
    fault: u8,
    flushed: bool,
}

impl<'a> Output<'a> {
    fn new(expected: Option<&'a [u8]>, fault: u8) -> Self {
        Self {
            expected,
            written: 0,
            fault: fault % 4,
            flushed: false,
        }
    }

    fn succeeds(&self) -> bool {
        self.fault != 1 && (self.fault != 2 || self.expected.unwrap().len() <= 3)
    }

    fn complete(&self) {
        assert!(self.flushed);
        assert_eq!(self.written, self.expected.unwrap().len());
    }
}

impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let expected = self.expected.expect("write before approval");
        let count = if self.fault == 2 {
            if self.written == 3 {
                return Err(io::Error::other("write fault"));
            }
            bytes.len().min(3 - self.written)
        } else {
            bytes.len()
        };
        assert_eq!(
            &bytes[..count],
            &expected[self.written..self.written + count]
        );
        self.written += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        assert!(self.expected.is_some(), "flush before approval");
        self.flushed = true;
        if self.fault == 1 {
            Err(io::Error::other("flush fault"))
        } else {
            Ok(())
        }
    }
}

pub fn check_message([state, flags, op, damage, lo, hi, offset, length, fault]: [u8; 9]) {
    let index = usize::from(state % 4);
    let (store, status, mode) = scenario(index, flags, flags & 4 == 0);
    let messages = Messages::new(&store, mode, || Some(11), 5);
    let automated = mode == Mode::Automated;
    let sender = [HISTORY.owner];
    let other = [HISTORY.peer];
    let (senders, matches): (Option<&[Identity]>, bool) = match (flags >> 3) % 4 {
        0 => (None, flags & 2 == 0),
        1 => (Some(&sender), true),
        2 => (Some(&other), false),
        _ => (Some(&[]), false),
    };
    let mut frame = FRAME.clone();
    let at = usize::from(u16::from_le_bytes([lo, hi])) % frame.len();
    let op = op % 3;
    let damage = damage % 6;
    match damage {
        1 => *frame.last_mut().unwrap() ^= 1,
        2 => frame.truncate(at),
        // Seekable opens intentionally skip the body and padding.
        3 if op != 2 => frame[at] ^= 1 << (hi % 8),
        3 => frame[at % 32] ^= 1,
        4 => frame.push(lo),
        _ => {}
    }
    let ok = allowed(status, automated) && matches && flags & 4 == 0 && !matches!(damage, 1..=4);
    let opaque = automated || flags & 4 != 0 || senders == Some(&[][..]);
    let receiver = Some((
        HISTORY.peer,
        if index == 1 {
            KeyUse::Pending
        } else {
            KeyUse::Current
        },
    ));
    match op {
        0 => {
            let mut output = Output::new(ok.then_some(&BODY), fault);
            let result = messages.decrypt(senders, frame.as_slice(), |report| {
                assert!(ok);
                assert_eq!(report.status, status);
                assert_eq!(report.receiver, receiver);
                Ok(&mut output)
            });
            check(&result, ok && output.succeeds(), status, opaque);
            if let Ok(out) = result {
                output.complete();
                assert_eq!(out.report.receiver, receiver);
            }
        }
        1 => {
            let result = messages.authenticate(senders, frame.as_slice());
            check(&result, ok, status, opaque);
            if let Ok(out) = result {
                assert_eq!(out.value, BODY.len() as u64);
                assert_eq!(out.report.receiver, receiver);
            }
        }
        _ => {
            let result = messages.decrypt_reader(senders, Cursor::new(frame));
            check(&result, ok, status, opaque);
            if let Ok(out) = result {
                assert_eq!(out.report.receiver, receiver);
                assert_eq!(out.value.payload_len(), BODY.len() as u64);
                check_read(out.value, &BODY, usize::from(offset % 20), length);
            }
        }
    }
}

fn check_read(mut reader: impl Read + Seek, body: &[u8], offset: usize, length: u8) {
    let seek = reader.seek(SeekFrom::Start(offset as u64));
    if offset > body.len() {
        assert_eq!(seek.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        return;
    }
    assert_eq!(seek.unwrap(), offset as u64);
    let mut bytes = Vec::new();
    reader
        .take(u64::from(length))
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(
        bytes,
        body[offset..body.len().min(offset + usize::from(length))]
    );
}

pub(super) struct File {
    pub body: Vec<u8>,
    pub flat: Vec<u8>,
    pub indexed: Vec<u8>,
}
pub(super) static FILES: LazyLock<[File; 2]> = LazyLock::new(|| {
    [EMPTY, MULTI].map(|v| {
        let n = u64::from_be_bytes(v.bytes("length")) as usize;
        File {
            body: Vec::from_fn(n, |i| (i % 251) as u8),
            flat: v.bytes_vec("flat"),
            indexed: v.bytes_vec("indexed"),
        }
    })
});

pub fn check_signature([state, flags, op, damage, lo, hi, offset, length, fault]: [u8; 9]) {
    let (store, status, mode) = scenario(usize::from(state % 4), flags, true);
    let messages = Messages::new(&store, mode, || Some(11), 5);
    let automated = mode == Mode::Automated;
    let sample = &FILES[usize::from(flags & 4 != 0)];
    let indexed = flags & 8 == 0;
    let (selection, matches) = match (flags >> 4) % 3 {
        0 => (Signers::Known, flags & 2 == 0),
        1 => (Signers::Only(HISTORY.owner), true),
        _ => (Signers::Only(HISTORY.peer), false),
    };
    let op = op % 5;
    let mut sig = if indexed {
        sample.indexed.clone()
    } else {
        sample.flat.clone()
    };
    let at = usize::from(u16::from_le_bytes([lo, hi]));
    let damage = damage % 6;
    let mut body = sample.body.as_slice();
    match damage {
        1 => sig[at % actual_trash_messages::FLAT_SIGNATURE_SIZE] ^= 1 << (hi % 8),
        2 => sig.truncate(at % sig.len()),
        3 => sig.push(lo),
        4 if !body.is_empty() => body = &body[..body.len() - 1],
        4 => body = b"x",
        _ => {}
    }
    let size = sample.body.len();
    let start = [
        0,
        size.saturating_sub(2),
        size.saturating_sub(1),
        size,
        size + 1,
        usize::from(offset),
    ][usize::from(offset % 6)];
    let len = match length % 4 {
        0 => None,
        1 => Some(0),
        2 => Some(u64::MAX),
        _ => Some(u64::from(length)),
    };
    let range = sample.body.get(start..).and_then(|tail| match len {
        None => Some(tail),
        Some(n) => tail.get(..usize::try_from(n).ok()?),
    });
    let approved = matches && allowed(status, automated) && (indexed || op < 2);
    let ok = approved && !matches!(damage, 1..=4) && (op != 3 || range.is_some());
    if op == 4 {
        let result = messages.verified_reader(selection, Cursor::new(body), Cursor::new(sig));
        check(&result, ok, status, automated);
        if let Ok(out) = result {
            let (n, reader) = out.value;
            assert_eq!(n, size as u64);
            check_read(reader, body, start, length);
        }
        return;
    }
    // Only streaming can publish verified leaves before detecting trailing
    // data, a short file, or a missing later index node.
    let expected = match op {
        1 if ok => Some(body),
        2 if approved && damage != 1 => Some(sample.body.as_slice()),
        3 if ok => range,
        _ => None,
    };
    let mut output = Output::new(expected, fault);
    let result = match op {
        0 => messages.verify(selection, body, sig.as_slice()),
        1 => messages.verify_reader(selection, body, sig.as_slice(), |report| {
            assert!(ok);
            assert_eq!(report.status, status);
            Ok(&mut output)
        }),
        2 => messages.verify_stream(selection, body, sig.as_slice(), |_| Ok(&mut output)),
        _ => messages.verify_range(
            selection,
            Cursor::new(body),
            Cursor::new(sig),
            start as u64,
            len,
            |_| Ok(&mut output),
        ),
    };
    check(
        &result,
        ok && (op == 0 || output.succeeds()),
        status,
        automated,
    );
    if let Ok(out) = result {
        assert_eq!(out.value, size as u64);
        assert!(out.report.receiver.is_none());
        if op != 0 {
            output.complete();
        }
    }
}

#[test]
fn staged_output_reports_status_before_write_and_flush_failures() {
    let file = &FILES[1];
    for (index, status) in [(1, Sender::Unchecked), (0, Sender::Valid)] {
        let client = state(index, true, true);
        let messages = Messages::new(&client, Mode::Interactive, || Some(100), 5);
        for signature in [None, Some(&file.flat), Some(&file.indexed)] {
            let expected = if signature.is_some() {
                file.body.as_slice()
            } else {
                BODY.as_slice()
            };
            for fault in [1, 2] {
                let mut output = Output::new(Some(expected), fault);
                let writer = &mut output;
                let mut warned = false;
                let open = |report: &crate::Report| {
                    assert_eq!(report.signer, HISTORY.owner);
                    assert_eq!(report.status, status);
                    assert_eq!(report.stale, status == Sender::Valid);
                    warned = true;
                    Ok(writer)
                };
                let error = match signature {
                    None => messages.decrypt(None, FRAME.as_slice(), open).unwrap_err(),
                    Some(sig) => messages
                        .verify_reader(Signers::Known, file.body.as_slice(), sig.as_slice(), open)
                        .unwrap_err(),
                };
                std::assert_matches!(error, Error::Message(actual_trash_messages::Error::Io(_)));
                assert!(warned);
                assert_eq!(output.flushed, fault == 1);
                assert_eq!(output.written, if fault == 1 { expected.len() } else { 3 });
            }
        }
    }
}
