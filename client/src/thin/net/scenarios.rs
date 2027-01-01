//! Deterministic, socket-free HTTP transcripts shared by proptest and cargo-fuzz.

use super::*;
use crate::thin::{Evidence, Freshness, Profile, Status, bucket::read_opening, vector::Vector};
use actual_trash_keys::{
    Event, Identity, VerifyingKey87,
    certificate::{Body, Certificate},
    directory::{Leaf, Prefix, group_proof_limit, verify_group},
    tlog::{Frontier, leaf_hash},
};
use hyper::body::{Body as HttpBody, Frame};
use std::{
    pin::{Pin, pin},
    sync::LazyLock,
    task::{Context, Poll, Waker},
};

pub(super) const CLIENT: Vector = Vector(include_str!("../../../../vectors/client-local.txt"));
pub(in crate::thin) const CERTS: Vector =
    Vector(include_str!("../../../../vectors/certificates.txt"));
const EVENTS: Vector = Vector(include_str!("../../../../vectors/key-events.txt"));
static LOG: LazyLock<VerifyingKey87> =
    LazyLock::new(|| VerifyingKey87::from_bytes(&CERTS.bytes("log_vk")));
static WITNESSES: LazyLock<[VerifyingKey87; 4]> = LazyLock::new(|| {
    std::array::from_fn(|i| VerifyingKey87::from_bytes(&CERTS.bytes(&format!("w{i}_vk"))))
});

pub(in crate::thin) fn deployment(directory: &str) -> Deployment<'_> {
    Deployment {
        log: (&LOG, "http://log.test"),
        witnesses: WITNESSES.iter().collect(),
        threshold: 3,
        faults: 1,
        directories: vec![directory],
    }
}

static CHECKPOINTS: LazyLock<[Vec<u8>; 4]> =
    LazyLock::new(|| std::array::from_fn(|i| CLIENT.bytes_vec(&format!("checkpoint_{}", i + 1))));
static TARGET: LazyLock<Certificate<'static>> = LazyLock::new(|| {
    deployment("http://dir.test")
        .pins()
        .unwrap()
        .verify(&CHECKPOINTS[3])
        .unwrap()
});

struct Chunks {
    data: Bytes,
    step: usize,
    fail: bool,
}

impl HttpBody for Chunks {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<std::io::Result<Frame<Bytes>>>> {
        let n = self.step.min(self.data.len());
        Poll::Ready(if n > 0 {
            Some(Ok(Frame::data(self.data.split_to(n))))
        } else if std::mem::take(&mut self.fail) {
            Some(Err(std::io::ErrorKind::ConnectionReset.into()))
        } else {
            None
        })
    }
}

fn reply(bytes: impl Into<Bytes>, step: usize, fail: bool) -> Response<Incoming> {
    let body = Chunks {
        data: bytes.into(),
        step,
        fail,
    }
    .map_err(Into::into)
    .boxed_unsync();
    Response::builder()
        .header(CONTENT_TYPE, BINARY)
        .body(body)
        .unwrap()
}

fn run<T>(task: impl Future<Output = T>) -> T {
    match pin!(task).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("a memory-backed response stalled"),
    }
}

// Mutate one leg of a checkpoint, compact extension and group proof exchange.
pub fn check_sync(input: [u8; 9]) {
    let n = 1 + usize::from(input[0] % 4);
    let stage = input[1] % 3;
    let fault = input[2] % 13;
    let offset = usize::from(u16::from_be_bytes([input[3], input[4]]));
    let step = 1 + usize::from(u16::from_be_bytes([input[6], input[7]]));
    let read = async |leg: u8, mut bytes: Vec<u8>, limit| {
        let fault = if stage == leg { fault } else { 0 };
        let len = bytes.len();
        match fault {
            1 => bytes[offset % len] ^= 1 << (input[5] % 8),
            2 => bytes.truncate(offset % len),
            3 => bytes.push(input[5]),
            _ => (),
        }
        let mut response = reply(bytes, step, fault == 4);
        let headers = response.headers_mut();
        match fault {
            5 => {
                headers.remove(CONTENT_TYPE);
            }
            6 => {
                headers.insert(CONTENT_ENCODING, "gzip".parse().unwrap());
            }
            7 => {
                headers.insert(CONTENT_RANGE, "bytes 0-1/2".parse().unwrap());
            }
            8 => {
                headers.insert(CONTENT_LENGTH, (len + 1).into());
            }
            9 => {
                headers.insert(CONTENT_LENGTH, (len - 1).into());
            }
            10 => *response.status_mut() = StatusCode::PARTIAL_CONTENT,
            11 => *response.status_mut() = StatusCode::NOT_FOUND,
            12 => *response.status_mut() = StatusCode::TEMPORARY_REDIRECT,
            _ if input[8] & 1 != 0 => {
                headers.insert(CONTENT_LENGTH, len.into());
            }
            _ => (),
        }
        Input::new(response, true)?.bounded(limit).await
    };
    let result = run(async {
        let pins = deployment("http://dir.test").pins()?;
        let bytes = read(0, CHECKPOINTS[n - 1].clone(), pins.max_certificate_len()).await?;
        let certificate = pins.verify(&bytes)?;
        let body = certificate.body();
        let name = if n == 1 {
            "extension_1".into()
        } else {
            format!("extension_0_{n}")
        };
        let length = 64 * n.count_ones() as usize;
        let proof = read(1, CLIENT.bytes_vec(&name), length).await?;
        let (roots, remainder) = proof.as_chunks::<64>();
        if !remainder.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let frontier = body.extend(&Body::genesis(pins.log()), &Frontier::default(), roots)?;
        let limit = group_proof_limit(body.population().depth())?;
        let group = read(2, CLIENT.bytes_vec(&format!("group_{n}")), limit).await?;
        let prefix = Prefix::new(Identity::from([0; 64]), 0)?;
        verify_group(
            body.tree_size(),
            body.directory_root(),
            body.population(),
            prefix,
            &group,
        )?;
        Ok(frontier)
    });
    assert_eq!(result.is_ok(), fault == 0, "{input:?}");
    if let Ok(frontier) = result {
        let mut expected = Frontier::default();
        for name in ["initial", "rotate", "retire_after_rotate", "revoke"]
            .iter()
            .take(n)
        {
            expected.append(leaf_hash(&EVENTS.bytes_vec(name))).unwrap();
        }
        assert_eq!(frontier, expected);
    }
}

// Only an empty, complete 200 response acknowledges admission. It cannot
// establish inclusion, even when the body contains a signed event.
pub fn check_submission(input: &[u8]) {
    let control = input.first().copied().unwrap_or(0);
    let code = input.get(1).copied().unwrap_or(0);
    let body = input.get(2..).unwrap_or_default();
    let status = [200, 202, 400, 401, 403, 409, 429, 503, 307, 204][usize::from(code % 10)];
    let mut response = reply(
        Bytes::copy_from_slice(body),
        1 + usize::from(code),
        control & 1 != 0,
    );
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    let headers = response.headers_mut();
    headers.remove(CONTENT_TYPE);
    if control & 2 != 0 {
        headers.insert(CONTENT_RANGE, "bytes 0-0/1".parse().unwrap());
    }
    if control & 4 != 0 {
        headers.insert(CONTENT_ENCODING, "identity".parse().unwrap());
    }
    if control & 8 != 0 {
        headers.insert(CONTENT_LENGTH, "1".parse().unwrap());
    }
    if control & 16 != 0 {
        headers.append(CONTENT_LENGTH, "0".parse().unwrap());
    }
    if control & 32 != 0 {
        headers.insert("retry-after", "120".parse().unwrap());
    }
    let result = run(async { Input::new(response, false)?.bounded(0).await });
    if status != 200 {
        assert!(matches!(result, Err(Error::Http(n)) if n == status));
    } else {
        assert_eq!(result.is_ok(), control & 15 == 0 && body.is_empty());
    }
}

pub fn check_freshening(input: [u8; 6]) {
    let time = |byte| match byte {
        0 => None,
        1 => Some(0),
        2 => Some(99),
        3 => Some(100),
        4 => Some(400),
        5 => Some(401),
        6 => Some(u64::MAX),
        n => Some(u64::from(n) * 2),
    };
    let mut record = Freshness::default();
    let mut expected = record;
    if input[0] & 1 != 0 {
        expected.observed = Some(u64::from(input[1]));
        expected.local = Some(u64::from(input[1]) + u64::from(input[2]));
        expected.status = Some(Status::Verified);
        record = expected;
    }
    let (start, end) = (time(input[3]), time(input[4]));
    let status = match (start, end) {
        (Some(a), Some(b)) if Some(a) >= expected.local && b >= a => {
            // All four independent signatures have observation time 100.
            if (100..=400).contains(&b) {
                expected.observed = expected.observed.max(Some(100));
                expected.local = Some(b);
                Status::Verified
            } else {
                Status::StaleCheckpoint
            }
        }
        _ => Status::ClockError,
    };
    expected.status = Some(status);
    assert_eq!(record.commit(&TARGET, start, end), status);
    assert_eq!(record, expected);
    let now = time(input[5]);
    let stale = expected
        .observed
        .is_some_and(|t| now < expected.local || now > Some(t + 300));
    assert_eq!(record.stale(now, 300), stale);
}

// Exercise immediate protections independently of completed coverage.
// The last bucket contains exactly one Revoke, its index, count, head and
// a ranked root opening with no siblings. A later failure cannot retract it.
pub fn check_damage(mode: u8, position: usize, bit: u8, chunk: usize) {
    use actual_trash_keys::directory::Value;
    static RECORD: LazyLock<Vec<u8>> = LazyLock::new(|| CLIENT.bytes_vec("bucket_4"));
    let id = Identity::from_bytes(CLIENT.bytes("owner"));
    let mut profile = Profile::default();
    let tracked = mode & 8 != 0;
    let owned = mode & 16 != 0;
    if tracked {
        profile.contacts.entry(id).or_default();
    }
    if owned {
        profile.owners.entry(id).or_default();
    }
    let fault = mode % 8;
    let mut bytes = RECORD.clone();
    let offset = position % bytes.len();
    match fault {
        1 => bytes[offset] ^= 1 << (bit % 8),
        2 => bytes.truncate(offset),
        3 => bytes.push(bit),
        _ => (),
    }
    let mut response = reply(bytes, chunk, fault == 4);
    if fault >= 5 {
        let len = [0, RECORD.len() - 1, RECORD.len() + 1][usize::from(fault - 5)];
        response.headers_mut().insert(CONTENT_LENGTH, len.into());
    }
    let len = Event::SIZES[0];
    let result = run(async {
        let mut input = Input::new(response, true)?;
        let raw = input.take(len).await?;
        let hash = leaf_hash(&raw);
        let revoke = Evidence::Revocation(raw);
        if !Evidence::decode(&revoke.encode())?.apply(&mut profile) {
            return Err(Error::InvalidEvent);
        }
        let index = u64::from_be_bytes(input.take(8).await?.try_into().unwrap());
        let count = u64::from_be_bytes(input.take(8).await?.try_into().unwrap());
        let head = input.take(64).await?.try_into().unwrap();
        let proof = read_opening(&mut input, 0).await?;
        let body = TARGET.body();
        let group = verify_group(
            body.tree_size(),
            body.directory_root(),
            body.population(),
            Prefix::new(id, 0)?,
            &CLIENT.bytes_vec("group_4"),
        )?;
        let openings = group[0].openings();
        let leaf = Leaf {
            id,
            head,
            modified: openings.newest_remaining(),
            value: Value::Revoked { index, count, hash },
        };
        let owner = Evidence::Owner(Box::new((openings.opening_check(id)?, leaf, proof)));
        if !Evidence::decode(&owner.encode())?.apply(&mut profile) {
            return Err(Error::InvalidProof);
        }
        if !input.eof().await? {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    });
    let damaged = matches!(fault, 1 | 2);
    assert_eq!(result.is_ok(), fault == 0);
    let revoked = (tracked || owned) && (!damaged || offset >= len);
    assert_eq!(
        profile.revocations.get(&id).map(|raw| raw[0].as_slice()),
        revoked.then_some(&RECORD[..len])
    );
    if owned {
        let owner = &profile.owners[&id];
        assert_eq!(owner.pending, if damaged { 0 } else { 4 });
        assert_eq!(owner.audit, Default::default());
    }
    if tracked {
        assert_eq!(profile.contacts[&id], Default::default());
    }
}
