//! Compact controls shared by the property suite and the two client fuzzers.
use crate::key_events::{
    KEYS,
    client::{HISTORY, new_client, sync},
    vector::Vector,
};
use actual_trash_client::{Error, KeyUse, Messages, Mode, Outcome, Signers};
use actual_trash_keys::client::{Client, Sender};
use actual_trash_messages::{DecapsulationKey1024, SigningKey87};
use std::{
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
    sync::LazyLock,
};

pub const VECTOR: Vector = Vector(include_str!("../../../vectors/client-messages.txt"));
pub const EMPTY: Vector = Vector(include_str!("../../../vectors/sign-0.txt"));
pub const MULTI: Vector = Vector(include_str!("../../../vectors/sign-1048577.txt"));
pub static PEER: LazyLock<DecapsulationKey1024> =
    LazyLock::new(|| DecapsulationKey1024::from_seed(&VECTOR.bytes("peer_kem_seed")).unwrap());
pub fn signer() -> &'static SigningKey87 {
    static KEY: LazyLock<SigningKey87> =
        LazyLock::new(|| SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap());
    &KEY
}
pub static FRAME: LazyLock<Vec<u8>> = LazyLock::new(|| VECTOR.bytes_vec("message"));
pub static BODY: LazyLock<Vec<u8>> = LazyLock::new(|| VECTOR.bytes_vec("plaintext"));

pub fn receiver() -> Client<'static> {
    let mut client = new_client();
    client.register_own(
        HISTORY.peer,
        Some(Box::new(PEER.encapsulation_key().clone())),
    );
    client
}

pub fn owner() -> Client<'static> {
    let mut client = new_client();
    client.register_own(HISTORY.owner, None);
    client
        .authorize_publish(&HISTORY.entries[0], |_, _| true)
        .unwrap();
    client
}

pub static STATES: LazyLock<[Client<'static>; 4]> = LazyLock::new(|| {
    let mut verified = receiver();
    sync(&mut verified, 2, 10, 997);
    let mut imported = receiver();
    imported.import_revoke(&HISTORY.entries[8]).unwrap();
    let mut logged = receiver();
    sync(&mut logged, 9, 10, 997);
    [verified, receiver(), imported, logged]
});

fn scenario(state: u8, flags: u8) -> (Messages<'static>, Sender, bool) {
    let index = usize::from(state % 4);
    let status = [
        Sender::Valid,
        Sender::Unchecked,
        Sender::Revoked,
        Sender::Revoked,
    ][index];
    let automated = flags & 1 != 0;
    let mode = if automated {
        Mode::Automated
    } else {
        Mode::Interactive
    };
    let contact = (flags & 2 == 0).then_some(HISTORY.owner);
    let key = (flags & 4 == 0).then_some((HISTORY.peer, &*PEER));
    (
        Messages::new(&STATES[index], contact, key, mode, 11, 5),
        status,
        automated,
    )
}

fn allowed(status: Sender, automated: bool) -> bool {
    status == Sender::Valid || (status == Sender::Unchecked && !automated)
}

fn check<T>(result: &Result<Outcome<T>, Error>, ok: bool, status: Sender, automated: bool) {
    assert_eq!(result.is_ok(), ok);
    match result {
        Ok(out) => {
            assert_eq!(out.report.signer, HISTORY.owner);
            assert_eq!(out.report.status, status);
        }
        Err(err) if automated => std::assert_matches!(err, Error::Rejected),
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
    let (messages, status, automated) = scenario(state, flags);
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
    let ok = allowed(status, automated) && flags & 6 == 0 && !matches!(damage, 1..=4);
    let receiver = Some((HISTORY.peer, KeyUse::Active));
    match op {
        0 => {
            let mut output = Output::new(ok.then_some(&BODY), fault);
            let result = messages.decrypt(frame.as_slice(), &mut output);
            check(&result, ok && output.succeeds(), status, automated);
            if let Ok(out) = result {
                output.complete();
                assert_eq!(out.report.receiver, receiver);
            }
        }
        1 => {
            let result = messages.authenticate(frame.as_slice());
            check(&result, ok, status, automated);
            if let Ok(out) = result {
                assert_eq!(out.value, BODY.len() as u64);
                assert_eq!(out.report.receiver, receiver);
            }
        }
        _ => {
            let result = messages.decrypt_reader(Cursor::new(frame));
            check(&result, ok, status, automated);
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

pub struct File {
    pub body: Vec<u8>,
    pub flat: Vec<u8>,
    pub indexed: Vec<u8>,
}
pub static FILES: LazyLock<[File; 2]> = LazyLock::new(|| {
    [EMPTY, MULTI].map(|v| {
        let n = u64::from_be_bytes(v.bytes("length")) as usize;
        File {
            body: (0..n).map(|i| (i % 251) as u8).collect(),
            flat: v.bytes_vec("flat"),
            indexed: v.bytes_vec("indexed"),
        }
    })
});

pub fn check_signature([state, flags, op, damage, lo, hi, offset, length, fault]: [u8; 9]) {
    let (messages, status, automated) = scenario(state, flags);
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
        1 => messages.verify_reader(selection, body, sig.as_slice(), &mut output),
        2 => messages.verify_stream(selection, body, sig.as_slice(), &mut output),
        _ => messages.verify_range(
            selection,
            Cursor::new(body),
            Cursor::new(sig),
            start as u64,
            len,
            &mut output,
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
