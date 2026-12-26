#![allow(dead_code)]

use std::{
    io::{self, BufRead, Read, Seek, SeekFrom},
    sync::LazyLock,
};

use actual_trash::{
    DecryptOptions, Error, Padding, PaddingPolicy, authenticate, authenticate_with_options,
    decrypt_reader_with_options, decrypt_with_options, encrypt,
};

use super::{
    fixtures::{payload, pools, receiver_pairs, recipient_id, recipient_pairs, test_keys},
    layout::*,
};

pub const FIXTURES: [(usize, usize); 10] = [
    (0, 0),
    (0, CHUNK + 1),
    (1, 0),
    (17, 65),
    (CHUNK - 1, 1),
    (CHUNK, 0),
    (CHUNK, 64),
    (CHUNK + 1, 17),
    (2 * CHUNK, 0),
    (2 * CHUNK + 17, 65),
];

pub struct Damaged<'a> {
    base: &'a [u8],
    edits: [usize; 2],
    edit_len: usize,
    mask: u8,
    len: usize,
    pub pos: usize,
}

impl<'a> Damaged<'a> {
    pub fn new(base: &'a [u8], edits: &[usize], mask: u8, len: usize) -> Self {
        let mut arr = [0; 2];
        arr[..edits.len()].copy_from_slice(edits);
        Self {
            base,
            edits: arr,
            edit_len: edits.len(),
            mask,
            len,
            pos: 0,
        }
    }
}

impl Read for Damaged<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let avail = self.len.saturating_sub(self.pos);
        let n = buf.len().min(avail);
        if n == 0 {
            return Ok(0);
        }
        let start = self.pos;
        let end = start + n;
        let from_base = end.min(self.base.len()).saturating_sub(start);
        if from_base > 0 {
            buf[..from_base].copy_from_slice(&self.base[start..start + from_base]);
        }
        if from_base < n {
            buf[from_base..n].fill(self.mask);
        }
        for &at in &self.edits[..self.edit_len] {
            if at >= start && at < end {
                buf[at - start] ^= self.mask;
            }
        }
        self.pos = end;
        Ok(n)
    }
}

impl Seek for Damaged<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => (self.len as u64).checked_add_signed(n),
            SeekFrom::Current(n) => (self.pos as u64).checked_add_signed(n),
        };
        let next = next.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        self.pos =
            usize::try_from(next).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(next)
    }
}

pub struct MessageFixture {
    pub body: Vec<u8>,
    pub frame: Vec<u8>,
    pub boundaries: Vec<usize>,
}

pub fn message_fixtures() -> &'static [MessageFixture; 10] {
    static BUILT: LazyLock<[MessageFixture; 10]> = LazyLock::new(|| {
        let fixture_keys = test_keys();
        let keys = &receiver_pairs()[1..2];
        let recipients = &recipient_pairs()[1..2];
        let sender = &fixture_keys.signing[2];
        let senders = &fixture_keys.verifying[2..3];
        let bytes = payload(17, 2 * CHUNK + 17);
        FIXTURES.map(|(len, padding)| {
            let body = bytes[..len].to_vec();
            let mut boundaries = vec![0, COMMITMENT, PREFIX, header_len(1), header_len(2)];
            for (i, chunk) in ciphertext_chunks(2, len).enumerate() {
                if i > 0 {
                    let certs = certs_at(i) * SUBTREE_CERT;
                    if certs > 0 {
                        boundaries.push(chunk.start - CHUNK_HEADER - certs);
                    }
                    boundaries.push(chunk.start - CHUNK_HEADER);
                }
                boundaries.extend([chunk.start, chunk.end]);
            }
            let body_finish = body_end(2, len);
            let pad_end = body_finish + padding;
            boundaries.extend((body_finish..pad_end).step_by(CHUNK));
            boundaries.push(pad_end);
            let end = pad_end + trailer_len(len);
            boundaries.push(end);
            boundaries.dedup();

            let mut frame = Vec::new();
            encrypt(
                sender,
                recipients,
                Padding {
                    recipients: PaddingPolicy::Extra(1),
                    message: PaddingPolicy::Extra(padding as u64),
                },
                body.as_slice(),
                &mut frame,
            )
            .unwrap();
            assert_eq!(frame.len(), end);
            assert_eq!(
                authenticate(keys, senders, frame.as_slice())
                    .unwrap()
                    .payload_len,
                len as u64
            );
            MessageFixture {
                body,
                frame,
                boundaries,
            }
        })
    });
    &BUILT
}

// Edits are in distinct regions of the original frame. A short read or
// the earliest altered region determines the last complete verified chunk.
pub fn check_damaged_message(
    case: usize,
    edits: &[usize],
    mask: u8,
    received: usize,
    parallel: bool,
    check_reader: bool,
) {
    let fixture_keys = test_keys();
    let keys = &receiver_pairs()[1..2];
    let recipient = recipient_id(1);
    let senders = &fixture_keys.verifying[2..3];
    let fixture = &message_fixtures()[case];
    let body = fixture.body.as_slice();
    let frame = fixture.frame.as_slice();
    let end = frame.len();
    let first = edits.iter().copied().fold(received, usize::min);
    let pool = if parallel { &pools().1 } else { &pools().0 };

    // Fixtures have 2 padded recipients; cap discovery to 16 so corrupt headers
    // still exercise batching past the recipient region without scanning 32 MiB
    // of ciphertext/padding as tens of thousands of dummy recipient entries.
    let options = DecryptOptions::new().with_max_recipients(16).unwrap();

    pool.install(|| {
        let mut auth_in = Damaged::new(frame, edits, mask, received);
        let auth = authenticate_with_options(keys, senders, options, &mut auth_in);

        let mut dec_in = Damaged::new(frame, edits, mask, received);
        let mut out = Vec::new();
        let result = decrypt_with_options(keys, senders, options, &mut dec_in, &mut out);

        if first >= end && received == end {
            let auth = auth.unwrap();
            assert_eq!(auth.payload_len, body.len() as u64);
            assert_eq!(auth.identities.sender, senders[0]);
            assert_eq!(auth.identities.recipient, recipient);
            assert_eq!(result.unwrap(), auth.identities);
            assert!(out == body);
            assert_eq!(auth_in.pos, end);
            assert_eq!(dec_in.pos, end);
        } else {
            assert!(matches!(auth, Err(Error::InvalidMessage)));
            assert!(matches!(result, Err(Error::InvalidMessage)));
            let expected = verified_prefix(body, 2, first);
            assert!(
                out == expected,
                "case {case}, edits {edits:?}, mask {mask}, received {received}"
            );
        }

        if !check_reader {
            return;
        }

        // Check DecryptReader: opening validates header, trailer (multi-chunk), and exact frame_len,
        // while ignoring padding and unread chunks.
        let hdr_end = header_len(2);
        let t_len = trailer_len(body.len());
        let open_damaged = received != end
            || edits
                .iter()
                .any(|&at| at < hdr_end || (t_len > 0 && at >= end - t_len));
        let opened = decrypt_reader_with_options(
            keys,
            senders,
            options,
            Damaged::new(frame, edits, mask, received),
        );
        if open_damaged {
            assert!(matches!(opened, Err(Error::InvalidMessage)));
        } else {
            let (ids, mut reader) = opened.unwrap();
            assert_eq!(ids.sender, senders[0]);
            assert_eq!(ids.recipient, recipient);
            assert_eq!(reader.payload_len(), body.len() as u64);
            // Check every chunk that contains an edit (must fail InvalidData) plus one
            // undamaged chunk (must decrypt cleanly), avoiding redundant 32 MiB reads.
            let mut checked_clean = false;
            let certs_start = hdr_end + CHUNK;
            let certs_end = certs_start + 3 * SUBTREE_CERT;
            let certs_damaged = edits.iter().any(|&at| at >= certs_start && at < certs_end);
            for (i, ct_range) in ciphertext_chunks(2, body.len()).enumerate() {
                let wire_start = if i == 0 {
                    ct_range.start
                } else {
                    ct_range.start - CHUNK_HEADER
                };
                let chunk_damaged = (i > 0 && certs_damaged)
                    || edits
                        .iter()
                        .any(|&at| at >= wire_start && at < ct_range.end);
                if !chunk_damaged && checked_clean {
                    continue;
                }
                reader.seek(SeekFrom::Start((i * CHUNK) as u64)).unwrap();
                let buf = reader.fill_buf();
                if chunk_damaged {
                    assert_eq!(buf.unwrap_err().kind(), io::ErrorKind::InvalidData);
                } else {
                    let start = i * CHUNK;
                    let stop = (start + CHUNK).min(body.len());
                    assert!(buf.unwrap() == &body[start..stop]);
                    checked_clean = true;
                }
            }
        }
    });
}
