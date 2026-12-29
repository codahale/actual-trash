#![allow(dead_code)]

use std::{
    io::{self, BufRead, Read, Seek, SeekFrom},
    sync::LazyLock,
};

use actual_trash_messages::{Error, authenticate, decrypt, decrypt_reader, encrypt};

use super::{
    fixtures::{payload, pools, receiver_pairs, recipient_id, recipient_pairs, test_keys},
    layout::*,
};

/// An empty remaining input is a format question. A position past the end
/// is a caller error, including for an authenticated zero-length range.
pub fn check_start_positions(body: &[u8], frame: &[u8], signature: &[u8], delta: u64) {
    use actual_trash_messages::{VerifiedReader, verify_range};
    use std::io::Cursor;
    fn at_end(bytes: &[u8], extra: u64) -> Cursor<&[u8]> {
        let mut cursor = Cursor::new(bytes);
        cursor.set_position((bytes.len() as u64).saturating_add(extra));
        cursor
    }
    let (_, receivers, signers, _) = super::fixtures::keys();
    let opened = decrypt_reader(receivers, signers, at_end(frame, delta));
    if delta == 0 {
        assert!(matches!(opened, Err(Error::InvalidMessage)));
    } else {
        assert!(matches!(opened, Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput));
    }
    for file_at_end in [false, true] {
        let (file, sig) = if file_at_end {
            (at_end(body, delta), Cursor::new(signature))
        } else {
            (Cursor::new(body), at_end(signature, delta))
        };
        let mut out = Vec::new();
        let range = verify_range(signers, file.clone(), sig.clone(), 0, Some(0), &mut out);
        let reader = VerifiedReader::open(signers, file, sig);
        assert!(out.is_empty());
        for result in [range.map(|_| ()), reader.map(|_| ())] {
            if delta > 0 {
                assert!(
                    matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput)
                );
            } else if file_at_end && body.is_empty() {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            }
        }
    }
}

pub const FIXTURES: [usize; 9] = [
    0,
    1,
    17,
    206,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    4 * CHUNK + 17,
];

// Edit offsets are relative to the original data, excluding any prefix.
#[derive(Clone)]
pub struct Damaged<'a> {
    base: &'a [u8],
    edits: &'a [usize],
    mask: u8,
    prefix: usize,
    len: usize,
    pos: usize,
}

impl<'a> Damaged<'a> {
    fn new(base: &'a [u8], edits: &'a [usize], mask: u8, len: usize) -> Self {
        Self {
            base,
            edits,
            mask,
            prefix: 0,
            len,
            pos: 0,
        }
    }

    pub fn prefixed(base: &'a [u8], prefix: usize, edits: &'a [usize]) -> Self {
        Self {
            prefix,
            pos: prefix,
            ..Self::new(base, edits, 1, prefix + base.len())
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
        let prefix = self.prefix.saturating_sub(self.pos).min(n);
        let (padding, data) = buf[..n].split_at_mut(prefix);
        padding.fill(0xaa);
        let start = self.pos.saturating_sub(self.prefix);
        let mut source = self.base.get(start..).unwrap_or_default();
        let copied = source.read(data)?;
        data[copied..].fill(self.mask);
        for &at in self.edits {
            if (start..start + data.len()).contains(&at) {
                data[at - start] ^= self.mask;
            }
        }
        self.pos += n;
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

pub fn message_fixtures() -> &'static [MessageFixture; 9] {
    static BUILT: LazyLock<[MessageFixture; 9]> = LazyLock::new(|| {
        let fixture_keys = test_keys();
        let keys = &receiver_pairs()[1..2];
        let recipients = &recipient_pairs()[1..2];
        let sender = &fixture_keys.signing[2];
        let senders = &fixture_keys.identities[2..3];
        let bytes = payload(17, 4 * CHUNK + 17);
        let s = MIN_PADDED_RECIPIENTS;
        FIXTURES.map(|len| {
            let body = bytes[..len].to_vec();
            let padding = padding_len(s, len);
            let mut boundaries = vec![0, COMMITMENT, PREFIX, header_len(1), header_len(s)];
            for chunk in ciphertext_chunks(s, len) {
                boundaries.push(chunk.start - CHUNK_HEADER);
                boundaries.extend([chunk.start, chunk.end]);
            }
            for (node_range, _) in inline_node_ranges(s, len) {
                boundaries.extend([node_range.start, node_range.end]);
            }
            let body_finish = body_end(s, len);
            let pad_end = body_finish + padding;
            boundaries.push(body_finish);
            boundaries.push(pad_end);
            let end = pad_end + TRAILER;
            boundaries.push(end);
            boundaries.sort_unstable();
            boundaries.dedup();

            let mut frame = Vec::new();
            encrypt(sender, recipients, body.as_slice(), &mut frame).unwrap();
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

// Edits are in distinct regions of the original frame. Whole-message checks
// (`authenticate` / `decrypt`) reject any mutation or length mismatch;
// `decrypt_reader` isolates damage to header/trailer, affected chunks, and
// on-path inline tree nodes while skipping padding and unrelated regions.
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
    let senders = &fixture_keys.identities[2..3];
    let sender_vk = &fixture_keys.verifying[2];
    let fixture = &message_fixtures()[case];
    let body = fixture.body.as_slice();
    let frame = fixture.frame.as_slice();
    let end = frame.len();
    let first = edits.iter().copied().fold(received, usize::min);
    let pool = if parallel { &pools().1 } else { &pools().0 };

    let s = MIN_PADDED_RECIPIENTS;

    pool.install(|| {
        let mut auth_in = Damaged::new(frame, edits, mask, received);
        let auth = authenticate(keys, senders, &mut auth_in);

        let mut dec_in = Damaged::new(frame, edits, mask, received);
        let mut out = Vec::new();
        let result = decrypt(keys, senders, &mut dec_in, &mut out);

        if first >= end && received == end {
            let auth = auth.unwrap();
            assert_eq!(auth.payload_len, body.len() as u64);
            assert_eq!(&auth.identities.sender, sender_vk);
            assert_eq!(auth.identities.recipient, recipient);
            assert_eq!(result.unwrap(), auth.identities);
            assert!(out == body);
            assert_eq!(auth_in.pos, end);
            assert_eq!(dec_in.pos, end);
        } else {
            assert!(matches!(auth, Err(Error::InvalidMessage)));
            assert!(matches!(result, Err(Error::InvalidMessage)));
            if first < header_len(s) {
                assert!(
                    out.is_empty(),
                    "case {case}, edits {edits:?}, mask {mask}, received {received}"
                );
            }
        }

        if !check_reader {
            return;
        }

        // Check DecryptReader: opening validates header, trailer, and exact frame_len,
        // while ignoring padding, off-path inline tree nodes, and unread chunks.
        let hdr_end = header_len(s);
        let open_damaged =
            received != end || edits.iter().any(|&at| at < hdr_end || at >= end - TRAILER);
        let opened = decrypt_reader(keys, senders, Damaged::new(frame, edits, mask, received));
        if open_damaged {
            assert!(matches!(opened, Err(Error::InvalidMessage)));
        } else {
            let (ids, mut reader) = opened.unwrap();
            assert_eq!(&ids.sender, sender_vk);
            assert_eq!(ids.recipient, recipient);
            assert_eq!(reader.payload_len(), body.len() as u64);
            let nodes = inline_node_ranges(s, body.len());
            // Check every chunk affected by an edit (chunk header/body or an on-path
            // inline tree node) plus one unaffected chunk (must decrypt cleanly).
            let mut checked_clean = false;
            for (i, ct_range) in ciphertext_chunks(s, body.len()).enumerate() {
                let wire_start = ct_range.start - CHUNK_HEADER;
                let direct_damage = edits
                    .iter()
                    .any(|&at| at >= wire_start && at < ct_range.end);
                let tree_damage = nodes.iter().any(|(node_range, leaf_range)| {
                    leaf_range.contains(&i)
                        && edits
                            .iter()
                            .any(|&at| at >= node_range.start && at < node_range.end)
                });
                let chunk_damaged = direct_damage || tree_damage;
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
