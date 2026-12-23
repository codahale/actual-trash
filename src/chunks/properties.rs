use std::io::{self, Cursor, Read, Seek, SeekFrom};

use super::{
    stream::{read_subsequent_chunk, verify_chunk},
    *,
};
use crate::{
    MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, SecretKey,
    header::Opened,
    layout::{PREFIX, RECIPIENT_ENTRY_SIZE, body_len, chunk_offset, min_multi_chunk_frame_len},
    signcryption::FrameReader,
    vectors::ENCRYPTION,
};
use bolero::{ValueGenerator, one_value_of, produce};

use crate::short_cases::short_cases;

struct ChunkTestFixture {
    sender: SecretKey,
    sender_pk: PublicKey,
    recipient_pk: PublicKey,
    cm: [u8; 64],
    stream_key: [u8; 32],
    header_len: u64,
    h_0: [u8; 64],
}

fn chunk_fixture() -> &'static ChunkTestFixture {
    static FIXTURE: std::sync::LazyLock<ChunkTestFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[6]; // 16777217 (multi-chunk)
        let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
        let recipient = SecretKey::from_seed(&v.bytes("recipient_0")).unwrap();
        let sender_pk = sender.public_key();
        let recipient_pk = recipient.public_key();
        let cm = v.bytes("cm");
        let stream_key = v.bytes("k");
        let h_0 = v.bytes("h_0");
        let header_len = (PREFIX + RECIPIENT_ENTRY_SIZE) as u64;
        ChunkTestFixture {
            sender,
            sender_pk,
            recipient_pk,
            cm,
            stream_key,
            header_len,
            h_0,
        }
    });
    &FIXTURE
}

impl ChunkTestFixture {
    fn opened(&self) -> Opened {
        Opened {
            identities: crate::Identities {
                sender: self.sender_pk.clone(),
                recipient: self.recipient_pk.clone(),
            },
            cm: self.cm,
            dem: Dem::new(&self.stream_key),
            padded_recipient_count: 1,
            header_len: self.header_len,
            len_0: CHUNK_SIZE as u32,
            is_final_0: false,
            p_0: 0,
            h_0: self.h_0,
            retained: Vec::new(),
        }
    }

    fn signed_chunk_hdr(
        &self,
        i: u64,
        len_i: u32,
        is_final_byte: u8,
        p_i: u64,
        ct_i: &[u8],
    ) -> [u8; CHUNK_HEADER_SIZE] {
        let mut meta = chunk_meta(len_i, false, p_i);
        meta[4] = is_final_byte;
        let d_i = chunk_digest(&self.cm, i, &meta, ct_i);
        let sig_i = self.sender.sign_bytes(&d_i, CHUNK_SIG_CTX).unwrap();
        seal_chunk_header(&Dem::new(&self.stream_key), &self.cm, i, &meta, &sig_i)
    }

    fn signed_trailer(&self, total: u64, payload_len: u64) -> [u8; TRAILER_SIZE] {
        let d_end = trailer_digest(&self.cm, total, payload_len);
        let sig_end = self.sender.sign_bytes(&d_end, TRAILER_SIG_CTX).unwrap();
        seal_trailer(
            &Dem::new(&self.stream_key),
            &self.cm,
            total,
            payload_len,
            &sig_end,
        )
    }
}

/// Virtual seekable stream that places a sealed trailer at `frame_len - TRAILER_SIZE`
/// and an optional sealed chunk header + ciphertext at `chunk_offset(h, chunk_idx)`
/// without allocating up to 512 TiB in memory.
struct SparseFrame {
    frame_len: u64,
    pos: u64,
    trailer: (u64, [u8; TRAILER_SIZE]),
    chunk: Option<(u64, Vec<u8>)>,
}

impl Read for SparseFrame {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.frame_len || buf.is_empty() {
            return Ok(0);
        }
        let avail = (self.frame_len - self.pos).min(buf.len() as u64) as usize;
        let start = self.pos;
        let end = start + avail as u64;
        buf[..avail].fill(0);

        let overlay = |out: &mut [u8], region_start: u64, bytes: &[u8]| {
            let region_end = region_start.saturating_add(bytes.len() as u64);
            let lo = start.max(region_start);
            let hi = end.min(region_end);
            if lo < hi {
                let dst_off = (lo - start) as usize;
                let src_off = (lo - region_start) as usize;
                let n = (hi - lo) as usize;
                out[dst_off..dst_off + n].copy_from_slice(&bytes[src_off..src_off + n]);
            }
        };

        overlay(&mut buf[..avail], self.trailer.0, &self.trailer.1);
        if let Some((off, bytes)) = &self.chunk {
            overlay(&mut buf[..avail], *off, bytes);
        }
        self.pos = end;
        Ok(avail)
    }
}

impl Seek for SparseFrame {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.frame_len.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        self.pos = next.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(self.pos)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum ValidationTarget {
    SubsequentChunkMeta,
    SeekableTrailer,
    SeekableChunkMismatch,
}

fn check_subsequent_chunk_meta(l_seen: u64, n_seen: u64, len_i: u32, is_final_byte: u8, p_i: u64) {
    let f = chunk_fixture();
    let opened = f.opened();
    let i = n_seen;
    // Only allocate a small ciphertext buffer when metadata is rejected or len_i is small;
    // cap wire body at 0 bytes for invalid metadata so we verify metadata checks reject
    // BEFORE reading the ciphertext body.
    let valid = match is_final_byte {
        0 => {
            len_i as usize == CHUNK_SIZE
                && p_i == 0
                && l_seen
                    .checked_add(u64::from(len_i))
                    .is_some_and(|next| next < MAX_PAYLOAD_LEN)
        }
        1 => {
            if len_i == 0 || len_i as usize > CHUNK_SIZE {
                false
            } else if let Some(next_l) = l_seen
                .checked_add(u64::from(len_i))
                .filter(|&v| v <= MAX_PAYLOAD_LEN)
            {
                let m = opened
                    .header_len
                    .checked_add(next_l)
                    .and_then(|v| v.checked_add(n_seen.checked_mul(CHUNK_HEADER_SIZE as u64)?))
                    .and_then(|v| v.checked_add(TRAILER_SIZE as u64));
                m.is_some_and(|m| m <= MAX_MESSAGE_LEN && p_i <= MAX_MESSAGE_LEN - m)
            } else {
                false
            }
        }
        _ => false,
    };

    // Provide ciphertext bytes only for small valid final chunks; otherwise provide just the header
    // and assert invalid metadata fails without touching body (or valid large metadata hits short EOF).
    let ct_len = if valid && is_final_byte == 1 && len_i <= 64 {
        len_i as usize
    } else {
        0
    };
    let ct = vec![0x3cu8; ct_len];
    let hdr = f.signed_chunk_hdr(i, len_i, is_final_byte, p_i, &ct);
    let mut wire = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_len);
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&ct);

    let mut cursor = Cursor::new(wire.as_slice());
    let mut reader = FrameReader::new(&mut cursor, MAX_MESSAGE_LEN);
    let mut data = ChunkBuf::new(Vec::new(), false);
    let res = read_subsequent_chunk(&opened, &mut reader, i, l_seen, n_seen, &mut data);
    if valid && ct_len == len_i as usize {
        let (got_len, got_final, got_pad, kind) = res.unwrap();
        assert_eq!((got_len, got_final, got_pad), (len_i, true, p_i));
        assert!(verify_chunk(&opened, false, i, &kind, &mut data));
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
        if !valid {
            // Invalid metadata MUST reject before trying to resize/read ciphertext.
            assert!(data.is_empty());
        }
    }
}

fn check_seekable_trailer(frame_len: u64, p_trailer: u64, l_trailer: u64) {
    let f = chunk_fixture();
    let opened = f.opened();
    let min_frame = min_multi_chunk_frame_len(opened.header_len);
    let trailer_off = frame_len.saturating_sub(TRAILER_SIZE as u64);
    let trailer = f.signed_trailer(p_trailer, l_trailer);
    let mut input = SparseFrame {
        frame_len,
        pos: 0,
        trailer: (trailer_off, trailer),
        chunk: None,
    };

    let valid = frame_len >= min_frame
        && frame_len <= MAX_MESSAGE_LEN
        && l_trailer > CHUNK_SIZE as u64
        && l_trailer <= MAX_PAYLOAD_LEN
        && body_len(l_trailer).is_ok_and(|b| {
            let m = opened.header_len + b + TRAILER_SIZE as u64;
            p_trailer == frame_len && (m..=MAX_MESSAGE_LEN).contains(&p_trailer)
        });

    let res = SeekableState::open(opened, 0, frame_len, &mut input);
    if valid {
        let state = res.unwrap();
        assert_eq!(state.payload_len, l_trailer);
        let b = body_len(l_trailer).unwrap();
        let m = f.header_len + b + TRAILER_SIZE as u64;
        assert_eq!(state.padding_len, p_trailer - m);
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
    }
}

fn check_seekable_chunk_mismatch(len_i: u32, is_final_byte: u8, p_i: u64, pad: u64) {
    let f = chunk_fixture();
    let opened = f.opened();
    // 2-chunk message: chunk 0 = CHUNK_SIZE, chunk 1 = 17 bytes.
    let actual_len_1 = 17u32;
    let payload_len = CHUNK_SIZE as u64 + u64::from(actual_len_1);
    let b = body_len(payload_len).unwrap();
    let m = opened.header_len + b + TRAILER_SIZE as u64;
    let frame_len = m + pad;
    let trailer = f.signed_trailer(frame_len, payload_len);

    let mut ct_1 = vec![0x5au8; actual_len_1 as usize];
    Dem::new(&f.stream_key).apply_chunk(1, &mut ct_1);
    let hdr_1 = f.signed_chunk_hdr(1, len_i, is_final_byte, p_i, &ct_1);
    let mut chunk_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_1.len());
    chunk_bytes.extend_from_slice(&hdr_1);
    chunk_bytes.extend_from_slice(&ct_1);

    let mut input = SparseFrame {
        frame_len,
        pos: 0,
        trailer: (frame_len - TRAILER_SIZE as u64, trailer),
        chunk: Some((chunk_offset(opened.header_len, 1), chunk_bytes)),
    };
    let state = SeekableState::open(opened, 0, frame_len, &mut input).unwrap();
    let mut out = ChunkBuf::new(Vec::new(), false);
    let res = state.read_chunk(&mut input, 1, &mut out);
    let matches_trailer = len_i == actual_len_1 && is_final_byte == 1 && p_i == pad;
    if matches_trailer {
        res.unwrap();
        assert_eq!(&*out, &vec![0x5au8; actual_len_1 as usize]);
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
    }
}

fn chunk_and_trailer_inputs()
-> impl ValueGenerator<Output = (ValidationTarget, u8, u8, u8, u8, i8, i8)> {
    (
        produce::<ValidationTarget>(),
        produce::<u8>(),
        produce::<u8>(),
        one_value_of([0u8, 1, 2, 255]),
        produce::<u8>(),
        one_value_of([0i8, -1, 1]),
        one_value_of([0i8, -1, 1]),
    )
}

#[test]
fn short_inputs_cover_signed_chunk_and_trailer() {
    let cases = short_cases::<5, _>(chunk_and_trailer_inputs());
    use ValidationTarget::*;
    for target in [SubsequentChunkMeta, SeekableTrailer, SeekableChunkMismatch] {
        assert!(
            cases.iter().any(|&(t, ..)| t == target),
            "missing target {target:?}"
        );
    }
    for flag in [0u8, 1, 2, 255] {
        assert!(
            cases.iter().any(|&(_, _, _, f, ..)| f == flag),
            "missing flag {flag}"
        );
    }
}

#[test]
fn signed_chunk_and_trailer_boundaries() {
    let f = chunk_fixture();
    let c = CHUNK_SIZE as u32;
    let h = f.header_len;
    let max_chunks = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;
    let min_multi = min_multi_chunk_frame_len(h);

    // Subsequent chunk metadata boundaries including MAX_PAYLOAD_LEN and MAX_MESSAGE_LEN.
    for delta in -1..=1i64 {
        check_subsequent_chunk_meta(
            CHUNK_SIZE as u64,
            1,
            17u32.saturating_add_signed(delta as i32),
            1,
            0,
        );
        check_subsequent_chunk_meta(
            CHUNK_SIZE as u64,
            1,
            c.saturating_add_signed(delta as i32),
            0,
            0,
        );
        check_subsequent_chunk_meta(MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, max_chunks - 1, c, 0, 0);
        check_subsequent_chunk_meta(
            MAX_PAYLOAD_LEN - CHUNK_SIZE as u64,
            max_chunks - 1,
            c.saturating_add_signed(delta as i32),
            1,
            0,
        );
    }
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 0, 1, 0);
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, c, 0, 1);
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 17, 2, 0);
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 17, 1, u64::MAX);

    // Seekable trailer boundaries.
    for delta in -1..=1i64 {
        let fl = min_multi.saturating_add_signed(delta);
        check_seekable_trailer(fl, fl, CHUNK_SIZE as u64 + 1);
    }
    check_seekable_trailer(min_multi, min_multi, CHUNK_SIZE as u64);
    check_seekable_trailer(min_multi, min_multi + 1, CHUNK_SIZE as u64 + 1);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN);
    check_seekable_trailer(MAX_MESSAGE_LEN + 1, MAX_MESSAGE_LEN + 1, MAX_PAYLOAD_LEN);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN + 1);

    // Seekable chunk header vs trailer mismatch boundaries.
    check_seekable_chunk_mismatch(17, 1, 64, 64);
    check_seekable_chunk_mismatch(16, 1, 64, 64);
    check_seekable_chunk_mismatch(17, 0, 64, 64);
    check_seekable_chunk_mismatch(17, 2, 64, 64);
    check_seekable_chunk_mismatch(17, 1, 65, 64);
    check_seekable_chunk_mismatch(17, 1, 0, 64);
}

#[test]
fn signed_chunk_and_trailer_validation() {
    let f = chunk_fixture();
    let h = f.header_len;
    let c = CHUNK_SIZE as u32;
    let max_chunks = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;
    let min_multi = min_multi_chunk_frame_len(h);

    bolero::check!()
        .with_iterations(64)
        .with_generator(chunk_and_trailer_inputs())
        .cloned()
        .for_each(|(target, a, b, flag, pad_sel, d1, d2)| match target {
            ValidationTarget::SubsequentChunkMeta => {
                let (l_seen, n_seen) = match a % 5 {
                    0 => (CHUNK_SIZE as u64, 1),
                    1 => (2 * CHUNK_SIZE as u64, 2),
                    2 => (MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, max_chunks - 1),
                    3 => (MAX_PAYLOAD_LEN - 1, max_chunks - 1),
                    _ => (MAX_PAYLOAD_LEN, max_chunks),
                };
                let len_i = match b % 6 {
                    0 => 0,
                    1 => 1,
                    2 => 17,
                    3 => c.saturating_add_signed(i32::from(d1)),
                    4 => c + 1,
                    _ => u32::MAX,
                };
                let next_l = l_seen.saturating_add(u64::from(len_i));
                let m = h
                    .saturating_add(next_l)
                    .saturating_add(n_seen.saturating_mul(CHUNK_HEADER_SIZE as u64))
                    .saturating_add(TRAILER_SIZE as u64);
                let max_pad = MAX_MESSAGE_LEN.saturating_sub(m);
                let p_i = match pad_sel % 4 {
                    0 => 0,
                    1 => 64,
                    2 => max_pad,
                    _ => u64::MAX,
                }
                .saturating_add_signed(i64::from(d2));
                check_subsequent_chunk_meta(l_seen, n_seen, len_i, flag, p_i);
            }
            ValidationTarget::SeekableTrailer => {
                let l_trailer = match a % 7 {
                    0 => 0,
                    1 => 1,
                    2 => CHUNK_SIZE as u64,
                    3 => CHUNK_SIZE as u64 + 1,
                    4 => 2 * CHUNK_SIZE as u64 + 17,
                    5 => MAX_PAYLOAD_LEN,
                    _ => MAX_PAYLOAD_LEN + 1,
                }
                .saturating_add_signed(i64::from(d1));
                let m = body_len(l_trailer)
                    .map(|bl| h + bl + TRAILER_SIZE as u64)
                    .unwrap_or(min_multi);
                let frame_len = match b % 5 {
                    0 => min_multi.saturating_sub(1),
                    1 => m,
                    2 => m.saturating_add(usize::from(pad_sel) as u64),
                    3 => MAX_MESSAGE_LEN,
                    _ => MAX_MESSAGE_LEN + 1,
                }
                .saturating_add_signed(i64::from(d2));
                let p_trailer = match pad_sel % 4 {
                    0 => frame_len,
                    1 => frame_len.saturating_add_signed(i64::from(d1)),
                    2 => m.saturating_sub(1),
                    _ => u64::MAX,
                };
                check_seekable_trailer(frame_len, p_trailer, l_trailer);
            }
            ValidationTarget::SeekableChunkMismatch => {
                let pad = match pad_sel % 3 {
                    0 => 0,
                    1 => 64,
                    _ => CHUNK_SIZE as u64 + 13,
                };
                let len_i = match a % 4 {
                    0 => 17,
                    1 => 17u32.saturating_add_signed(i32::from(d1)),
                    2 => 0,
                    _ => c,
                };
                let p_i = match b % 4 {
                    0 => pad,
                    1 => pad.saturating_add_signed(i64::from(d2)),
                    2 => 0,
                    _ => u64::MAX,
                };
                check_seekable_chunk_mismatch(len_i, flag, p_i, pad);
            }
        });
}
