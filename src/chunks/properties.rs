use std::io::{self, Cursor, Read, Seek, SeekFrom};

use super::{
    stream::{read_subsequent_chunk, verify_chunk},
    *,
};
use crate::{
    Identity, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, Recipient, SecretKey,
    header::Opened,
    hypertree::{HypertreeSigner, Subtree, WOTS_N, pub_seed_of, wots_sign},
    layout::{
        PREFIX, RECIPIENT_ENTRY_SIZE, SUBTREE_CERT_SIZE, body_len, cert_offset, chunk_hdr_offset,
        min_multi_chunk_frame_len, total_certs,
    },
    signcryption::FrameReader,
    vectors::ENCRYPTION,
};
use bolero::{ValueGenerator, one_value_of, produce};

use crate::short_cases::short_cases;

struct ChunkTestFixture {
    sender_id: Identity,
    recipient: Recipient,
    cm: [u8; 64],
    stream_key: [u8; 32],
    header_len: u64,
    h_0: [u8; 64],
    tree_seed: [u8; WOTS_N],
    ht_root: [u8; WOTS_N],
    trailer_pk: [u8; WOTS_N],
    certs_0: Vec<[u8; SUBTREE_CERT_SIZE]>,
    sub_3_0: std::sync::Arc<Subtree>,
    root_1_0: [u8; WOTS_N],
    root_2_0: [u8; WOTS_N],
    root_3_0: [u8; WOTS_N],
}

fn chunk_fixture() -> &'static ChunkTestFixture {
    static FIXTURE: std::sync::LazyLock<ChunkTestFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[6]; // 16777217 (multi-chunk)
        let sender_id = SecretKey::from_slh_seed(&v.bytes("sender_slh_seed")).identity();
        let recipient = v.recipient_secret(0).receiver_entries().unwrap()[0]
            .1
            .clone();
        let cm = v.bytes("cm");
        let stream_key = v.bytes("k");
        let dem = Dem::new(&stream_key);
        let h_0 = v.bytes("h_0");
        let header_len = (PREFIX + RECIPIENT_ENTRY_SIZE) as u64;
        let tree_seed = v.bytes("tree_seed");
        let (mut ht, ht_root, trailer_pk) =
            HypertreeSigner::from_seed(Zeroizing::new(tree_seed), &cm);
        let (certs_0, sub_3_0) = ht.prepare_chunk(0, &dem, &cm);
        let root_1_0 = v.bytes("root_1_0");
        let root_2_0 = v.bytes("root_2_0");
        let root_3_0 = sub_3_0.root();
        ChunkTestFixture {
            sender_id,
            recipient,
            cm,
            stream_key,
            header_len,
            h_0,
            tree_seed,
            ht_root,
            trailer_pk,
            certs_0,
            sub_3_0,
            root_1_0,
            root_2_0,
            root_3_0,
        }
    });
    &FIXTURE
}

impl ChunkTestFixture {
    fn opened(&self) -> Opened {
        Opened {
            identities: crate::Identities {
                sender: self.sender_id,
                recipient: self.recipient.clone(),
            },
            cm: self.cm,
            dem: Dem::new(&self.stream_key),
            padded_recipient_count: 1,
            header_len: self.header_len,
            len_0: CHUNK_SIZE as u32,
            is_final_0: false,
            p_0: 0,
            h_0: self.h_0,
            ht_root: self.ht_root,
            trailer_pk: self.trailer_pk,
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
        let salt = [0x33; CHUNK_SALT_SIZE];
        let d_i = chunk_digest(&self.cm, i, &salt, &meta, ct_i);
        let j = i - 1;
        let t_3 = (j / 64) as u32;
        let leaf = (j % 64) as u8;
        let sig_i = wots_sign(&self.tree_seed, pub_seed_of(&self.cm), 3, t_3, leaf, &d_i);
        let path_i = if t_3 == 0 {
            self.sub_3_0.auth_path(leaf)
        } else {
            [0u8; HT_AUTH_SIZE]
        };
        seal_chunk_header(
            &Dem::new(&self.stream_key),
            &self.cm,
            i,
            &meta,
            &salt,
            &sig_i,
            &path_i,
        )
    }

    fn signed_trailer(&self, total: u64, payload_len: u64) -> [u8; TRAILER_SIZE] {
        let d_end = trailer_digest(&self.cm, total, payload_len);
        let sig_end = wots_sign(
            &self.tree_seed,
            pub_seed_of(&self.cm),
            TRAILER_LAYER,
            0,
            0,
            &d_end,
        );
        seal_trailer(
            &Dem::new(&self.stream_key),
            &self.cm,
            total,
            payload_len,
            &sig_end,
        )
    }
}

struct SparseFrame {
    frame_len: u64,
    pos: u64,
    overlays: Vec<(u64, Vec<u8>)>,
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

        for (region_start, bytes) in &self.overlays {
            let region_end = region_start.saturating_add(bytes.len() as u64);
            let lo = start.max(*region_start);
            let hi = end.min(region_end);
            if lo < hi {
                let dst_off = (lo - start) as usize;
                let src_off = (lo - region_start) as usize;
                let n = (hi - lo) as usize;
                buf[dst_off..dst_off + n].copy_from_slice(&bytes[src_off..src_off + n]);
            }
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
    let j = i - 1;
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
                    .and_then(|v| {
                        v.checked_add(
                            total_certs(n_seen + 1).checked_mul(SUBTREE_CERT_SIZE as u64)?,
                        )
                    })
                    .and_then(|v| v.checked_add(TRAILER_SIZE as u64));
                m.is_some_and(|m| m <= MAX_MESSAGE_LEN && p_i <= MAX_MESSAGE_LEN - m)
            } else {
                false
            }
        }
        _ => false,
    };

    let ct_len = if valid && is_final_byte == 1 && len_i <= 64 && j < 64 {
        len_i as usize
    } else {
        0
    };
    let ct = vec![0x3cu8; ct_len];
    let hdr = f.signed_chunk_hdr(i, len_i, is_final_byte, p_i, &ct);
    let mut wire = Vec::new();
    let mut cur_roots = [f.ht_root, f.root_1_0, f.root_2_0, f.root_3_0];
    if j == 0 {
        for cert in &f.certs_0 {
            wire.extend_from_slice(cert);
        }
    }
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&ct);

    let mut cursor = Cursor::new(wire.as_slice());
    let mut reader = FrameReader::new(&mut cursor, MAX_MESSAGE_LEN);
    let mut data = ChunkBuf::new(Vec::new(), false);
    let res = read_subsequent_chunk(
        &opened,
        &mut reader,
        &mut cur_roots,
        i,
        l_seen,
        n_seen,
        &mut data,
    );
    if valid && ct_len == len_i as usize && (j == 0 || !j.is_multiple_of(64)) {
        let (got_len, got_final, got_pad, kind) = res.unwrap();
        assert_eq!((got_len, got_final, got_pad), (len_i, true, p_i));
        assert!(verify_chunk(&opened, false, i, &kind, &mut data));
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
        if !valid {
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
        overlays: vec![(trailer_off, trailer.to_vec())],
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
        overlays: vec![
            (cert_offset(opened.header_len, 1, 0), f.certs_0[0].to_vec()),
            (cert_offset(opened.header_len, 2, 0), f.certs_0[1].to_vec()),
            (cert_offset(opened.header_len, 3, 0), f.certs_0[2].to_vec()),
            (chunk_hdr_offset(opened.header_len, 1), chunk_bytes),
            (frame_len - TRAILER_SIZE as u64, trailer.to_vec()),
        ],
    };
    let mut state = SeekableState::open(opened, 0, frame_len, &mut input).unwrap();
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

    for delta in -1..=1i64 {
        let fl = min_multi.saturating_add_signed(delta);
        check_seekable_trailer(fl, fl, CHUNK_SIZE as u64 + 1);
    }
    check_seekable_trailer(min_multi, min_multi, CHUNK_SIZE as u64);
    check_seekable_trailer(min_multi, min_multi + 1, CHUNK_SIZE as u64 + 1);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN);
    check_seekable_trailer(MAX_MESSAGE_LEN + 1, MAX_MESSAGE_LEN + 1, MAX_PAYLOAD_LEN);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN + 1);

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
                    .saturating_add(
                        total_certs(n_seen + 1).saturating_mul(SUBTREE_CERT_SIZE as u64),
                    )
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
