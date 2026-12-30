use std::{
    assert_matches,
    io::{self, Cursor, Read, Seek, SeekFrom},
};

use super::{stream::read_chunk, *};
use crate::{
    EncapsulationKey1024, Identity, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, SigningKey87,
    dem::TreeCipher,
    digest::TreeDomain,
    header::Opened,
    keys::sign_bytes,
    layout::{
        MIN_PADDED_RECIPIENTS, body_len, chunk_offset, header_len, min_frame_len, node_location,
        padme,
    },
    vectors::ENCRYPTION,
};
use proptest::prelude::*;

#[test]
fn lookahead_reuses_the_chunk_allocation() {
    let mut input = io::repeat(1).take((2 * CHUNK_SIZE + 1) as u64);
    let mut buf = ChunkBuf::new(Vec::new(), false);
    let carry = read_chunk_with_lookahead(&mut input, None, &mut buf).unwrap();
    assert_eq!(buf.capacity(), CHUNK_SIZE);
    let allocation = buf.as_ptr();
    let carry = read_chunk_with_lookahead(&mut input, carry, &mut buf).unwrap();
    assert_eq!(buf.as_ptr(), allocation);
    assert_eq!(carry, Some(1));
    assert_eq!(
        read_chunk_with_lookahead(&mut input, carry, &mut buf).unwrap(),
        None
    );
    assert_eq!(buf.as_ptr(), allocation);
    assert_eq!(buf.len(), 1);
}

struct ChunkTestFixture {
    sender: SigningKey87,
    recipient: (Identity, EncapsulationKey1024),
    cm: [u8; 64],
    stream_key: [u8; 32],
    region_digest: [u8; 64],
    header_len: u64,
}

fn chunk_fixture() -> &'static ChunkTestFixture {
    static FIXTURE: std::sync::LazyLock<ChunkTestFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[6];
        let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
        let (rec_id, rec_dk) = v.recipient_secret(0);
        let recipient = (rec_id, rec_dk.encapsulation_key().clone());
        let cm = v.bytes("cm");
        let stream_key = v.bytes("k");
        let region_digest = v.bytes("recipient_digest");
        let header_len = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        ChunkTestFixture {
            sender,
            recipient,
            cm,
            stream_key,
            region_digest,
            header_len,
        }
    });
    &FIXTURE
}

impl ChunkTestFixture {
    fn opened(&self) -> Opened {
        Opened {
            identities: crate::Identities {
                sender: self.sender.verifying_key().clone(),
                recipient: self.recipient.clone(),
            },
            cm: self.cm,
            dem: Dem::new(&self.stream_key),
            padded_recipient_count: MIN_PADDED_RECIPIENTS as u16,
            region_digest: self.region_digest,
            header_len: self.header_len,
            retained: Vec::new(),
        }
    }

    fn sealed_chunk_hdr(&self, i: u64, len_i: u32, is_final_byte: u8) -> [u8; CHUNK_HEADER_SIZE] {
        let mut meta = chunk_meta(len_i, false);
        meta[4] = is_final_byte;
        seal_chunk_header(&Dem::new(&self.stream_key), &self.cm, i, &meta)
    }

    fn signed_trailer(&self, payload_len: u64, body_root: &Hash) -> Box<[u8; TRAILER_SIZE]> {
        let h_pad = [0u8; 64];
        let sender_id = Identity::from_verifying_key(self.sender.verifying_key());
        let msg = message_sign_message(
            &self.cm,
            sender_id.as_bytes(),
            MIN_PADDED_RECIPIENTS as u16,
            &self.region_digest,
            payload_len,
            body_root,
            &h_pad,
        );
        let sig_end = sign_bytes(&self.sender, &msg, MESSAGE_SIG_CTX).unwrap();
        seal_trailer(
            &Dem::new(&self.stream_key),
            &self.cm,
            payload_len,
            body_root,
            &h_pad,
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

fn check_chunk_meta(l_seen: u64, i: u64, len_i: u32, is_final_byte: u8) {
    let f = chunk_fixture();
    let opened = f.opened();
    let valid = match is_final_byte {
        0 => {
            len_i as usize == CHUNK_SIZE
                && l_seen
                    .checked_add(u64::from(len_i))
                    .is_some_and(|next| next < MAX_PAYLOAD_LEN)
        }
        1 => {
            (i == 0 || len_i > 0)
                && len_i as usize <= CHUNK_SIZE
                && l_seen
                    .checked_add(u64::from(len_i))
                    .is_some_and(|next| next <= MAX_PAYLOAD_LEN)
        }
        _ => false,
    };

    let ct_len = if valid && is_final_byte == 1 && len_i <= 64 {
        len_i as usize
    } else {
        0
    };
    let ct = vec![0x3cu8; ct_len];
    let hdr = f.sealed_chunk_hdr(i, len_i, is_final_byte);
    let mut wire = Vec::with_capacity(CHUNK_HEADER_SIZE + ct.len());
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&ct);

    let mut cursor = Cursor::new(wire.as_slice());
    let mut data = ChunkBuf::new(Vec::new(), false);
    let mut seen = l_seen;
    let res = read_chunk(&opened, &mut cursor, i, &mut seen, &mut data);
    if valid && ct_len == len_i as usize {
        let (got_final, _body_key) = res.unwrap();
        assert!(got_final);
        assert_eq!(seen, l_seen + u64::from(len_i));
        assert_eq!(&*data, &ct);
    } else {
        assert_matches!(res, Err(Error::InvalidMessage));
        assert_eq!(seen, l_seen);
        if !valid {
            assert!(data.is_empty());
        }
    }
}

fn check_seekable_trailer(frame_len: u64, l_trailer: u64, wrong_empty_root: bool) {
    let f = chunk_fixture();
    let opened = f.opened();
    let min_frame = min_frame_len(opened.header_len);
    let trailer_off = frame_len.saturating_sub(TRAILER_SIZE as u64);
    let body_root = if l_trailer == 0 {
        if wrong_empty_root {
            [0xaa; 64]
        } else {
            TreeDomain::BODY.empty(&f.cm)
        }
    } else {
        [0xbb; 64]
    };
    let trailer = f.signed_trailer(l_trailer, &body_root);
    let mut input = SparseFrame {
        frame_len,
        pos: 0,
        overlays: vec![(trailer_off, trailer.to_vec())],
    };

    let valid = (min_frame..=MAX_MESSAGE_LEN).contains(&frame_len)
        && padme(frame_len) == frame_len
        && l_trailer <= MAX_PAYLOAD_LEN
        && !(l_trailer == 0 && wrong_empty_root)
        && body_len(l_trailer).is_ok_and(|b| {
            let m = opened.header_len + b + TRAILER_SIZE as u64;
            padme(m) == frame_len
        });

    let res = SeekableState::open(opened, 0, frame_len, &mut input);
    if valid {
        let (_, state) = res.unwrap();
        assert_eq!(state.payload_len, l_trailer);
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
    }
}

fn check_seekable_chunk_mismatch(len_i: u32, is_final_byte: u8) {
    let f = chunk_fixture();
    let opened = f.opened();
    let actual_len_1 = 17u32;
    let payload_len = CHUNK_SIZE as u64 + u64::from(actual_len_1);
    let b = body_len(payload_len).unwrap();
    let m = opened.header_len + b + TRAILER_SIZE as u64;
    let frame_len = padme(m);

    let dem = Dem::new(&f.stream_key);
    let mut ct_1 = vec![0x5au8; actual_len_1 as usize];
    dem.apply_chunk(1, &mut ct_1);
    let hdr_1 = f.sealed_chunk_hdr(1, len_i, is_final_byte);
    let mut chunk_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_1.len());
    chunk_bytes.extend_from_slice(&hdr_1);
    chunk_bytes.extend_from_slice(&ct_1);

    let leaf_0 = [0x11; 64];
    let leaf_1 = TreeDomain::BODY.leaf(&f.cm, 1, &ct_1);
    let body_root = TreeDomain::BODY.node(&f.cm, &[leaf_0, leaf_1]);
    let (node_off, node_idx) = node_location(opened.header_len, payload_len, 0, 2);
    let mut pair = [leaf_0, leaf_1];
    TreeCipher::default().apply_node(&dem, node_idx, &mut pair);
    let trailer = f.signed_trailer(payload_len, &body_root);

    let mut input = SparseFrame {
        frame_len,
        pos: 0,
        overlays: vec![
            (chunk_offset(opened.header_len, 1), chunk_bytes),
            (node_off, pair.as_flattened().to_vec()),
            (frame_len - TRAILER_SIZE as u64, trailer.to_vec()),
        ],
    };
    let (_, mut state) = SeekableState::open(opened, 0, frame_len, &mut input).unwrap();
    let mut out = ChunkBuf::new(Vec::new(), false);
    let res = state.read_chunk(&mut input, 1, &mut out);
    let matches_trailer = len_i == actual_len_1 && is_final_byte == 1;
    if matches_trailer {
        res.unwrap();
        assert_eq!(&*out, &vec![0x5au8; actual_len_1 as usize]);
    } else {
        assert_matches!(res, Err(Error::InvalidMessage));
    }
}

fn flag_strategy() -> impl Strategy<Value = u8> {
    prop::sample::select(&[0u8, 1, 2, 255][..])
}

#[test]
fn chunk_header_and_trailer_boundaries() {
    let f = chunk_fixture();
    let c = CHUNK_SIZE as u32;
    let h = f.header_len;
    let max_chunks = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;
    let min_frame = min_frame_len(h);
    let max_frame = padme(h + body_len(MAX_PAYLOAD_LEN).unwrap() + TRAILER_SIZE as u64);

    for delta in -1..=1i32 {
        check_chunk_meta(0, 0, 17u32.saturating_add_signed(delta), 1);
        check_chunk_meta(0, 0, c.saturating_add_signed(delta), 0);
        check_chunk_meta(CHUNK_SIZE as u64, 1, 17u32.saturating_add_signed(delta), 1);
        check_chunk_meta(CHUNK_SIZE as u64, 1, c.saturating_add_signed(delta), 0);
        check_chunk_meta(MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, max_chunks - 1, c, 0);
        check_chunk_meta(
            MAX_PAYLOAD_LEN - CHUNK_SIZE as u64,
            max_chunks - 1,
            c.saturating_add_signed(delta),
            1,
        );
    }
    check_chunk_meta(0, 0, 0, 1);
    check_chunk_meta(0, 0, 0, 0);
    check_chunk_meta(CHUNK_SIZE as u64, 1, 0, 1);
    check_chunk_meta(CHUNK_SIZE as u64, 1, 17, 2);

    for delta in -1..=1i64 {
        let fl = min_frame.saturating_add_signed(delta);
        check_seekable_trailer(fl, 0, false);
    }
    check_seekable_trailer(min_frame, 0, true);
    check_seekable_trailer(min_frame, 17, false);
    check_seekable_trailer(
        padme(h + body_len(CHUNK_SIZE as u64).unwrap() + TRAILER_SIZE as u64),
        CHUNK_SIZE as u64,
        false,
    );
    check_seekable_trailer(max_frame, MAX_PAYLOAD_LEN, false);
    check_seekable_trailer(max_frame + 1, MAX_PAYLOAD_LEN, false);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN + 1, false);
    check_seekable_trailer(MAX_MESSAGE_LEN + 1, MAX_PAYLOAD_LEN, false);

    check_seekable_chunk_mismatch(17, 1);
    check_seekable_chunk_mismatch(16, 1);
    check_seekable_chunk_mismatch(17, 0);
    check_seekable_chunk_mismatch(17, 2);
}

#[test]
fn chunk_meta_validation() {
    const C: u32 = CHUNK_SIZE as u32;
    const MAX_CHUNKS: u64 = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;

    let seen = prop::sample::select(
        &[
            (0u64, 0u64),
            (CHUNK_SIZE as u64, 1),
            (2 * CHUNK_SIZE as u64, 2),
            (MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, MAX_CHUNKS - 1),
            (MAX_PAYLOAD_LEN - 1, MAX_CHUNKS - 1),
            (MAX_PAYLOAD_LEN, MAX_CHUNKS),
        ][..],
    );
    let len_i = prop_oneof![
        prop::sample::select(&[0u32, 1, 17, C - 1, C, C + 1, u32::MAX][..]),
        0u32..=64,
    ];
    let inputs = (seen, len_i, flag_strategy())
        .prop_map(|((l_seen, i), len_i, flag)| (l_seen, i, len_i, flag));

    proptest!(
        crate::proptest_config(64, file!()),
        |((l_seen, i, len_i, flag) in inputs)| {
            check_chunk_meta(l_seen, i, len_i, flag);
        }
    );
}

#[test]
fn seekable_trailer_validation() {
    let f = chunk_fixture();
    let h = f.header_len;
    let min_frame = min_frame_len(h);

    let l_trailer = (
        prop::sample::select(
            &[
                0u64,
                1,
                CHUNK_SIZE as u64,
                CHUNK_SIZE as u64 + 1,
                2 * CHUNK_SIZE as u64 + 17,
                MAX_PAYLOAD_LEN,
                MAX_PAYLOAD_LEN + 1,
            ][..],
        ),
        -1i64..=1,
    )
        .prop_map(|(base, delta)| base.saturating_add_signed(delta));
    let inputs = l_trailer.prop_flat_map(move |l_trailer| {
        let expected_frame = body_len(l_trailer)
            .map(|bl| padme(h + bl + TRAILER_SIZE as u64))
            .unwrap_or(min_frame);
        let frame_len = (
            prop::sample::select(vec![
                min_frame.saturating_sub(1),
                expected_frame,
                MAX_MESSAGE_LEN,
                MAX_MESSAGE_LEN + 1,
            ]),
            -1i64..=1,
        )
            .prop_map(|(base, delta)| base.saturating_add_signed(delta));
        (frame_len, Just(l_trailer))
    });

    proptest!(
        crate::proptest_config(64, file!()),
        |((frame_len, l_trailer) in inputs, wrong_empty in any::<bool>())| {
            check_seekable_trailer(frame_len, l_trailer, wrong_empty);
        }
    );
}

#[test]
fn seekable_chunk_mismatch_validation() {
    const C: u32 = CHUNK_SIZE as u32;
    let len_i = prop::sample::select(&[0u32, 16, 17, 18, C][..]);
    let inputs = (len_i, flag_strategy());

    proptest!(
        crate::proptest_config(64, file!()),
        |((len_i, flag) in inputs)| {
            check_seekable_chunk_mismatch(len_i, flag);
        }
    );
}

#[test]
fn large_padding_round_trip_and_mismatch() {
    let cm = [0x5a; 64];
    let mut empty = Vec::new();
    let h_empty = write_padding(&mut empty, &cm, 0).unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        hash_padding(&mut empty.as_slice(), &cm, 0).unwrap(),
        h_empty
    );

    let pad_len = CHUNK_SIZE as u64 + 37;
    let mut padded = Vec::with_capacity(pad_len as usize);
    let h_pad = write_padding(&mut padded, &cm, pad_len).unwrap();
    assert_eq!(padded.len() as u64, pad_len);
    let mut expected = padding_hasher(&cm);
    expected.update(&padded);
    assert_eq!(h_pad, expected.finalize());
    assert_eq!(
        hash_padding(&mut padded.as_slice(), &cm, pad_len).unwrap(),
        h_pad
    );

    padded[CHUNK_SIZE + 12] ^= 1;
    assert_ne!(
        hash_padding(&mut padded.as_slice(), &cm, pad_len).unwrap(),
        h_pad
    );
}
