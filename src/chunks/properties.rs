use std::io::{self, Cursor, Read, Seek, SeekFrom};

use super::{
    stream::{read_subsequent_chunk, verify_chunk},
    *,
};
use crate::{
    EncapsulationKey1024, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, SigningKey256s, VerifyingKey256s,
    header::Opened,
    hypertree::{HypertreeSigner, Subtree, WOTS_N, WotsAddr, pub_seed_of, wots_sign},
    layout::{
        MIN_MESSAGE_LEN, MIN_PADDED_RECIPIENTS, SUBTREE_CERT_SIZE, body_len, cert_offset,
        chunk_hdr_offset, header_len, min_multi_chunk_frame_len, padme,
    },
    signcryption::FrameReader,
    vectors::ENCRYPTION,
};
use proptest::prelude::*;

struct ChunkTestFixture {
    sender_id: VerifyingKey256s,
    recipient: (VerifyingKey256s, EncapsulationKey1024),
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
        let sender_id = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"))
            .verifying_key()
            .clone();
        let (rec_vk, rec_dk) = v.recipient_secret(0);
        let recipient = (rec_vk, rec_dk.encapsulation_key().clone());
        let cm = v.bytes("cm");
        let stream_key = v.bytes("k");
        let dem = Dem::new(&stream_key);
        let h_0 = v.bytes("h_0");
        let header_len = header_len(MIN_PADDED_RECIPIENTS).unwrap();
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
                sender: self.sender_id.clone(),
                recipient: self.recipient.clone(),
            },
            cm: self.cm,
            dem: Dem::new(&self.stream_key),
            padded_recipient_count: MIN_PADDED_RECIPIENTS,
            header_len: self.header_len,
            len_0: CHUNK_SIZE as u32,
            is_final_0: false,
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
        ct_i: &[u8],
    ) -> Box<[u8; CHUNK_HEADER_SIZE]> {
        let mut meta = chunk_meta(len_i, false);
        meta[4] = is_final_byte;
        let salt = [0x33; CHUNK_SALT_SIZE];
        let d_i = chunk_digest(&self.cm, i, &salt, &meta, ct_i);
        let addr = WotsAddr::chunk(i);
        let sig_i = wots_sign(&self.tree_seed, pub_seed_of(&self.cm), addr, &d_i);
        let path_i = if addr.tree == 0 {
            self.sub_3_0.auth_path(addr.leaf)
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

    fn signed_trailer(&self, payload_len: u64) -> Box<[u8; TRAILER_SIZE]> {
        let d_end = trailer_digest(&self.cm, payload_len);
        let sig_end = wots_sign(
            &self.tree_seed,
            pub_seed_of(&self.cm),
            WotsAddr::trailer(),
            &d_end,
        );
        seal_trailer(&Dem::new(&self.stream_key), &self.cm, payload_len, &sig_end)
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

fn check_subsequent_chunk_meta(l_seen: u64, n_seen: u64, len_i: u32, is_final_byte: u8) {
    let f = chunk_fixture();
    let opened = f.opened();
    let i = n_seen;
    let j = i - 1;
    let valid = match is_final_byte {
        0 => {
            len_i as usize == CHUNK_SIZE
                && l_seen
                    .checked_add(u64::from(len_i))
                    .is_some_and(|next| next < MAX_PAYLOAD_LEN)
        }
        1 => {
            len_i > 0
                && len_i as usize <= CHUNK_SIZE
                && l_seen
                    .checked_add(u64::from(len_i))
                    .is_some_and(|next| next <= MAX_PAYLOAD_LEN)
        }
        _ => false,
    };

    let ct_len = if valid && is_final_byte == 1 && len_i <= 64 && j < 64 {
        len_i as usize
    } else {
        0
    };
    let ct = vec![0x3cu8; ct_len];
    let hdr = f.signed_chunk_hdr(i, len_i, is_final_byte, &ct);
    let mut wire = Vec::new();
    let mut cur_roots = [f.ht_root, f.root_1_0, f.root_2_0, f.root_3_0];
    if j == 0 {
        for cert in &f.certs_0 {
            wire.extend_from_slice(cert);
        }
    }
    wire.extend_from_slice(&*hdr);
    wire.extend_from_slice(&ct);

    let mut cursor = Cursor::new(wire.as_slice());
    let mut reader = FrameReader::new(&mut cursor, MAX_MESSAGE_LEN);
    let mut data = ChunkBuf::new(Vec::new(), false);
    let res = read_subsequent_chunk(&opened, &mut reader, &mut cur_roots, i, l_seen, &mut data);
    if valid && ct_len == len_i as usize && (j == 0 || !j.is_multiple_of(64)) {
        let (got_len, got_final, kind) = res.unwrap();
        assert_eq!((got_len, got_final), (len_i, true));
        assert!(verify_chunk(&opened, false, i, &kind, &mut data));
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
        if !valid {
            assert!(data.is_empty());
        }
    }
}

fn check_seekable_trailer(frame_len: u64, l_trailer: u64) {
    let f = chunk_fixture();
    let opened = f.opened();
    let min_frame = min_multi_chunk_frame_len(opened.header_len);
    let trailer_off = frame_len.saturating_sub(TRAILER_SIZE as u64);
    let trailer = f.signed_trailer(l_trailer);
    let mut input = SparseFrame {
        frame_len,
        pos: 0,
        overlays: vec![(trailer_off, trailer.to_vec())],
    };

    let valid = (MIN_MESSAGE_LEN..=MAX_MESSAGE_LEN).contains(&frame_len)
        && padme(frame_len) == frame_len
        && frame_len >= min_frame
        && l_trailer > CHUNK_SIZE as u64
        && l_trailer <= MAX_PAYLOAD_LEN
        && body_len(l_trailer).is_ok_and(|b| {
            let m = opened.header_len + b + TRAILER_SIZE as u64;
            padme(m) == frame_len
        });

    let res = SeekableState::open(opened, 0, frame_len, &mut input);
    if valid {
        let state = res.unwrap();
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
    let trailer = f.signed_trailer(payload_len);

    let mut ct_1 = vec![0x5au8; actual_len_1 as usize];
    Dem::new(&f.stream_key).apply_chunk(1, &mut ct_1);
    let hdr_1 = f.signed_chunk_hdr(1, len_i, is_final_byte, &ct_1);
    let mut chunk_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_1.len());
    chunk_bytes.extend_from_slice(&*hdr_1);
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
    let matches_trailer = len_i == actual_len_1 && is_final_byte == 1;
    if matches_trailer {
        res.unwrap();
        assert_eq!(&*out, &vec![0x5au8; actual_len_1 as usize]);
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
    }
}

fn flag_strategy() -> impl Strategy<Value = u8> {
    prop::sample::select(&[0u8, 1, 2, 255][..])
}

#[test]
fn signed_chunk_and_trailer_boundaries() {
    let f = chunk_fixture();
    let c = CHUNK_SIZE as u32;
    let h = f.header_len;
    let max_chunks = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;
    let min_multi = min_multi_chunk_frame_len(h);
    let max_frame = padme(h + body_len(MAX_PAYLOAD_LEN).unwrap() + TRAILER_SIZE as u64);

    for delta in -1..=1i32 {
        check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 17u32.saturating_add_signed(delta), 1);
        check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, c.saturating_add_signed(delta), 0);
        check_subsequent_chunk_meta(MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, max_chunks - 1, c, 0);
        check_subsequent_chunk_meta(
            MAX_PAYLOAD_LEN - CHUNK_SIZE as u64,
            max_chunks - 1,
            c.saturating_add_signed(delta),
            1,
        );
    }
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 0, 1);
    check_subsequent_chunk_meta(CHUNK_SIZE as u64, 1, 17, 2);

    for delta in -1..=1i64 {
        let fl = min_multi.saturating_add_signed(delta);
        check_seekable_trailer(fl, CHUNK_SIZE as u64 + 1);
    }
    check_seekable_trailer(min_multi, CHUNK_SIZE as u64);
    check_seekable_trailer(max_frame, MAX_PAYLOAD_LEN);
    check_seekable_trailer(max_frame + 1, MAX_PAYLOAD_LEN);
    check_seekable_trailer(MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN + 1);
    check_seekable_trailer(MAX_MESSAGE_LEN + 1, MAX_PAYLOAD_LEN);

    check_seekable_chunk_mismatch(17, 1);
    check_seekable_chunk_mismatch(16, 1);
    check_seekable_chunk_mismatch(17, 0);
    check_seekable_chunk_mismatch(17, 2);
}

#[test]
fn subsequent_chunk_meta_validation() {
    const C: u32 = CHUNK_SIZE as u32;
    const MAX_CHUNKS: u64 = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;

    let seen = prop::sample::select(
        &[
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
        .prop_map(|((l_seen, n_seen), len_i, flag)| (l_seen, n_seen, len_i, flag));

    proptest!(
        crate::proptest_config(64, file!()),
        |((l_seen, n_seen, len_i, flag) in inputs)| {
            check_subsequent_chunk_meta(l_seen, n_seen, len_i, flag);
        }
    );
}

#[test]
fn seekable_trailer_validation() {
    let f = chunk_fixture();
    let h = f.header_len;
    let min_multi = min_multi_chunk_frame_len(h);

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
            .unwrap_or(min_multi);
        let frame_len = (
            prop::sample::select(vec![
                min_multi.saturating_sub(1),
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
        |((frame_len, l_trailer) in inputs)| {
            check_seekable_trailer(frame_len, l_trailer);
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
fn multi_segment_padding_round_trip_and_mismatch() {
    let dem = Dem::new(&[0x5a; 32]);
    let pad_len = CHUNK_SIZE as u64 + 37;
    let mut padded = Vec::with_capacity(pad_len as usize);
    write_padding(&mut padded, &dem, pad_len).unwrap();
    assert_eq!(padded.len() as u64, pad_len);
    verify_padding(&mut padded.as_slice(), &dem, pad_len).unwrap();

    padded[CHUNK_SIZE + 12] ^= 1;
    assert!(matches!(
        verify_padding(&mut padded.as_slice(), &dem, pad_len),
        Err(Error::InvalidMessage)
    ));
}
