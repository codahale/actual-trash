#![no_main]

use std::{
    assert_matches,
    collections::HashMap,
    io::{self, Cursor as IoCursor, Read, Seek, SeekFrom, Write},
    sync::LazyLock,
};

use actual_trash_fuzz::{
    Cursor,
    fixtures::{payload, pools, test_keys},
};
use actual_trash_messages::{
    __fuzz::{
        chunks::{
            apply_chunk, apply_tree_node, body_empty_hash, body_leaf_hash, body_node_hash,
            check_read_chunk, open_and_read_seekable_chunk, open_seekable,
            seal_forged_chunk_header, seal_signed_trailer,
        },
        digest::build_detached,
        header::{DerivedKeys, generate_recipient_entry, hash_region, read_capped},
        index::{NODE_SIZE, emit_preorder, left_count},
        layout::{
            CHUNK_HEADER_SIZE, MIN_MESSAGE_LEN, MIN_PADDED_RECIPIENTS, PREFIX,
            RECIPIENT_ENTRY_SIZE, TRAILER_SIZE, body_len, chunk_offset, header_len,
            is_valid_padded_recipient_count, max_padded_recipients_for_frame, min_frame_len,
            node_location, padme,
        },
    },
    CHUNK_SIZE, DecapsulationKey1024, EncapsulationKey1024, Error, Identity, MAX_MESSAGE_LEN,
    MAX_PAYLOAD_LEN, MAX_RECIPIENTS, SigningKey87,
};
use libfuzzer_sys::fuzz_target;

struct SemanticFixture {
    sender: &'static SigningKey87,
    sender_id: Identity,
    other_sender: Identity,
    receiver_id: Identity,
    receiver_dk: &'static DecapsulationKey1024,
    recipient: (Identity, EncapsulationKey1024),
    keys: DerivedKeys,
    real_entry: [u8; RECIPIENT_ENTRY_SIZE],
    decoy_entry: [u8; RECIPIENT_ENTRY_SIZE],
    default_h_r: [u8; 64],
    default_header_len: u64,
    batch_source: Vec<u8>,
}

fn fixture() -> &'static SemanticFixture {
    static BUILT: LazyLock<SemanticFixture> = LazyLock::new(|| {
        let all = test_keys();
        let sender = &all.signing[2];
        let sender_id = all.identities[2];
        let other_sender = all.identities[9];
        let receiver_id = all.identities[1];
        let receiver_dk = &all.decapsulation[1];
        let recipient = (receiver_id, receiver_dk.encapsulation_key().clone());
        let z = [0x42u8; 64];
        let keys = DerivedKeys::derive(&z, &sender_id);
        let cm = keys.cm();
        let real_entry = generate_recipient_entry(&receiver_id, &recipient.1, &cm, &z).unwrap();
        let mut wrong_z = z;
        wrong_z[0] ^= 0x80;
        let decoy_entry =
            generate_recipient_entry(&receiver_id, &recipient.1, &cm, &wrong_z).unwrap();
        let mut region = vec![0u8; MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE];
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&real_entry);
        let default_h_r = hash_region(&region);
        let default_header_len = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        let batch_source = payload(89, 2 * CHUNK_SIZE + 64);
        SemanticFixture {
            sender,
            sender_id,
            other_sender,
            receiver_id,
            receiver_dk,
            recipient,
            keys,
            real_entry,
            decoy_entry,
            default_h_r,
            default_header_len,
            batch_source,
        }
    });
    &BUILT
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

struct ChunkedReader<'a> {
    bytes: &'a [u8],
    step: usize,
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.step.max(1));
        self.bytes.read(&mut buf[..n])
    }
}

// Mode 0: Valid-GCM forged manifest & recipient discovery (`header::read_capped`).
fn fuzz_forged_manifest(input: &mut Cursor<'_>) {
    let f = fixture();
    let count_choices: [u16; 14] = [
        0,
        1,
        7,
        8,
        9,
        10,
        16,
        32,
        40,
        64,
        3_968,
        3_969,
        MAX_RECIPIENTS as u16,
        u16::MAX,
    ];
    let s = if input.bool() {
        count_choices[usize::from(input.u8()) % count_choices.len()]
    } else {
        input.u16()
    };
    let s_usize = usize::from(s);
    let valid_s = is_valid_padded_recipient_count(s_usize);
    let cap_choices = [
        0usize,
        1,
        7,
        8,
        10,
        16,
        64,
        MAX_RECIPIENTS,
        MAX_RECIPIENTS + 1,
    ];
    let max_candidates = cap_choices[usize::from(input.u8()) % cap_choices.len()];
    let capped = max_candidates.min(MAX_RECIPIENTS);

    // Keep region buffers bounded to <= 64 entries unless s is small and valid.
    let region_entries = if valid_s && s_usize <= 64 {
        s_usize
    } else {
        1 + usize::from(input.u8() % 12)
    };
    let real_index = usize::from(input.u8()) % region_entries;
    let insert_decoy = input.bool() && real_index > 0;
    let corrupt_h_r = input.bool();
    let include_sender = input.bool();
    let truncate_region = input.bool();
    let trailing_len = usize::from(input.u8() % 64);
    let read_step = [
        1usize,
        RECIPIENT_ENTRY_SIZE - 1,
        RECIPIENT_ENTRY_SIZE,
        RECIPIENT_ENTRY_SIZE + 1,
        8 * RECIPIENT_ENTRY_SIZE,
    ][usize::from(input.u8()) % 5];

    let mut region = vec![0u8; region_entries * RECIPIENT_ENTRY_SIZE];
    if insert_decoy {
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.decoy_entry);
    }
    let off = real_index * RECIPIENT_ENTRY_SIZE;
    region[off..off + RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.real_entry);

    let mut h_r = hash_region(&region);
    if corrupt_h_r {
        h_r[usize::from(input.u8()) % 64] ^= input.u8().max(1);
    }
    let sealed = f.keys.seal_manifest(f.sender.verifying_key(), s, &h_r);
    let trailing = vec![0x5au8; trailing_len];
    let mut wire = Vec::with_capacity(PREFIX + region.len() + trailing_len);
    wire.extend_from_slice(&f.keys.cm());
    wire.extend_from_slice(&*sealed);
    wire.extend_from_slice(&region);
    wire.extend_from_slice(&trailing);
    if truncate_region {
        let cut = PREFIX + (usize::from(input.u16()) % region.len().max(1));
        wire.truncate(cut);
    }

    let receivers = [(f.receiver_id, f.receiver_dk)];
    let senders: &[Identity] = if include_sender {
        &[f.other_sender, f.sender_id]
    } else {
        &[f.other_sender]
    };
    let mut reader = ChunkedReader {
        bytes: &wire,
        step: read_step,
    };
    let res = read_capped(&mut reader, &receivers, senders, max_candidates);

    let should_succeed = valid_s
        && include_sender
        && !corrupt_h_r
        && !truncate_region
        && capped > 0
        && s_usize <= capped
        && s_usize == region_entries
        && real_index < s_usize;

    if should_succeed {
        let opened = res.unwrap();
        assert_eq!(opened.identities.sender, *f.sender.verifying_key());
        assert_eq!(opened.identities.recipient, f.recipient);
        assert_eq!(opened.padded_recipient_count, s);
        assert_eq!(opened.region_digest, h_r);
        assert_eq!(opened.header_len, header_len(s_usize).unwrap());
        let mut rest = opened.retained;
        rest.extend_from_slice(reader.bytes);
        assert_eq!(rest, trailing);
    } else {
        assert!(matches!(res, Err(Error::InvalidMessage)));
    }
}

// Mode 1: Valid-GCM forged `ChunkMeta` validation (`chunks::read_chunk`).
fn fuzz_forged_chunk_meta(input: &mut Cursor<'_>) {
    let f = fixture();
    const C: u32 = CHUNK_SIZE as u32;
    const MAX_CHUNKS: u64 = MAX_PAYLOAD_LEN / CHUNK_SIZE as u64;
    let seen_edges = [
        (0u64, 0u64),
        (CHUNK_SIZE as u64, 1),
        (2 * CHUNK_SIZE as u64, 2),
        (MAX_PAYLOAD_LEN - CHUNK_SIZE as u64, MAX_CHUNKS - 1),
        (MAX_PAYLOAD_LEN - 1, MAX_CHUNKS - 1),
        (MAX_PAYLOAD_LEN, MAX_CHUNKS),
        (u64::MAX - 16, MAX_CHUNKS),
    ];
    let (l_seen, i) = if input.bool() {
        seen_edges[usize::from(input.u8()) % seen_edges.len()]
    } else {
        (input.u64(), input.u64())
    };
    let len_edges = [0u32, 1, 17, 64, C - 1, C, C + 1, u32::MAX];
    let len_i = match input.u8() % 3 {
        0 => len_edges[usize::from(input.u8()) % len_edges.len()],
        1 => u32::from(input.u8() % 65),
        _ => input.u32(),
    };
    let is_final_byte = match input.u8() % 4 {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => input.u8(),
    };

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
    let hdr = seal_forged_chunk_header(&f.keys.stream_key(), &f.keys.cm(), i, len_i, is_final_byte);
    let mut wire = Vec::with_capacity(CHUNK_HEADER_SIZE + ct.len());
    wire.extend_from_slice(&hdr);
    wire.extend_from_slice(&ct);

    let mut seen = l_seen;
    let res = check_read_chunk(
        f.sender.verifying_key().clone(),
        f.recipient.clone(),
        f.keys.cm(),
        &f.keys.stream_key(),
        MIN_PADDED_RECIPIENTS as u16,
        f.default_h_r,
        f.default_header_len,
        &mut IoCursor::new(wire.as_slice()),
        i,
        &mut seen,
    );
    if valid && ct_len == len_i as usize {
        let (got_final, data) = res.unwrap();
        assert!(got_final);
        assert_eq!(seen, l_seen + u64::from(len_i));
        assert_eq!(data, ct);
    } else {
        assert_matches!(res, Err(Error::InvalidMessage));
        assert_eq!(seen, l_seen);
    }
}

// Mode 2: Valid-GCM + signed Trailer over `SparseFrame` (up to 260 TiB) & chunk mismatch.
fn fuzz_seekable_trailer_and_chunk(input: &mut Cursor<'_>) {
    let f = fixture();
    let h = f.default_header_len;
    let min_frame = min_frame_len(h);

    if input.bool() {
        let l_edges = [
            0u64,
            1,
            CHUNK_SIZE as u64 - 1,
            CHUNK_SIZE as u64,
            CHUNK_SIZE as u64 + 1,
            MAX_PAYLOAD_LEN - 1,
            MAX_PAYLOAD_LEN,
            MAX_PAYLOAD_LEN + 1,
            u64::MAX,
        ];
        let l_trailer = if input.bool() {
            l_edges[usize::from(input.u8()) % l_edges.len()]
        } else {
            input.u64()
        };
        let expected_frame = body_len(l_trailer)
            .map(|bl| padme(h + bl + TRAILER_SIZE as u64))
            .unwrap_or(min_frame);
        let frame_edges = [
            0u64,
            MIN_MESSAGE_LEN - 1,
            min_frame,
            expected_frame.saturating_sub(1),
            expected_frame,
            expected_frame.saturating_add(1),
            MAX_MESSAGE_LEN,
            MAX_MESSAGE_LEN + 1,
        ];
        let frame_len = frame_edges[usize::from(input.u8()) % frame_edges.len()];
        let base = u64::from(input.u8() % 64);
        let wrong_empty_root = input.bool();
        let corrupt_sig = input.bool();

        let body_root = if l_trailer == 0 && !wrong_empty_root {
            body_empty_hash(&f.keys.cm())
        } else {
            [0xbb; 64]
        };

        let mut overlays = Vec::new();
        // Only run ML-DSA-87 sign when `SeekableState::open` will actually read the trailer.
        if (min_frame..=MAX_MESSAGE_LEN).contains(&frame_len) && padme(frame_len) == frame_len {
            let trailer = seal_signed_trailer(
                f.sender,
                &f.keys.stream_key(),
                &f.keys.cm(),
                MIN_PADDED_RECIPIENTS as u16,
                &f.default_h_r,
                l_trailer,
                &body_root,
                &[0u8; 64],
                corrupt_sig,
            );
            overlays.push((base + frame_len - TRAILER_SIZE as u64, trailer.to_vec()));
        }

        let mut sparse = SparseFrame {
            frame_len: base + frame_len,
            pos: base,
            overlays,
        };
        let res = open_seekable(
            f.sender.verifying_key().clone(),
            f.recipient.clone(),
            f.keys.cm(),
            &f.keys.stream_key(),
            MIN_PADDED_RECIPIENTS as u16,
            f.default_h_r,
            h,
            base,
            frame_len,
            &mut sparse,
        );
        let valid = (min_frame..=MAX_MESSAGE_LEN).contains(&frame_len)
            && padme(frame_len) == frame_len
            && !corrupt_sig
            && l_trailer <= MAX_PAYLOAD_LEN
            && !(l_trailer == 0 && wrong_empty_root)
            && body_len(l_trailer).is_ok_and(|bl| padme(h + bl + TRAILER_SIZE as u64) == frame_len);
        if valid {
            assert_eq!(res.unwrap(), l_trailer);
        } else {
            assert!(matches!(res, Err(Error::InvalidMessage)));
        }

        // Cross-check layout helper invariants on `frame_len`.
        let max_s = max_padded_recipients_for_frame(frame_len);
        assert!(max_s == 0 || is_valid_padded_recipient_count(max_s));
    } else {
        // Test SeekableState::read_chunk with valid-GCM forged chunk_meta mismatching signed trailer.
        let actual_len_1 = 17u32;
        let payload_len = CHUNK_SIZE as u64 + u64::from(actual_len_1);
        let frame_len = padme(h + body_len(payload_len).unwrap() + TRAILER_SIZE as u64);
        let len_i = [0u32, 16, 17, 18, CHUNK_SIZE as u32][usize::from(input.u8()) % 5];
        let is_final_byte = [0u8, 1, 2, 255][usize::from(input.u8()) % 4];
        let base = u64::from(input.u8() % 32);

        let stream_key = f.keys.stream_key();
        let cm = f.keys.cm();
        let mut ct_1 = vec![0x5au8; actual_len_1 as usize];
        apply_chunk(&stream_key, 1, &mut ct_1);
        let hdr_1 = seal_forged_chunk_header(&stream_key, &cm, 1, len_i, is_final_byte);
        let mut chunk_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_1.len());
        chunk_bytes.extend_from_slice(&hdr_1);
        chunk_bytes.extend_from_slice(&ct_1);

        let leaf_0 = [0x11; 64];
        let leaf_1 = body_leaf_hash(&cm, 1, &ct_1);
        let body_root = body_node_hash(&cm, &[leaf_0, leaf_1]);
        let (node_off, node_idx) = node_location(h, payload_len, 0, 2);
        let mut pair = [leaf_0, leaf_1];
        apply_tree_node(&stream_key, node_idx, &mut pair);
        let trailer = seal_signed_trailer(
            f.sender,
            &stream_key,
            &cm,
            MIN_PADDED_RECIPIENTS as u16,
            &f.default_h_r,
            payload_len,
            &body_root,
            &[0u8; 64],
            false,
        );

        let mut sparse = SparseFrame {
            frame_len: base + frame_len,
            pos: base,
            overlays: vec![
                (base + chunk_offset(h, 1), chunk_bytes),
                (base + node_off, pair.as_flattened().to_vec()),
                (base + frame_len - TRAILER_SIZE as u64, trailer.to_vec()),
            ],
        };
        let res = open_and_read_seekable_chunk(
            f.sender.verifying_key().clone(),
            f.recipient.clone(),
            cm,
            &stream_key,
            MIN_PADDED_RECIPIENTS as u16,
            f.default_h_r,
            h,
            base,
            frame_len,
            1,
            &mut sparse,
        );
        if len_i == actual_len_1 && is_final_byte == 1 {
            assert_eq!(res.unwrap(), vec![0x5au8; actual_len_1 as usize]);
        } else {
            assert_matches!(res, Err(Error::InvalidMessage));
        }
    }
}

// Mode 3: Detached index batched preorder emission (0..=1,025 leaves) + `node_location` check.
fn fuzz_preorder_emit_and_layout(input: &mut Cursor<'_>) {
    fn unbatched(
        scratch: &mut (impl Read + Seek),
        output: &mut impl Write,
        start: u64,
        leaves: u64,
    ) -> io::Result<()> {
        if leaves <= 1 {
            return Ok(());
        }
        let mut pair = [0u8; NODE_SIZE as usize];
        scratch.seek(SeekFrom::Start(start + (leaves - 2) * NODE_SIZE))?;
        scratch.read_exact(&mut pair)?;
        output.write_all(&pair)?;
        let k = left_count(leaves);
        unbatched(scratch, output, start, k)?;
        unbatched(scratch, output, start + (k - 1) * NODE_SIZE, leaves - k)
    }

    let leaves = u64::from(input.u16() % 1_026);
    let seed = input.u8();
    let count = leaves.saturating_sub(1) as usize;
    let mut records = vec![0u8; count * NODE_SIZE as usize];
    for (idx, rec) in records
        .as_chunks_mut::<{ NODE_SIZE as usize }>()
        .0
        .iter_mut()
        .enumerate()
    {
        rec[..8].copy_from_slice(&(idx as u64).to_be_bytes());
        rec[NODE_SIZE as usize - 1] = seed.wrapping_add(idx as u8);
    }
    let mut fast = Vec::with_capacity(records.len());
    let mut expected = Vec::with_capacity(records.len());
    emit_preorder(&mut IoCursor::new(&records), &mut fast, leaves).unwrap();
    unbatched(&mut IoCursor::new(&records), &mut expected, 0, leaves).unwrap();
    assert_eq!(fast, expected);

    // Cross-check inline postorder `node_location` on 1..=129 chunks.
    let n = 1 + u64::from(input.u8() % 129);
    let last_len = [1u64, 37, CHUNK_SIZE as u64][usize::from(input.u8()) % 3];
    let payload_len = (n - 1) * CHUNK_SIZE as u64 + last_len;
    let h = header_len(MIN_PADDED_RECIPIENTS).unwrap();
    let mut pos = h;
    let mut node_idx = 0u64;
    let mut stack: Vec<(u64, u64)> = Vec::new();
    let mut map: HashMap<(u64, u64), (u64, u64)> = HashMap::new();
    for i in 0..n {
        assert_eq!(pos, chunk_offset(h, i));
        let clen = if i == n - 1 {
            last_len
        } else {
            CHUNK_SIZE as u64
        };
        pos += CHUNK_HEADER_SIZE as u64 + clen;
        let mut cur = (i, 1u64);
        for _ in 0..(i + 1).trailing_zeros() {
            let left = stack.pop().unwrap();
            let merged = (left.0, left.1 + cur.1);
            map.insert(merged, (pos, node_idx));
            pos += NODE_SIZE;
            node_idx += 1;
            cur = merged;
        }
        stack.push(cur);
    }
    while stack.len() > 1 {
        let right = stack.pop().unwrap();
        let left = stack.pop().unwrap();
        let merged = (left.0, left.1 + right.1);
        map.insert(merged, (pos, node_idx));
        pos += NODE_SIZE;
        node_idx += 1;
        stack.push(merged);
    }
    for (&(base, m), &(off, idx)) in &map {
        assert_eq!(node_location(h, payload_len, base, m), (off, idx));
    }
}

struct FaultyBatchReader<'a> {
    bytes: &'a [u8],
    pos: usize,
    fail_at: Option<usize>,
    step: usize,
    interrupt_every: usize,
    calls: usize,
}

impl Read for FaultyBatchReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(at) = self.fail_at
            && self.pos == at
            && !buf.is_empty()
        {
            return Err(io::Error::other("injected batch fault"));
        }
        let limit = self.fail_at.unwrap_or(usize::MAX).min(self.bytes.len());
        let n = buf.len().min(limit - self.pos).min(self.step.max(1));
        buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// Mode 4: Detached leaf hashing pipeline (`digest::build_detached`) across pools & faults.
fn fuzz_detached_pipeline(input: &mut Cursor<'_>) {
    let f = fixture();
    let len_choices = [
        0usize,
        1,
        17,
        CHUNK_SIZE - 1,
        CHUNK_SIZE,
        CHUNK_SIZE + 1,
        2 * CHUNK_SIZE - 1,
        2 * CHUNK_SIZE,
        2 * CHUNK_SIZE + 1,
    ];
    let len = if input.bool() {
        len_choices[usize::from(input.u8()) % len_choices.len()]
    } else {
        usize::from(input.u16())
    };
    let parallel = input.bool();
    let step = if len >= CHUNK_SIZE {
        16_384 + usize::from(input.u16())
    } else {
        1 + usize::from(input.u16() % 4_096)
    };
    let interrupt_every = [0usize, 2, 3, 5, 7][usize::from(input.u8()) % 5];
    let fail_at = match input.u8() % 5 {
        0 | 1 => None,
        2 => Some(0),
        3 => Some(CHUNK_SIZE.min(len)),
        _ => Some((input.u32() as usize) % (len + 1)),
    };

    let source = &f.batch_source[..len];
    let mut reader = FaultyBatchReader {
        bytes: source,
        pos: 0,
        fail_at,
        step,
        interrupt_every,
        calls: 0,
    };
    let mut scratch = Vec::new();
    let mut staged = Vec::new();
    let pool = if parallel { &pools().1 } else { &pools().0 };
    let res = pool.install(|| build_detached(&[0x33; 32], &mut reader, &mut scratch, &mut staged));
    if let Some(at) = fail_at {
        assert_matches!(res, Err(Error::Io(_)));
        assert_eq!(staged, source[..at / CHUNK_SIZE * CHUNK_SIZE]);
    } else {
        let (got_len, _) = res.unwrap();
        assert_eq!(got_len, len as u64);
        assert_eq!(staged, source);
        let expected_nodes = len.div_ceil(CHUNK_SIZE).saturating_sub(1);
        assert_eq!(scratch.len(), expected_nodes * NODE_SIZE as usize);
    }
}

fuzz_target!(
    init: {
        let _ = fixture();
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        match input.u8() % 5 {
            0 => fuzz_forged_manifest(&mut input),
            1 => fuzz_forged_chunk_meta(&mut input),
            2 => fuzz_seekable_trailer_and_chunk(&mut input),
            3 => fuzz_preorder_emit_and_layout(&mut input),
            _ => fuzz_detached_pipeline(&mut input),
        }
    }
);
