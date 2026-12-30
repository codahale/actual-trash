//! Message lengths, mandatory Padmé padding, and inline postorder chunk/node offsets (§§5.1, 5.3).
use crate::{
    CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RECIPIENTS,
    digest::{NODE_SIZE, leaf_count, node_count},
    kemeleon,
};

pub(crate) const MIN_PADDED_RECIPIENTS: usize = 8;
pub(crate) const PREFIX: usize = 2_738;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 64 + 16;
pub(crate) const CHUNK_HEADER_SIZE: usize = 21;
pub(crate) const TREE_SEGMENT_NODES: u64 = 1 << 13;
pub(crate) const TRAILER_SIZE: usize = 4_779;
pub(crate) const MIN_MESSAGE_LEN: u64 = 24_576;
const S: u64 = CHUNK_SIZE as u64;

const _: () = assert!(RECIPIENT_ENTRY_SIZE == 2_104);
const _: () = assert!(
    min_frame_len((PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64)
        == MIN_MESSAGE_LEN
);
const _: () = {
    let max_header = (PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64;
    let max_chunks = MAX_PAYLOAD_LEN / S;
    let max_nodes = max_chunks - 1;
    let max_body = MAX_PAYLOAD_LEN + max_chunks * CHUNK_HEADER_SIZE as u64 + max_nodes * NODE_SIZE;
    let max_unpadded = max_header + max_body + TRAILER_SIZE as u64;
    assert!(padme(max_unpadded) == MAX_MESSAGE_LEN);
    assert!(padme(MAX_RECIPIENTS as u64) == MAX_RECIPIENTS as u64);
};

const fn padme_mask(len: u64) -> u64 {
    if len < 8 {
        return 0;
    }
    let e = len.ilog2();
    let b = e.bit_width();
    (1u64 << (e - b)) - 1
}

const fn padme_floor(len: u64) -> u64 {
    len & !padme_mask(len)
}

/// Padmé rounding function (§5.1): returns `len` for `len < 8`, and
/// `ceil(len / 2^(e - b)) * 2^(e - b)` otherwise (`e = floor(log2 len)`,
/// `b = floor(log2 e) + 1`). Inputs whose exact rounded value exceeds
/// `u64::MAX` trigger a debug assertion and saturate in release builds.
pub(crate) const fn padme(len: u64) -> u64 {
    let mask = padme_mask(len);
    match len.checked_add(mask) {
        Some(rounded) => rounded & !mask,
        None => {
            debug_assert!(false, "padme input exceeds representable u64 range");
            u64::MAX
        }
    }
}

pub(crate) const fn is_valid_padded_recipient_count(s: usize) -> bool {
    s >= MIN_PADDED_RECIPIENTS && s <= MAX_RECIPIENTS && padme(s as u64) == s as u64
}

pub(crate) fn padded_recipient_count(real: usize) -> Result<usize, Error> {
    if real == 0 || real > MAX_RECIPIENTS {
        return Err(Error::InvalidRecipients);
    }
    Ok((padme(real as u64) as usize).max(MIN_PADDED_RECIPIENTS))
}

pub(crate) const fn padding_len(unpadded: u64) -> u64 {
    padme(unpadded) - unpadded
}

pub(crate) fn header_len(padded_recipient_count: usize) -> Result<u64, Error> {
    if !is_valid_padded_recipient_count(padded_recipient_count) {
        return Err(Error::InvalidRecipients);
    }
    Ok((PREFIX + padded_recipient_count * RECIPIENT_ENTRY_SIZE) as u64)
}

pub(crate) const fn chunk_count(plaintext_len: u64) -> u64 {
    let leaves = leaf_count(plaintext_len);
    if leaves == 0 { 1 } else { leaves }
}

pub(crate) fn chunk_size(plaintext_len: u64, i: u64) -> Result<usize, Error> {
    if i >= chunk_count(plaintext_len) {
        return Err(Error::InvalidLength);
    }
    Ok((plaintext_len - i * S).min(S) as usize)
}

/// Frame byte offset where `chunk_hdr_i` begins (§5.3).
/// Exactly `i - popcount(i)` inline postorder tree nodes precede chunk `i`.
pub(crate) const fn chunk_offset(header: u64, i: u64) -> u64 {
    let prior_nodes = i - i.count_ones() as u64;
    header + i * (CHUNK_HEADER_SIZE as u64 + S) + prior_nodes * NODE_SIZE
}

pub(crate) fn body_len(plaintext_len: u64) -> Result<u64, Error> {
    if plaintext_len > MAX_PAYLOAD_LEN {
        return Err(Error::InvalidLength);
    }
    let n_chunks = chunk_count(plaintext_len);
    let n_nodes = node_count(plaintext_len);
    Ok(plaintext_len + n_chunks * CHUNK_HEADER_SIZE as u64 + n_nodes * NODE_SIZE)
}

pub(crate) fn unpadded_message_len(header: u64, plaintext_len: u64) -> Result<u64, Error> {
    Ok(header + body_len(plaintext_len)? + TRAILER_SIZE as u64)
}

/// Closed-form `(byte_offset, node_index)` of the inline postorder internal
/// tree node covering leaves `[base, base + leaves)` (`leaves > 1`, §5.3).
pub(crate) fn node_location(header: u64, plaintext_len: u64, base: u64, leaves: u64) -> (u64, u64) {
    debug_assert!(leaves > 1);
    debug_assert!(plaintext_len > 0 && plaintext_len <= MAX_PAYLOAD_LEN);
    if leaves.is_power_of_two() {
        let r = u64::from(leaves.trailing_zeros());
        let last = base + leaves - 1;
        let last_len = chunk_size(plaintext_len, last).unwrap() as u64;
        let node_index = (last - u64::from(last.count_ones())) + (r - 1);
        let byte_offset =
            chunk_offset(header, last) + CHUNK_HEADER_SIZE as u64 + last_len + (r - 1) * NODE_SIZE;
        (byte_offset, node_index)
    } else {
        let n_nodes = node_count(plaintext_len);
        let body_end = header + body_len(plaintext_len).unwrap();
        let steps_from_end = u64::from(base.count_ones()) + 1;
        let node_index = n_nodes - steps_from_end;
        let byte_offset = body_end - steps_from_end * NODE_SIZE;
        (byte_offset, node_index)
    }
}

pub(crate) const fn min_frame_len(header: u64) -> u64 {
    padme(header + CHUNK_HEADER_SIZE as u64 + TRAILER_SIZE as u64)
}

/// Largest valid padded recipient count `s` whose minimum frame length fits in `frame_len` (§6.2.2).
pub(crate) const fn max_padded_recipients_for_frame(frame_len: u64) -> usize {
    const FIXED_OVERHEAD: u64 = PREFIX as u64 + CHUNK_HEADER_SIZE as u64 + TRAILER_SIZE as u64;
    if frame_len < MIN_MESSAGE_LEN {
        return 0;
    }
    // Padmé(M) fits iff M fits in the largest padded frame at or below frame_len.
    let slots = (padme_floor(frame_len) - FIXED_OVERHEAD) / RECIPIENT_ENTRY_SIZE as u64;
    if slots >= MAX_RECIPIENTS as u64 {
        return MAX_RECIPIENTS;
    }
    padme_floor(slots) as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{digest::left_count, vectors::ENCRYPTION};
    use std::collections::HashMap;

    #[test]
    fn reference_layouts() {
        for v in ENCRYPTION {
            let s = v.padded_recipient_count();
            assert!(is_valid_padded_recipient_count(s));
            let length = v.u64("length");
            let header = header_len(s).unwrap();
            assert_eq!(header, v.u64("body_offset"));
            assert_eq!(body_len(length).unwrap(), v.u64("body_length"));
            let unpadded = unpadded_message_len(header, length).unwrap();
            assert_eq!(padding_len(unpadded), v.u64("padding_length"));
            assert_eq!(padme(unpadded), v.message_len());
            let chunks = chunk_count(length);
            assert_eq!(chunks, v.u64("chunks"));
            assert_eq!(node_count(length), v.u64("nodes"));
            for i in 0..chunks {
                assert_eq!(chunk_offset(header, i), v.u64(&format!("chunk_offset_{i}")));
            }
            // Verify every internal node offset matches `node_location`.
            let leaves = leaf_count(length);
            if leaves > 1 {
                let mut stack = vec![(0u64, leaves)];
                while let Some((base, m)) = stack.pop() {
                    if m <= 1 {
                        continue;
                    }
                    let (off, idx) = node_location(header, length, base, m);
                    assert_eq!(off, v.u64(&format!("node_offset_{idx}")));
                    let k = left_count(m);
                    stack.push((base, k));
                    stack.push((base + k, m - k));
                }
            }
        }
    }

    #[test]
    fn inline_postorder_offsets_match_stack_simulation() {
        let h = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        for n in 1u64..=129 {
            for last_len in [1u64, 37, S] {
                let payload_len = (n - 1) * S + last_len;
                let mut pos = h;
                let mut node_idx = 0u64;
                let mut stack: Vec<(u64, u64)> = Vec::new();
                let mut expected: HashMap<(u64, u64), (u64, u64)> = HashMap::new();
                for i in 0..n {
                    assert_eq!(pos, chunk_offset(h, i), "n={n}, i={i}");
                    let clen = if i == n - 1 { last_len } else { S };
                    pos += CHUNK_HEADER_SIZE as u64 + clen;
                    let mut cur = (i, 1u64);
                    for _ in 0..(i + 1).trailing_zeros() {
                        let left = stack.pop().unwrap();
                        let merged = (left.0, left.1 + cur.1);
                        expected.insert(merged, (pos, node_idx));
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
                    expected.insert(merged, (pos, node_idx));
                    pos += NODE_SIZE;
                    node_idx += 1;
                    stack.push(merged);
                }
                assert_eq!(pos, h + body_len(payload_len).unwrap());
                assert_eq!(node_idx, node_count(payload_len));
                for (&(base, m), &(off, idx)) in &expected {
                    assert_eq!(
                        node_location(h, payload_len, base, m),
                        (off, idx),
                        "n={n}, last_len={last_len}, base={base}, m={m}"
                    );
                }
            }
        }
    }

    #[test]
    fn appendix_a_table_and_limits() {
        let rows = [
            (8, 0, 19_570, 1, 0, 21, 4_779, 24_370, 24_576, 206),
            (8, 206, 19_570, 1, 0, 227, 4_779, 24_576, 24_576, 0),
            (
                8, 1_048_576, 19_570, 1, 0, 1_048_597, 4_779, 1_072_946, 1_081_344, 8_398,
            ),
            (
                8, 1_048_577, 19_570, 2, 1, 1_048_747, 4_779, 1_073_096, 1_081_344, 8_248,
            ),
            (
                10,
                1_073_741_824,
                23_778,
                1_024,
                1_023,
                1_073_894_272,
                4_779,
                1_073_922_829,
                1_107_296_256,
                33_373_427,
            ),
            (
                10,
                1_073_741_825,
                23_778,
                1_025,
                1_024,
                1_073_894_422,
                4_779,
                1_073_922_979,
                1_107_296_256,
                33_373_277,
            ),
            (
                448, 1_048_576, 945_330, 1, 0, 1_048_597, 4_779, 1_998_706, 1_998_848, 142,
            ),
            (
                448, 1_048_577, 945_330, 2, 1, 1_048_747, 4_779, 1_998_856, 2_031_616, 32_760,
            ),
            (
                4_096,
                MAX_PAYLOAD_LEN,
                8_620_722,
                268_435_456,
                268_435_455,
                281_514_973_593_472,
                4_779,
                281_514_982_218_973,
                MAX_MESSAGE_LEN,
                4_358_041_002_787,
            ),
        ];
        let layouts = crate::vectors::Vector(include_str!("../../vectors/layout.txt"));
        for (s, l, h, c, nodes, b, t, m, p, pad) in rows {
            assert_eq!(header_len(s).unwrap(), h);
            assert_eq!(chunk_count(l), c);
            assert_eq!(node_count(l), nodes);
            assert_eq!(body_len(l).unwrap(), b);
            assert_eq!(TRAILER_SIZE as u64, t);
            assert_eq!(unpadded_message_len(h, l).unwrap(), m);
            assert_eq!(padding_len(m), pad);
            assert_eq!(padme(m), p);
            assert_eq!(
                layouts.bytes_vec(&format!("s{s}_l{l}")),
                [m.to_be_bytes(), p.to_be_bytes()].concat()
            );
        }
        assert!(body_len(MAX_PAYLOAD_LEN + 1).is_err());
        assert_eq!(chunk_size(0, 0).unwrap(), 0);
        assert!(chunk_size(0, 1).is_err());
        assert!(chunk_size(MAX_PAYLOAD_LEN, u64::MAX).is_err());
        for bad_s in [0, 1, 7, 9, 11, 3_969, 4_095, MAX_RECIPIENTS + 1] {
            assert!(header_len(bad_s).is_err(), "bad_s={bad_s}");
        }
    }

    #[test]
    fn padme_matches_definition_and_boundaries() {
        let reference = |len: u64| -> u128 {
            if len < 2 {
                return u128::from(len);
            }
            let e = len.ilog2();
            let b = e.ilog2() + 1;
            let q = 1u128 << (e - b);
            u128::from(len).div_ceil(q) * q
        };

        let mut prev = 0;
        for len in 0..=1024 {
            let got = padme(len);
            assert_eq!(u128::from(got), reference(len), "len={len}");
            assert!(got >= prev, "len={len}");
            assert_eq!(padme(got), got, "not idempotent at len={len}");
            if len > 0 {
                assert!(u128::from(got - len) * 100 < u128::from(len) * 12);
            }
            prev = got;
        }

        let max_exact = 0xfe00_0000_0000_0000u64;
        for e in 3u32..64 {
            let base = 1u64 << e;
            let b = e.ilog2() + 1;
            let q = 1u64 << (e - b);
            let top = if e == 63 {
                max_exact
            } else {
                (1u64 << (e + 1)) - 1
            };
            for len in [
                base - 1,
                base,
                base + 1,
                base + q - 1,
                base + q,
                top - q,
                top - q + 1,
                top - 1,
                top,
            ] {
                let expected = reference(len) as u64;
                let got = padme(len);
                assert_eq!(got, expected, "e={e}, len={len:#x}");
                assert_eq!(padme(got), got, "not idempotent at e={e}, len={len:#x}");
            }
        }

        assert_eq!(padme(max_exact - 1), max_exact);
        assert_eq!(padme(max_exact), max_exact);
        assert_eq!(padme(MIN_MESSAGE_LEN), MIN_MESSAGE_LEN);
        assert_eq!(padme(MAX_MESSAGE_LEN), MAX_MESSAGE_LEN);

        // Recipient padding with floor 8 and exact power-of-two ceiling 4,096.
        for r in 1..=8 {
            assert_eq!(padded_recipient_count(r).unwrap(), 8);
        }
        assert_eq!(padded_recipient_count(9).unwrap(), 10);
        assert_eq!(padded_recipient_count(1023).unwrap(), 1024);
        assert_eq!(padded_recipient_count(3_968).unwrap(), 3_968);
        assert_eq!(padded_recipient_count(3_969).unwrap(), MAX_RECIPIENTS);
        assert_eq!(
            padded_recipient_count(MAX_RECIPIENTS).unwrap(),
            MAX_RECIPIENTS
        );
        for r in 1..=MAX_RECIPIENTS {
            let s = padded_recipient_count(r).unwrap();
            assert!((r..=MAX_RECIPIENTS).contains(&s), "r={r}, s={s}");
            assert!(is_valid_padded_recipient_count(s), "r={r}, s={s}");
            assert!(header_len(s).is_ok(), "r={r}, s={s}");
        }
        assert!(padded_recipient_count(0).is_err());
        assert!(padded_recipient_count(MAX_RECIPIENTS + 1).is_err());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "padme input exceeds representable u64 range")]
    fn padme_overflow_panics_in_debug() {
        let _ = padme(0xfe00_0000_0000_0001);
    }

    #[test]
    fn max_padded_recipients_for_frame_matches_exhaustive_search() {
        let valid_counts: Vec<usize> = (MIN_PADDED_RECIPIENTS..=MAX_RECIPIENTS)
            .filter(|&s| is_valid_padded_recipient_count(s))
            .collect();
        let brute = |frame_len: u64| -> usize {
            valid_counts
                .iter()
                .copied()
                .rev()
                .find(|&s| min_frame_len(header_len(s).unwrap()) <= frame_len)
                .unwrap_or(0)
        };
        for frame_len in [
            0u64,
            MIN_MESSAGE_LEN - 1,
            MIN_MESSAGE_LEN,
            MIN_MESSAGE_LEN + 1,
            MAX_MESSAGE_LEN,
            u64::MAX,
        ] {
            assert_eq!(
                max_padded_recipients_for_frame(frame_len),
                brute(frame_len),
                "frame_len={frame_len}"
            );
        }
        assert_eq!(max_padded_recipients_for_frame(MIN_MESSAGE_LEN), 8);
        assert_eq!(
            max_padded_recipients_for_frame(MAX_MESSAGE_LEN),
            MAX_RECIPIENTS
        );
        for &s in &valid_counts {
            let min_fl = min_frame_len(header_len(s).unwrap());
            for fl in [min_fl - 1, min_fl, min_fl + 1] {
                assert_eq!(
                    max_padded_recipients_for_frame(fl),
                    brute(fl),
                    "s={s}, fl={fl}"
                );
            }
        }
    }
}
