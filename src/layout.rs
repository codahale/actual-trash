//! Message lengths, mandatory Padmé padding, subtree certificate counts, and chunk offsets (§§5.1, 5.3).
use crate::{CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, kemeleon};

pub(crate) const MIN_PADDED_RECIPIENTS: usize = 8;
pub(crate) const PREFIX: usize = 30_068;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 64 + 16;
pub(crate) const SUBTREE_CERT_SIZE: usize = 2_384;
pub(crate) const CHUNK_HEADER_SIZE: usize = 2_389;
pub(crate) const TRAILER_SIZE: usize = 2_168;
pub(crate) const MIN_MESSAGE_LEN: u64 = 59_392;
const C: u64 = CHUNK_SIZE as u64;
pub(crate) const L1_STRIDE: u64 = 64 * 64 * 64;
pub(crate) const L2_STRIDE: u64 = 64 * 64;
pub(crate) const L3_STRIDE: u64 = 64;
pub(crate) const LAYER_STRIDES: [(u8, u64); 3] = [(1, L1_STRIDE), (2, L2_STRIDE), (3, L3_STRIDE)];

const _: () = assert!(RECIPIENT_ENTRY_SIZE == 2_104);
const _: () = assert!(L1_STRIDE == 262_144);
const _: () = assert!(L2_STRIDE == 4_096);
const _: () = assert!(
    min_frame_len((PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64)
        == MIN_MESSAGE_LEN
);
const _: () = {
    let max_header = (PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64;
    let max_chunks = MAX_PAYLOAD_LEN / C;
    let max_body = MAX_PAYLOAD_LEN
        + max_chunks * CHUNK_HEADER_SIZE as u64
        + total_certs(max_chunks) * SUBTREE_CERT_SIZE as u64;
    let max_unpadded = max_header + max_body + TRAILER_SIZE as u64;
    assert!(padme(max_unpadded) == MAX_MESSAGE_LEN);
    assert!(padme(MAX_RECIPIENTS as u64) == MAX_RECIPIENTS as u64);
};

/// Padmé rounding function (§5.1): returns `len` for `len < 8`, and
/// `ceil(len / 2^(e - b)) * 2^(e - b)` otherwise (`e = floor(log2 len)`,
/// `b = floor(log2 e) + 1`), saturating at `u64::MAX`.
pub(crate) const fn padme(len: u64) -> u64 {
    if len < 8 {
        return len;
    }
    let e = len.ilog2();
    let b = e.ilog2() + 1;
    let mask = (1u64 << (e - b)) - 1;
    match len.checked_add(mask) {
        Some(rounded) => rounded & !mask,
        None => u64::MAX,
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

pub(crate) fn chunk_count(plaintext_len: u64) -> u64 {
    plaintext_len.div_ceil(C).max(1)
}

pub(crate) fn chunk_size(plaintext_len: u64, i: u64) -> Result<usize, Error> {
    if i >= chunk_count(plaintext_len) {
        return Err(Error::InvalidLength);
    }
    Ok((plaintext_len - i * C).min(C) as usize)
}

/// Number of subtree boundary certificates emitted immediately before `chunk_hdr_i`.
pub(crate) const fn certs_at(i: u64) -> u64 {
    (i.is_multiple_of(L1_STRIDE) as u64)
        + (i.is_multiple_of(L2_STRIDE) as u64)
        + (i.is_multiple_of(L3_STRIDE) as u64)
}

/// Total subtree boundary certificates emitted strictly before record `i`.
pub(crate) const fn certs_before(i: u64) -> u64 {
    if i == 0 {
        0
    } else {
        ((i - 1) / L1_STRIDE + 1) + ((i - 1) / L2_STRIDE + 1) + ((i - 1) / L3_STRIDE + 1)
    }
}

/// Total subtree boundary certificates emitted in a message with `n >= 1` chunks.
pub(crate) const fn total_certs(chunks: u64) -> u64 {
    chunks.div_ceil(L1_STRIDE) + chunks.div_ceil(L2_STRIDE) + chunks.div_ceil(L3_STRIDE)
}

/// Frame byte offset where record `i` (its boundary certificates or `chunk_hdr_i`) begins.
pub(crate) const fn chunk_record_offset(header: u64, i: u64) -> u64 {
    header + i * (CHUNK_HEADER_SIZE as u64 + C) + certs_before(i) * SUBTREE_CERT_SIZE as u64
}

/// Frame byte offset where `chunk_hdr_i` begins.
pub(crate) const fn chunk_hdr_offset(header: u64, i: u64) -> u64 {
    chunk_record_offset(header, i) + certs_at(i) * SUBTREE_CERT_SIZE as u64
}

/// Frame byte offset of subtree boundary certificate `(layer, tree)` (`layer ∈ {1, 2, 3}`).
pub(crate) const fn cert_offset(header: u64, layer: u8, tree: u32) -> u64 {
    let t = tree as u64;
    match layer {
        1 => chunk_record_offset(header, t * L1_STRIDE),
        2 => {
            chunk_record_offset(header, t * L2_STRIDE)
                + (t.is_multiple_of(64) as u64) * SUBTREE_CERT_SIZE as u64
        }
        3 => {
            chunk_record_offset(header, t * L3_STRIDE)
                + ((t.is_multiple_of(4_096) as u64) + (t.is_multiple_of(64) as u64))
                    * SUBTREE_CERT_SIZE as u64
        }
        _ => unreachable!(),
    }
}

pub(crate) fn body_len(plaintext_len: u64) -> Result<u64, Error> {
    if plaintext_len > MAX_PAYLOAD_LEN {
        return Err(Error::InvalidLength);
    }
    let n = chunk_count(plaintext_len);
    let headers = n * CHUNK_HEADER_SIZE as u64;
    let certs = total_certs(n) * SUBTREE_CERT_SIZE as u64;
    Ok(plaintext_len + headers + certs)
}

pub(crate) const fn min_frame_len(header: u64) -> u64 {
    padme(header + 3 * SUBTREE_CERT_SIZE as u64 + CHUNK_HEADER_SIZE as u64 + TRAILER_SIZE as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::ENCRYPTION;

    fn unpadded_message_len(
        padded_recipient_count: usize,
        plaintext_len: u64,
    ) -> Result<u64, Error> {
        Ok(header_len(padded_recipient_count)? + body_len(plaintext_len)? + TRAILER_SIZE as u64)
    }

    #[test]
    fn reference_layouts() {
        for v in ENCRYPTION {
            let s = v.padded_recipient_count();
            assert!(is_valid_padded_recipient_count(s));
            let length = v.u64("length");
            let header = header_len(s).unwrap();
            assert_eq!(header, v.u64("body_offset"));
            assert_eq!(body_len(length).unwrap(), v.u64("body_length"));
            let unpadded = unpadded_message_len(s, length).unwrap();
            assert_eq!(padding_len(unpadded), v.u64("padding_length"));
            assert_eq!(padme(unpadded), v.message_len());
            let chunks = chunk_count(length);
            assert_eq!(chunks, v.u64("chunks"));
            assert_eq!(total_certs(chunks), v.u64("subtree_certs"));
            for i in 0..chunks {
                assert_eq!(
                    chunk_record_offset(header, i),
                    v.u64(&format!("chunk_record_offset_{i}"))
                );
                assert_eq!(
                    chunk_hdr_offset(header, i),
                    v.u64(&format!("chunk_hdr_offset_{i}"))
                );
            }
        }
    }

    #[test]
    fn appendix_a_table_and_limits() {
        let rows = [
            (8, 0, 46_900, 1, 3, 9_541, 2_168, 58_609, 59_392, 783),
            (8, 783, 46_900, 1, 3, 10_324, 2_168, 59_392, 59_392, 0),
            (
                8, 16_777_216, 46_900, 1, 3, 16_786_757, 2_168, 16_835_825, 17_301_504, 465_679,
            ),
            (
                8, 16_777_217, 46_900, 2, 3, 16_789_147, 2_168, 16_838_215, 17_301_504, 463_289,
            ),
            (
                10,
                1_073_741_824,
                51_108,
                64,
                3,
                1_073_901_872,
                2_168,
                1_073_955_148,
                1_107_296_256,
                33_341_108,
            ),
            (
                10,
                1_073_741_825,
                51_108,
                65,
                4,
                1_073_906_646,
                2_168,
                1_073_959_922,
                1_107_296_256,
                33_336_334,
            ),
            (
                65_536,
                MAX_PAYLOAD_LEN,
                137_917_812,
                16_777_216,
                266_304,
                281_515_692_348_416,
                2_168,
                281_515_830_268_396,
                MAX_MESSAGE_LEN,
                4_357_192_953_364,
            ),
        ];
        for (s, l, h, n, certs, b, t, m, p, pad) in rows {
            assert_eq!(header_len(s).unwrap(), h);
            assert_eq!(chunk_count(l), n);
            assert_eq!(total_certs(n), certs);
            assert_eq!(body_len(l).unwrap(), b);
            assert_eq!(TRAILER_SIZE as u64, t);
            assert_eq!(unpadded_message_len(s, l).unwrap(), m);
            assert_eq!(padding_len(m), pad);
            assert_eq!(padme(m), p);
        }
        assert!(body_len(MAX_PAYLOAD_LEN + 1).is_err());
        assert_eq!(chunk_size(0, 0).unwrap(), 0);
        assert!(chunk_size(0, 1).is_err());
        assert!(chunk_size(MAX_PAYLOAD_LEN, u64::MAX).is_err());
        for bad_s in [0, 1, 7, 9, 11, 63_489, 65_535, MAX_RECIPIENTS + 1] {
            assert!(header_len(bad_s).is_err(), "bad_s={bad_s}");
        }
    }

    #[test]
    fn cert_offset_identities_across_boundaries() {
        let h = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        for i in [
            0u64,
            1,
            63,
            64,
            65,
            4_095,
            4_096,
            4_097,
            262_143,
            262_144,
            262_145,
            (1 << 24) - 1,
        ] {
            assert_eq!(certs_before(i) + certs_at(i), certs_before(i + 1));
            assert_eq!(certs_before(i + 1), total_certs(i + 1));
            let mut cursor = chunk_record_offset(h, i);
            for (layer, stride) in LAYER_STRIDES {
                if i.is_multiple_of(stride) {
                    assert_eq!(cert_offset(h, layer, (i / stride) as u32), cursor);
                    cursor += SUBTREE_CERT_SIZE as u64;
                }
            }
            assert_eq!(cursor, chunk_hdr_offset(h, i));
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

        for e in 3u32..64 {
            let base = 1u64 << e;
            let b = e.ilog2() + 1;
            let q = 1u64 << (e - b);
            let top = if e == 63 {
                u64::MAX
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
                let expected = reference(len).min(u128::from(u64::MAX)) as u64;
                let got = padme(len);
                assert_eq!(got, expected, "e={e}, len={len:#x}");
                assert_eq!(padme(got), got, "not idempotent at e={e}, len={len:#x}");
            }
        }

        let max_exact = 0xfe00_0000_0000_0000u64;
        assert_eq!(padme(max_exact - 1), max_exact);
        assert_eq!(padme(max_exact), max_exact);
        assert_eq!(padme(max_exact + 1), u64::MAX);
        assert_eq!(padme(u64::MAX), u64::MAX);
        assert_eq!(padme(MIN_MESSAGE_LEN), MIN_MESSAGE_LEN);
        assert_eq!(padme(MAX_MESSAGE_LEN), MAX_MESSAGE_LEN);

        // Recipient padding with floor 8 and exact power-of-two ceiling 65,536.
        for r in 1..=8 {
            assert_eq!(padded_recipient_count(r).unwrap(), 8);
        }
        assert_eq!(padded_recipient_count(9).unwrap(), 10);
        assert_eq!(padded_recipient_count(1023).unwrap(), 1024);
        assert_eq!(padded_recipient_count(63_488).unwrap(), 63_488);
        assert_eq!(padded_recipient_count(63_489).unwrap(), MAX_RECIPIENTS);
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
}
