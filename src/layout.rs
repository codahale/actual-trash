//! Message lengths, mandatory Padmé padding, subtree certificate counts, and chunk offsets (§§5.1, 5.3).
use crate::{CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, kemeleon};

pub(crate) const MIN_PADDED_RECIPIENTS: usize = 8;
pub(crate) const PREFIX: usize = 30_137;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 64 + 16;
pub(crate) const SUBTREE_CERT_SIZE: usize = 2_384;
pub(crate) const CHUNK_HEADER_SIZE: usize = 2_389;
pub(crate) const TRAILER_SIZE: usize = 2_168;
pub(crate) const MIN_MESSAGE_LEN: u64 = 47_104;
const C: u64 = CHUNK_SIZE as u64;
pub(crate) const L1_STRIDE: u64 = 64 * 64 * 64;
pub(crate) const L2_STRIDE: u64 = 64 * 64;
pub(crate) const L3_STRIDE: u64 = 64;
pub(crate) const LAYER_STRIDES: [(u8, u64); 3] = [(1, L1_STRIDE), (2, L2_STRIDE), (3, L3_STRIDE)];

const _: () = assert!(RECIPIENT_ENTRY_SIZE == 2_104);
const _: () = assert!(L1_STRIDE == 262_144);
const _: () = assert!(L2_STRIDE == 4_096);
const _: () = assert!(
    padme((PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64) == MIN_MESSAGE_LEN
);
const _: () = {
    let max_header = (PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE) as u64;
    let max_chunks = MAX_PAYLOAD_LEN / C;
    let max_body = MAX_PAYLOAD_LEN
        + (max_chunks - 1) * CHUNK_HEADER_SIZE as u64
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
    plaintext_len.div_ceil(C)
}

pub(crate) fn is_multi_chunk(plaintext_len: u64) -> bool {
    plaintext_len > C
}

pub(crate) fn chunk_size(plaintext_len: u64, i: u64) -> Result<usize, Error> {
    if i >= chunk_count(plaintext_len) {
        return Err(Error::InvalidLength);
    }
    Ok((plaintext_len - i * C).min(C) as usize)
}

/// Number of subtree boundary certificates emitted immediately before `chunk_hdr_i` (`j = i - 1`).
pub(crate) const fn certs_at(j: u64) -> u64 {
    (j.is_multiple_of(L1_STRIDE) as u64)
        + (j.is_multiple_of(L2_STRIDE) as u64)
        + (j.is_multiple_of(L3_STRIDE) as u64)
}

/// Total subtree boundary certificates emitted strictly before record `i = j + 1`.
pub(crate) const fn certs_before(j: u64) -> u64 {
    if j == 0 {
        0
    } else {
        ((j - 1) / L1_STRIDE + 1) + ((j - 1) / L2_STRIDE + 1) + ((j - 1) / L3_STRIDE + 1)
    }
}

/// Total subtree boundary certificates emitted in a message with `n` chunks.
pub(crate) const fn total_certs(chunks: u64) -> u64 {
    if chunks <= 1 {
        0
    } else {
        let m = chunks - 1;
        m.div_ceil(L1_STRIDE) + m.div_ceil(L2_STRIDE) + m.div_ceil(L3_STRIDE)
    }
}

/// Frame byte offset where record `i` (its boundary certificates, or `ct_0` for `i == 0`) begins.
pub(crate) const fn chunk_record_offset(header: u64, i: u64) -> u64 {
    if i == 0 {
        header
    } else {
        header
            + C
            + (i - 1) * (CHUNK_HEADER_SIZE as u64 + C)
            + certs_before(i - 1) * SUBTREE_CERT_SIZE as u64
    }
}

/// Frame byte offset where `chunk_hdr_i` begins (or `ct_0` for `i == 0`).
pub(crate) const fn chunk_hdr_offset(header: u64, i: u64) -> u64 {
    if i == 0 {
        header
    } else {
        chunk_record_offset(header, i) + certs_at(i - 1) * SUBTREE_CERT_SIZE as u64
    }
}

/// Frame byte offset of subtree boundary certificate `(layer, tree)` (`layer ∈ {1, 2, 3}`).
pub(crate) const fn cert_offset(header: u64, layer: u8, tree: u32) -> u64 {
    let t = tree as u64;
    match layer {
        1 => chunk_record_offset(header, 1 + t * L1_STRIDE),
        2 => {
            chunk_record_offset(header, 1 + t * L2_STRIDE)
                + (t.is_multiple_of(64) as u64) * SUBTREE_CERT_SIZE as u64
        }
        3 => {
            chunk_record_offset(header, 1 + t * L3_STRIDE)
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
    if !is_multi_chunk(plaintext_len) {
        return Ok(plaintext_len);
    }
    let n = chunk_count(plaintext_len);
    let headers = (n - 1) * CHUNK_HEADER_SIZE as u64;
    let certs = total_certs(n) * SUBTREE_CERT_SIZE as u64;
    Ok(plaintext_len + headers + certs)
}

pub(crate) const fn min_multi_chunk_frame_len(header: u64) -> u64 {
    padme(
        header
            + C
            + 3 * SUBTREE_CERT_SIZE as u64
            + CHUNK_HEADER_SIZE as u64
            + 1
            + TRAILER_SIZE as u64,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::ENCRYPTION;

    fn trailer_len(plaintext_len: u64) -> u64 {
        if is_multi_chunk(plaintext_len) {
            TRAILER_SIZE as u64
        } else {
            0
        }
    }

    fn unpadded_message_len(
        padded_recipient_count: usize,
        plaintext_len: u64,
    ) -> Result<u64, Error> {
        Ok(header_len(padded_recipient_count)?
            + body_len(plaintext_len)?
            + trailer_len(plaintext_len))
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
            assert_eq!(chunk_record_offset(header, 0), v.u64("chunk_offset_0"));
            if is_multi_chunk(length) {
                for i in 1..chunks {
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
    }

    #[test]
    fn appendix_a_table_and_limits() {
        let rows = [
            (8, 0, 46_969, 0, 0, 0, 0, 46_969, 47_104, 135),
            (8, 135, 46_969, 1, 0, 135, 0, 47_104, 47_104, 0),
            (
                8, 16_777_216, 46_969, 1, 0, 16_777_216, 0, 16_824_185, 17_301_504, 477_319,
            ),
            (
                8, 16_777_217, 46_969, 2, 3, 16_786_758, 2_168, 16_835_895, 17_301_504, 465_609,
            ),
            (
                10,
                1_090_519_040,
                51_177,
                65,
                3,
                1_090_679_088,
                2_168,
                1_090_732_433,
                1_107_296_256,
                16_563_823,
            ),
            (
                10,
                1_090_519_041,
                51_177,
                66,
                4,
                1_090_683_862,
                2_168,
                1_090_737_207,
                1_107_296_256,
                16_559_049,
            ),
            (
                65_536,
                MAX_PAYLOAD_LEN,
                137_917_881,
                16_777_216,
                266_304,
                281_515_692_346_027,
                2_168,
                281_515_830_266_076,
                MAX_MESSAGE_LEN,
                4_357_192_955_684,
            ),
        ];
        for (s, l, h, n, certs, b, t, m, p, pad) in rows {
            assert_eq!(header_len(s).unwrap(), h);
            assert_eq!(chunk_count(l), n);
            assert_eq!(total_certs(n), certs);
            assert_eq!(body_len(l).unwrap(), b);
            assert_eq!(trailer_len(l), t);
            assert_eq!(unpadded_message_len(s, l).unwrap(), m);
            assert_eq!(padding_len(m), pad);
            assert_eq!(padme(m), p);
        }
        assert!(body_len(MAX_PAYLOAD_LEN + 1).is_err());
        assert!(chunk_size(0, 0).is_err());
        assert!(chunk_size(MAX_PAYLOAD_LEN, u64::MAX).is_err());
        for bad_s in [0, 1, 7, 9, 11, 63_489, 65_535, MAX_RECIPIENTS + 1] {
            assert!(header_len(bad_s).is_err(), "bad_s={bad_s}");
        }
    }

    #[test]
    fn cert_offset_identities_across_boundaries() {
        let h = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        for j in [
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
            (1 << 24) - 2,
        ] {
            assert_eq!(certs_before(j) + certs_at(j), certs_before(j + 1));
            assert_eq!(certs_before(j + 1), total_certs(j + 2));
            let i = j + 1;
            let mut cursor = chunk_record_offset(h, i);
            for (layer, stride) in LAYER_STRIDES {
                if j.is_multiple_of(stride) {
                    assert_eq!(cert_offset(h, layer, (j / stride) as u32), cursor);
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
