//! Message lengths and flat signed-chunk offsets (§§5.1, 5.3).
use crate::{CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, kemeleon};

pub(crate) const PREFIX: usize = 4850;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 64 + 16;
pub(crate) const CHUNK_HEADER_SIZE: usize = 4656;
pub(crate) const TRAILER_SIZE: usize = 4659;
const C: u64 = CHUNK_SIZE as u64;

const _: () = assert!(RECIPIENT_ENTRY_SIZE == 2104);

pub(crate) fn header_len(padded_recipient_count: usize) -> Result<u64, Error> {
    if !(1..=MAX_RECIPIENTS).contains(&padded_recipient_count) {
        return Err(Error::InvalidRecipients);
    }
    Ok((PREFIX + padded_recipient_count * RECIPIENT_ENTRY_SIZE) as u64)
}

pub(crate) fn chunk_count(plaintext_len: u64) -> u64 {
    plaintext_len.div_ceil(C)
}

fn is_multi_chunk(plaintext_len: u64) -> bool {
    plaintext_len > C
}

pub(crate) fn chunk_size(plaintext_len: u64, i: u64) -> Result<usize, Error> {
    if i >= chunk_count(plaintext_len) {
        return Err(Error::InvalidLength);
    }
    Ok((plaintext_len - i * C).min(C) as usize)
}

pub(crate) fn chunk_offset(header: u64, i: u64) -> u64 {
    if i == 0 {
        header
    } else {
        header + C + (i - 1) * (CHUNK_HEADER_SIZE as u64 + C)
    }
}

pub(crate) fn body_len(plaintext_len: u64) -> Result<u64, Error> {
    if plaintext_len > MAX_PAYLOAD_LEN {
        return Err(Error::InvalidLength);
    }
    if !is_multi_chunk(plaintext_len) {
        return Ok(plaintext_len);
    }
    let headers = (chunk_count(plaintext_len) - 1) * CHUNK_HEADER_SIZE as u64;
    Ok(plaintext_len + headers)
}

pub(crate) fn min_multi_chunk_frame_len(header: u64) -> u64 {
    header + C + CHUNK_HEADER_SIZE as u64 + 1 + TRAILER_SIZE as u64
}

pub(crate) fn padding_len(minimum: u64, total: u64) -> Result<u64, Error> {
    if !(minimum..=MAX_MESSAGE_LEN).contains(&total) {
        return Err(Error::InvalidLength);
    }
    Ok(total - minimum)
}

/// Round a count or byte length up with Padmé to limit size leakage with under
/// 12% overhead.
///
/// Pass this function directly to [`crate::encrypt_with_padding`] as `padded_len`
/// to pad the encrypted message size, or apply it to a recipient count
/// (`padme(recipients.len() as u64) as usize`). Because [`crate::MAX_RECIPIENTS`]
/// is a power of two, any valid recipient count `1..=MAX_RECIPIENTS` rounds
/// within `MAX_RECIPIENTS`.
///
/// For `len < 8`, returns `len` unchanged. Otherwise, with `e = floor(log2 len)`,
/// `b = floor(log2 e) + 1`, and `q = 2^(e - b)`, returns `ceil(len / q) * q`.
/// Inputs above `0xfe00_0000_0000_0000`, whose rounded value would exceed
/// `u64::MAX`, saturate to `u64::MAX`. Every valid unpadded message size up to
/// [`crate::MAX_PAYLOAD_LEN`] rounds within [`crate::MAX_MESSAGE_LEN`].
///
/// # Examples
///
/// ```
/// use actual_trash::{SecretKey, encrypt_with_padding, padme};
///
/// assert_eq!(padme(9), 10);
/// assert_eq!(padme(6954), 7168);
///
/// let alice = SecretKey::generate()?;
/// let bob = SecretKey::generate()?;
/// let recipients = [bob.public_key()];
/// let mut message = Vec::new();
/// encrypt_with_padding(
///     &alice,
///     &recipients,
///     padme(recipients.len() as u64) as usize,
///     padme,
///     b"".as_slice(),
///     &mut message,
/// )?;
/// assert_eq!(message.len(), 7168);
/// # Ok::<(), actual_trash::Error>(())
/// ```
pub const fn padme(len: u64) -> u64 {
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

    fn minimum_message_len(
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
            let length = v.u64("length");
            let header = header_len(s).unwrap();
            assert_eq!(header, v.u64("body_offset"));
            assert_eq!(body_len(length).unwrap(), v.u64("body_length"));
            let minimum = minimum_message_len(s, length).unwrap();
            assert_eq!(
                padding_len(minimum, v.message_len()).unwrap(),
                v.u64("padding_length")
            );
            let chunks = chunk_count(length);
            assert_eq!(chunks, v.u64("chunks"));
            assert_eq!(chunk_offset(header, 0), v.u64("chunk_offset_0"));
            if is_multi_chunk(length) {
                for i in 1..chunks {
                    assert_eq!(chunk_offset(header, i), v.u64(&format!("chunk_offset_{i}")));
                }
            }
        }
    }

    #[test]
    fn appendix_a_table_and_limits() {
        let rows = [
            (1, 0, 6954, 0, 0, 0, 6954, 0),
            (1, 0, 6954, 0, 0, 0, 7168, 214),
            (1, 1, 6954, 1, 1, 0, 6955, 0),
            (1, 16_777_216, 6954, 1, 16_777_216, 0, 16_784_170, 0),
            (1, 16_777_217, 6954, 2, 16_781_873, 4659, 16_793_486, 0),
            (4, 67_108_864, 13266, 4, 67_122_832, 4659, 67_140_758, 1),
            (4, 67_108_865, 13266, 5, 67_127_489, 4659, 67_145_414, 0),
            (
                1024,
                MAX_PAYLOAD_LEN,
                2_159_346,
                16_777_216,
                281_553_091_423_696,
                4659,
                MAX_MESSAGE_LEN,
                281_396_859_833_611,
            ),
        ];
        for (s, l, h, n, b, t, p, pad) in rows {
            assert_eq!(header_len(s).unwrap(), h);
            assert_eq!(chunk_count(l), n);
            assert_eq!(body_len(l).unwrap(), b);
            assert_eq!(trailer_len(l), t);
            let m = minimum_message_len(s, l).unwrap();
            assert_eq!(m, h + b + t);
            assert_eq!(padding_len(m, p).unwrap(), pad);
        }
        assert!(body_len(MAX_PAYLOAD_LEN + 1).is_err());
        assert!(chunk_size(0, 0).is_err());
        assert!(chunk_size(MAX_PAYLOAD_LEN, u64::MAX).is_err());
        assert!(header_len(0).is_err());
        assert!(header_len(1025).is_err());
        let min_max = minimum_message_len(1024, MAX_PAYLOAD_LEN).unwrap();
        assert!(padding_len(min_max, MAX_MESSAGE_LEN + 1).is_err());
        assert!(padding_len(min_max, min_max - 1).is_err());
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

        // Check every small length through 1024.
        let mut prev = 0;
        for len in 0..=1024 {
            let got = padme(len);
            assert_eq!(u128::from(got), reference(len), "len={len}");
            assert!(got >= len && got >= prev, "len={len}");
            assert_eq!(padme(got), got, "not idempotent at len={len}");
            if len > 0 {
                assert!(u128::from(got - len) * 100 < u128::from(len) * 12);
            }
            prev = got;
        }

        // Reference example in DESIGN.md §5.1 and vectors/encrypt-0-padded.txt.
        let v = &ENCRYPTION[1];
        assert_eq!(v.u64("length"), 0);
        let m = minimum_message_len(v.padded_recipient_count(), 0).unwrap();
        assert_eq!(m, 6954);
        assert_eq!(padme(m), 7168);
        assert_eq!(padme(m), v.message_len());
        assert_eq!(padding_len(m, padme(m)).unwrap(), v.u64("padding_length"));

        // Check every power-of-two bucket across the full u64 range.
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
                assert!(got >= len, "e={e}, len={len:#x}");
                assert_eq!(padme(got), got, "not idempotent at e={e}, len={len:#x}");
            }
        }

        // Exact saturation boundary near u64::MAX.
        let max_exact = 0xfe00_0000_0000_0000u64;
        assert_eq!(padme(max_exact - 1), max_exact);
        assert_eq!(padme(max_exact), max_exact);
        assert_eq!(padme(max_exact + 1), u64::MAX);
        assert_eq!(padme(u64::MAX), u64::MAX);

        // Largest possible unpadded message still fits within MAX_MESSAGE_LEN.
        let min_max = minimum_message_len(MAX_RECIPIENTS, MAX_PAYLOAD_LEN).unwrap();
        let padded_max = padme(min_max);
        assert!(padded_max <= MAX_MESSAGE_LEN);
        assert!(padding_len(min_max, padded_max).is_ok());
        assert_eq!(padme(MAX_MESSAGE_LEN), MAX_MESSAGE_LEN);

        // Every valid recipient count stays within MAX_RECIPIENTS under Padmé.
        for r in 1..=MAX_RECIPIENTS {
            let s = padme(r as u64) as usize;
            assert!((r..=MAX_RECIPIENTS).contains(&s), "r={r}, s={s}");
            assert!(header_len(s).is_ok(), "r={r}, s={s}");
        }
        assert_eq!(padme(9), 10);
        assert_eq!(padme(1023), 1024);
        assert_eq!(padme(MAX_RECIPIENTS as u64), MAX_RECIPIENTS as u64);
    }
}
