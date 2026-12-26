//! Message lengths, subtree certificate counts, and chunk offsets (§§5.1, 5.3).
use std::{fmt, sync::Arc};

use crate::{CHUNK_SIZE, Error, MAX_MESSAGE_LEN, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, kemeleon};

pub(crate) const PREFIX: usize = 30_143;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 64 + 16;
pub(crate) const SUBTREE_CERT_SIZE: usize = 2_384;
pub(crate) const CHUNK_HEADER_SIZE: usize = 2_397;
pub(crate) const TRAILER_SIZE: usize = 2_176;
const C: u64 = CHUNK_SIZE as u64;
pub(crate) const L1_STRIDE: u64 = 64 * 64 * 64;
pub(crate) const L2_STRIDE: u64 = 64 * 64;
pub(crate) const L3_STRIDE: u64 = 64;
pub(crate) const LAYER_STRIDES: [(u8, u64); 3] = [(1, L1_STRIDE), (2, L2_STRIDE), (3, L3_STRIDE)];

const _: () = assert!(RECIPIENT_ENTRY_SIZE == 2_104);
const _: () = assert!(L1_STRIDE == 262_144);
const _: () = assert!(L2_STRIDE == 4_096);

pub(crate) fn header_len(padded_recipient_count: usize) -> Result<u64, Error> {
    if !(1..=MAX_RECIPIENTS).contains(&padded_recipient_count) {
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

pub(crate) fn min_multi_chunk_frame_len(header: u64) -> u64 {
    header + C + 3 * SUBTREE_CERT_SIZE as u64 + CHUNK_HEADER_SIZE as u64 + 1 + TRAILER_SIZE as u64
}

/// Policy for choosing how many dummy recipients or trailing padding bytes to add.
///
/// Each policy maps an actual count (the number of real recipients or the
/// unpadded message length in bytes) to the number of extra dummy recipients
/// or trailing padding bytes to append. Combine two policies in [`Padding`]
/// when calling [`crate::encrypt`].
///
/// # Examples
///
/// ```
/// use actual_trash::PaddingPolicy;
///
/// assert_eq!(PaddingPolicy::None.extra(32_247), 0);
/// assert_eq!(PaddingPolicy::Padme.extra(32_247), 521);
/// assert_eq!(PaddingPolicy::Padme.extra(9), 1);
/// assert_eq!(PaddingPolicy::Extra(128).extra(32_247), 128);
/// let pow2 = PaddingPolicy::custom(|n| n.next_power_of_two() - n);
/// assert_eq!(pow2.extra(32_247), 521);
/// ```
#[derive(Clone, Default)]
pub enum PaddingPolicy {
    /// Add no dummy recipients or trailing padding bytes.
    None,
    /// Add enough dummy recipients or trailing padding bytes to reach the
    /// Padmé size for the input (under 12% overhead).
    ///
    /// Because Padmé leaves values below 8 unchanged, applying this policy to
    /// 1–7 real recipients adds zero dummy recipients. Use [`Self::Extra`] or
    /// [`Self::Custom`] if you want dummy recipients for small groups. For
    /// recipient counts in `63_489..=MAX_RECIPIENTS`, Padmé clamps the padded
    /// count to [`crate::MAX_RECIPIENTS`].
    #[default]
    Padme,
    /// Add an exact number of dummy recipients or trailing padding bytes.
    Extra(u64),
    /// Compute the number of extra dummy recipients or trailing padding bytes
    /// from the actual count or unpadded message length.
    ///
    /// When passed to [`crate::encrypt`], the callback receives the real
    /// recipient count (`1..=MAX_RECIPIENTS`) for [`Padding::recipients`], or
    /// the unpadded message size in bytes (including header, subtree
    /// certificates, chunk headers, and any trailer) for [`Padding::message`].
    /// Returning a value whose sum with the input overflows or exceeds
    /// [`crate::MAX_RECIPIENTS`] or [`crate::MAX_MESSAGE_LEN`] fails encryption
    /// with [`Error::InvalidRecipients`] or [`Error::InvalidLength`].
    Custom(Arc<dyn Fn(u64) -> u64 + Send + Sync>),
}

impl fmt::Debug for PaddingPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Padme => f.write_str("Padme"),
            Self::Extra(count) => f.debug_tuple("Extra").field(count).finish(),
            Self::Custom(_) => f.write_str("Custom(..)"),
        }
    }
}

impl PaddingPolicy {
    /// Construct a [`Self::Custom`] policy from any closure or function mapping
    /// an actual count or unpadded size to the number of extra dummy recipients
    /// or padding bytes to add.
    pub fn custom(f: impl Fn(u64) -> u64 + Send + Sync + 'static) -> Self {
        Self::Custom(Arc::new(f))
    }

    /// Return the number of extra dummy recipients or trailing padding bytes
    /// this policy adds to an unpadded count or size of `actual`.
    ///
    /// For [`Self::Padme`], computes `Padmé(actual) - actual`, where
    /// `Padmé(actual) = actual` for `actual < 8` and
    /// `ceil(actual / 2^(e - b)) * 2^(e - b)` otherwise (`e = floor(log2 actual)`,
    /// `b = floor(log2 e) + 1`), saturating at `u64::MAX - actual` when the
    /// rounded size would exceed `u64::MAX`.
    pub fn extra(&self, actual: u64) -> u64 {
        match self {
            Self::None => 0,
            Self::Padme => padme(actual) - actual,
            Self::Extra(count) => *count,
            Self::Custom(f) => f(actual),
        }
    }
}

/// Recipient and message-length padding policies for [`crate::encrypt`].
///
/// Defaults to [`PaddingPolicy::Padme`] for both fields (also available as a
/// `const fn` via [`Self::padme`]). Note that [`PaddingPolicy::Padme`] adds no
/// dummy recipients when there are fewer than 8 real recipients.
///
/// # Examples
///
/// Add dummy recipients for a small group while keeping default Padmé message
/// padding:
///
/// ```
/// use actual_trash::{Padding, PaddingPolicy};
///
/// let padding = Padding {
///     recipients: PaddingPolicy::Extra(3),
///     ..Padding::default()
/// };
/// assert_eq!(padding.recipients.extra(1), 3);
/// assert_eq!(padding.message.extra(32_247), 521);
/// ```
#[derive(Clone, Debug, Default)]
pub struct Padding {
    /// Policy for adding dummy recipients to the header.
    pub recipients: PaddingPolicy,
    /// Policy for adding trailing padding bytes after the encrypted body.
    pub message: PaddingPolicy,
}

impl Padding {
    /// Omit both dummy recipients and trailing message padding.
    pub const fn none() -> Self {
        Self {
            recipients: PaddingPolicy::None,
            message: PaddingPolicy::None,
        }
    }

    /// Use Padmé for both dummy recipients and trailing message padding.
    pub const fn padme() -> Self {
        Self {
            recipients: PaddingPolicy::Padme,
            message: PaddingPolicy::Padme,
        }
    }

    /// Validate that these padding policies can produce a valid message for
    /// `real_recipients` real recipients (with at least an empty payload),
    /// returning the padded recipient count `s`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidRecipients`] if `real_recipients` is `0` or the
    /// padded recipient count exceeds [`crate::MAX_RECIPIENTS`], or
    /// [`Error::InvalidLength`] if even an empty payload would exceed
    /// [`crate::MAX_MESSAGE_LEN`] under [`Self::message`].
    pub fn validate(&self, real_recipients: usize) -> Result<usize, Error> {
        let s = padded_recipient_count(real_recipients, &self.recipients)?;
        checked_padding_len(header_len(s)?, &self.message)?;
        Ok(s)
    }
}

const fn padme(len: u64) -> u64 {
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

pub(crate) fn padded_recipient_count(real: usize, policy: &PaddingPolicy) -> Result<usize, Error> {
    if real == 0 || real > MAX_RECIPIENTS {
        return Err(Error::InvalidRecipients);
    }
    if matches!(policy, PaddingPolicy::Padme) {
        return Ok(padme(real as u64).min(MAX_RECIPIENTS as u64) as usize);
    }
    let extra = policy.extra(real as u64);
    usize::try_from(extra)
        .ok()
        .and_then(|n| real.checked_add(n))
        .filter(|&total| total <= MAX_RECIPIENTS)
        .ok_or(Error::InvalidRecipients)
}

pub(crate) fn checked_padding_len(
    minimum: u64,
    policy: &PaddingPolicy,
) -> Result<(u64, u64), Error> {
    let pad = policy.extra(minimum);
    let total = minimum
        .checked_add(pad)
        .filter(|&total| total <= MAX_MESSAGE_LEN)
        .ok_or(Error::InvalidLength)?;
    Ok((pad, total))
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
            let expected_pad = v.u64("padding_length");
            assert_eq!(
                checked_padding_len(minimum, &PaddingPolicy::Extra(expected_pad)).unwrap(),
                (expected_pad, v.message_len())
            );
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
            (1, 0, 32_247, 0, 0, 0, 0, 32_247, 0),
            (1, 0, 32_247, 0, 0, 0, 0, 32_768, 521),
            (1, 1, 32_247, 1, 0, 1, 0, 32_248, 0),
            (1, 16_777_216, 32_247, 1, 0, 16_777_216, 0, 16_809_463, 0),
            (
                1, 16_777_217, 32_247, 2, 3, 16_786_766, 2_176, 16_821_189, 0,
            ),
            (
                4,
                1_090_519_040,
                38_559,
                65,
                3,
                1_090_679_600,
                2_176,
                1_090_720_336,
                1,
            ),
            (
                4,
                1_090_519_041,
                38_559,
                66,
                4,
                1_090_684_382,
                2_176,
                1_090_725_117,
                0,
            ),
            (
                65_535,
                MAX_PAYLOAD_LEN,
                137_915_783,
                16_777_216,
                266_304,
                281_515_826_563_747,
                2_176,
                MAX_MESSAGE_LEN,
                281_433_988_939_606,
            ),
        ];
        for (s, l, h, n, certs, b, t, p, pad) in rows {
            assert_eq!(header_len(s).unwrap(), h);
            assert_eq!(chunk_count(l), n);
            assert_eq!(total_certs(n), certs);
            assert_eq!(body_len(l).unwrap(), b);
            assert_eq!(trailer_len(l), t);
            let m = minimum_message_len(s, l).unwrap();
            assert_eq!(m, h + b + t);
            assert_eq!(
                checked_padding_len(m, &PaddingPolicy::Extra(pad)).unwrap(),
                (pad, p)
            );
        }
        assert!(body_len(MAX_PAYLOAD_LEN + 1).is_err());
        assert!(chunk_size(0, 0).is_err());
        assert!(chunk_size(MAX_PAYLOAD_LEN, u64::MAX).is_err());
        assert!(header_len(0).is_err());
        assert!(header_len(MAX_RECIPIENTS + 1).is_err());
        let min_max = minimum_message_len(MAX_RECIPIENTS, MAX_PAYLOAD_LEN).unwrap();
        assert!(
            checked_padding_len(
                min_max,
                &PaddingPolicy::Extra(MAX_MESSAGE_LEN - min_max + 1)
            )
            .is_err()
        );
        assert!(checked_padding_len(min_max, &PaddingPolicy::Extra(u64::MAX)).is_err());
    }

    #[test]
    fn cert_offset_identities_across_boundaries() {
        let h = header_len(1).unwrap();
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
    fn padding_policies_match_definition_and_boundaries() {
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
            assert_eq!(PaddingPolicy::None.extra(len), 0);
            assert_eq!(PaddingPolicy::Extra(17).extra(len), 17);
            let extra = PaddingPolicy::Padme.extra(len);
            let got = len + extra;
            assert_eq!(u128::from(got), reference(len), "len={len}");
            assert!(got >= prev, "len={len}");
            assert_eq!(
                PaddingPolicy::Padme.extra(got),
                0,
                "not idempotent at len={len}"
            );
            if len > 0 {
                assert!(u128::from(extra) * 100 < u128::from(len) * 12);
            }
            prev = got;
        }

        // Reference example in MESSAGES.md §5.1 and vectors/encrypt-0-padded.txt.
        let v = &ENCRYPTION[1];
        assert_eq!(v.u64("length"), 0);
        let m = minimum_message_len(v.padded_recipient_count(), 0).unwrap();
        assert_eq!(m, 32_247);
        assert_eq!(PaddingPolicy::Padme.extra(m), 521);
        assert_eq!(
            checked_padding_len(m, &PaddingPolicy::Padme).unwrap(),
            (v.u64("padding_length"), v.message_len())
        );

        let block = 4096u64;
        let align = PaddingPolicy::custom(move |n| n.next_multiple_of(block) - n);
        assert_eq!(align.extra(32_247), 521);
        assert_eq!(checked_padding_len(32_247, &align).unwrap(), (521, 32_768));
        let pow2_recips = PaddingPolicy::custom(|r| r.next_power_of_two() - r);
        assert_eq!(padded_recipient_count(3, &pow2_recips).unwrap(), 4);
        assert_eq!(format!("{align:?}"), "Custom(..)");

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
                let expected = reference(len).min(u128::from(u64::MAX)) as u64 - len;
                let extra = PaddingPolicy::Padme.extra(len);
                assert_eq!(extra, expected, "e={e}, len={len:#x}");
                assert_eq!(
                    PaddingPolicy::Padme.extra(len + extra),
                    0,
                    "not idempotent at e={e}, len={len:#x}"
                );
            }
        }

        let max_exact = 0xfe00_0000_0000_0000u64;
        assert_eq!(PaddingPolicy::Padme.extra(max_exact - 1), 1);
        assert_eq!(PaddingPolicy::Padme.extra(max_exact), 0);
        assert_eq!(
            PaddingPolicy::Padme.extra(max_exact + 1),
            u64::MAX - (max_exact + 1)
        );
        assert_eq!(PaddingPolicy::Padme.extra(u64::MAX), 0);

        let min_max = minimum_message_len(MAX_RECIPIENTS, MAX_PAYLOAD_LEN).unwrap();
        let (pad, total) = checked_padding_len(min_max, &PaddingPolicy::Padme).unwrap();
        assert_eq!(total, min_max + pad);
        assert!(total <= MAX_MESSAGE_LEN);
        assert_eq!(PaddingPolicy::Padme.extra(MAX_MESSAGE_LEN), 0);

        for r in 1..=MAX_RECIPIENTS {
            let s = padded_recipient_count(r, &PaddingPolicy::Padme).unwrap();
            assert!((r..=MAX_RECIPIENTS).contains(&s), "r={r}, s={s}");
            assert!(header_len(s).is_ok(), "r={r}, s={s}");
        }
        assert_eq!(
            padded_recipient_count(9, &PaddingPolicy::Padme).unwrap(),
            10
        );
        assert_eq!(
            padded_recipient_count(1023, &PaddingPolicy::Padme).unwrap(),
            1024
        );
        assert_eq!(
            padded_recipient_count(63_488, &PaddingPolicy::Padme).unwrap(),
            63_488
        );
        assert_eq!(
            padded_recipient_count(63_489, &PaddingPolicy::Padme).unwrap(),
            MAX_RECIPIENTS
        );
        assert_eq!(
            padded_recipient_count(MAX_RECIPIENTS, &PaddingPolicy::Padme).unwrap(),
            MAX_RECIPIENTS
        );
        assert_eq!(PaddingPolicy::Padme.extra(63_489), 65_536 - 63_489);
        assert_eq!(
            padded_recipient_count(1, &PaddingPolicy::Extra(3)).unwrap(),
            4
        );
        assert_eq!(
            padded_recipient_count(1, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64 - 1)).unwrap(),
            MAX_RECIPIENTS
        );
        assert!(padded_recipient_count(0, &PaddingPolicy::None).is_err());
        assert!(padded_recipient_count(MAX_RECIPIENTS + 1, &PaddingPolicy::None).is_err());
        assert!(padded_recipient_count(MAX_RECIPIENTS + 1, &PaddingPolicy::Padme).is_err());
        assert!(padded_recipient_count(1, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64)).is_err());
        assert!(
            padded_recipient_count(2, &PaddingPolicy::Extra(MAX_RECIPIENTS as u64 - 1)).is_err()
        );
        assert!(padded_recipient_count(1, &PaddingPolicy::Extra(u64::MAX)).is_err());

        assert_eq!(Padding::none().validate(9).unwrap(), 9);
        assert_eq!(Padding::padme().validate(1).unwrap(), 1);
        assert_eq!(Padding::padme().validate(9).unwrap(), 10);
        assert_eq!(Padding::padme().validate(63_488).unwrap(), 63_488);
        assert_eq!(Padding::padme().validate(63_489).unwrap(), MAX_RECIPIENTS);
        assert_eq!(
            Padding::padme().validate(MAX_RECIPIENTS).unwrap(),
            MAX_RECIPIENTS
        );
        let max_empty_pad = MAX_MESSAGE_LEN - header_len(1).unwrap();
        assert_eq!(
            Padding {
                recipients: PaddingPolicy::None,
                message: PaddingPolicy::Extra(max_empty_pad),
            }
            .validate(1)
            .unwrap(),
            1
        );
        assert!(matches!(
            Padding {
                recipients: PaddingPolicy::None,
                message: PaddingPolicy::Extra(max_empty_pad + 1),
            }
            .validate(1),
            Err(Error::InvalidLength)
        ));
        assert!(matches!(
            Padding {
                recipients: PaddingPolicy::None,
                message: PaddingPolicy::Extra(u64::MAX),
            }
            .validate(1),
            Err(Error::InvalidLength)
        ));
        assert!(matches!(
            Padding::none().validate(0),
            Err(Error::InvalidRecipients)
        ));
        assert!(matches!(
            Padding {
                recipients: PaddingPolicy::Extra(MAX_RECIPIENTS as u64),
                message: PaddingPolicy::None,
            }
            .validate(1),
            Err(Error::InvalidRecipients)
        ));
    }
}
