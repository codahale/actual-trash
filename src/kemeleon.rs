//! Kemeleon ciphertext encoding for ML-KEM-1024 (t = 140, 392 bytes/poly, §5.2).
use fearless_simd::{Level, dispatch, prelude::*, u32x16, u64x8};
use verified_garbage::mlkem1024::EncapsulationKey1024;
use zeroize::Zeroizing;

use crate::Error;

const Q: u32 = 3329;
const RADIX: u64 = (Q * Q) as u64;
const WIDTHS: [usize; 5] = [11, 11, 11, 11, 5];
const VECTOR_SIZE: usize = 392;
const MULTIPLIER_BYTES: usize = 18;
const CT_SIZE: usize = EncapsulationKey1024::CIPHERTEXT_SIZE;
pub(crate) const ENCODED_SIZE: usize = WIDTHS.len() * VECTOR_SIZE;

type Limbs = [u32; VECTOR_SIZE / 4];

// Compress_d(a) = floor((a * 2^d + floor(q/2)) / q) mod 2^d.
// Invert the rounding interval directly. Only the interval for zero wraps
// around q. Visit its nonnegative residues first, in ascending order.
fn preimage(
    c: u32,
    width: usize,
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<u32, Error> {
    let scaled = (c * Q) as i32 - (Q / 2) as i32 + (1 << width) - 1;
    let start = scaled >> width;
    let end = (scaled + Q as i32) >> width;
    let count = (end - start) as u32;
    let mask = count.next_power_of_two() - 1;
    loop {
        let index = u32::from(byte()?) & mask;
        if index < count {
            let a = start.max(0) as u32 + index;
            return Ok(a + u32::from(a >= end as u32) * (Q - count));
        }
    }
}

// Row i contains the low N digits of source^i in the target base.
// Encoding needs one extra row for the multiplier of q^256.
const fn weights<const M: usize, const N: usize>(source: u64, target: u64) -> [[u32; N]; M] {
    let mut rows = [[0; N]; M];
    rows[0][0] = 1;
    let mut i = 1;
    while i < M {
        let mut carry = 0;
        let mut j = 0;
        while j < N {
            let x = rows[i - 1][j] as u64 * source + carry;
            rows[i][j] = (x % target) as u32;
            carry = x / target;
            j += 1;
        }
        i += 1;
    }
    rows
}

static ENCODE_WEIGHTS: [Limbs; 129] = {
    let table = weights(RADIX, 1 << 32);
    // q^256 < 2^2996 fits in 94 u32 limbs, so limbs 94..98 are zero and
    // multiplying by a 5-limb (141-bit) multiplier never produces limb index >= 98.
    let q256 = table[128];
    assert!(q256[94] == 0 && q256[95] == 0 && q256[96] == 0 && q256[97] == 0);
    table
};
// floor((2^3136 - 1) / q^256) in little-endian u32 limbs. Any multiplier above
// this bound overflows 2^3136 regardless of x and can be rejected immediately.
const MAX_MULTIPLIER: [u32; 5] = [
    0x95a0_d36c,
    0xb76d_16ab,
    0x3b10_710c,
    0xf2ed_10a1,
    0x0000_17db,
];
const _: () = {
    const fn overflows(m: [u32; 5]) -> bool {
        let q256 = ENCODE_WEIGHTS[128];
        let mut carry = 0u128;
        let mut i = 0;
        while i < VECTOR_SIZE / 4 {
            let mut acc = carry;
            let mut k = 0;
            let limit = if m.len() < i + 1 { m.len() } else { i + 1 };
            while k < limit {
                acc += (m[k] as u128) * (q256[i - k] as u128);
                k += 1;
            }
            carry = acc >> 32;
            i += 1;
        }
        carry != 0
    }
    assert!(!overflows(MAX_MULTIPLIER));
    let mut next = MAX_MULTIPLIER;
    next[0] += 1;
    assert!(overflows(next));
};
static DECODE_WEIGHTS: [[u32; 128]; VECTOR_SIZE / 4] = weights(1 << 32, RADIX);

// Accumulate 16 adjacent digits at a time. In either direction each sum
// is below 128 * 2^32 * q², which fits in u64. Skip known zero weights.
fn accumulate<const N: usize>(
    input: &[u32],
    rows: &[[u32; N]],
    first_row: impl Fn(usize) -> usize,
    sums: &mut [u64; N],
) {
    let level = Level::new();
    dispatch!(level, simd => {
        let (chunks, tail) = sums.as_chunks_mut::<16>();
        for (block, out) in chunks.iter_mut().enumerate() {
            let start = block * 16;
            let mut lo = u64x8::splat(simd, 0);
            let mut hi = lo;
            for (&word, row) in input.iter().zip(rows).skip(first_row(start)) {
                let weights = u32x16::from_slice(simd, &row[start..start + 16]);
                let (a, b) = weights.widening_mul(u32x16::splat(simd, word));
                lo += a;
                hi += b;
            }
            lo.store_slice(&mut out[..8]);
            hi.store_slice(&mut out[8..]);
        }
        if !tail.is_empty() {
            let start = chunks.len() * 16;
            for (&word, row) in input.iter().zip(rows).skip(first_row(start)) {
                let word = u64::from(word);
                for (sum, &weight) in tail.iter_mut().zip(&row[start..]) {
                    *sum += word * u64::from(weight);
                }
            }
        }
    });
}

fn encode_digits(
    digits: &[u32; 128],
    out: &mut [u8; VECTOR_SIZE],
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<(), Error> {
    // q² < 2^24, so rows with 24*i < 32*start are zero in this block.
    let mut sums = [0u64; VECTOR_SIZE / 4];
    accumulate(digits, &ENCODE_WEIGHTS, |start| start * 32 / 24, &mut sums);

    // Pre-carry x once before the multiplier retry loop.
    let mut base = [0u32; VECTOR_SIZE / 4];
    let mut base_carry = 0u64;
    for (slot, &sum) in base.iter_mut().zip(&sums) {
        let acc = sum + base_carry;
        *slot = acc as u32;
        base_carry = acc >> 32;
    }
    debug_assert_eq!(base_carry, 0);

    // Add m*q^256 to x. The 141-bit multiplier spans 5 u32 limbs (18 bytes,
    // top 3 bits masked). Reject m > floor((2^3136 - 1) / q^256) upfront (~22%
    // of draws) before multiplying. Because q^256 occupies 94 limbs, no product
    // m[k]*q256[j] reaches limb 98 or above; boundary overflow past 2^3136 is
    // detected solely by carry != 0 out of limb 97.
    let q256 = &ENCODE_WEIGHTS[128];
    let mut words = [0u32; VECTOR_SIZE / 4];
    let mut bytes = Zeroizing::new([0u8; 20]);
    let mut m_limbs = Zeroizing::new([0u32; 5]);
    loop {
        for b in &mut bytes[..MULTIPLIER_BYTES] {
            *b = byte()?;
        }
        bytes[MULTIPLIER_BYTES - 1] &= 0x1f;
        for (limb, chunk) in m_limbs.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *limb = u32::from_le_bytes(*chunk);
        }
        if m_limbs.iter().rev().gt(MAX_MULTIPLIER.iter().rev()) {
            continue;
        }
        let mut carry = 0u128;
        for i in 0..words.len() {
            let mut acc = u128::from(base[i]) + carry;
            for k in 0..m_limbs.len().min(i + 1) {
                acc += u128::from(m_limbs[k]) * u128::from(q256[i - k]);
            }
            words[i] = acc as u32;
            carry = acc >> 32;
        }
        if carry == 0 {
            break;
        }
    }
    for (word, chunk) in words.iter().zip(out.as_chunks_mut::<4>().0) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Ok(())
}

fn encode_vector(
    input: &[u8],
    width: usize,
    out: &mut [u8; VECTOR_SIZE],
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<(), Error> {
    let mut digits = [0u32; 128];
    // Eight consecutive coefficients occupy exactly width bytes.
    let mask = (1 << width) - 1;
    for (chunk, group) in input.chunks_exact(width).zip(digits.as_chunks_mut::<4>().0) {
        let mut bytes = [0; 16];
        bytes[..width].copy_from_slice(chunk);
        let mut bits = u128::from_le_bytes(bytes);
        for digit in group {
            let lo = preimage(bits as u32 & mask, width, byte)?;
            bits >>= width;
            let hi = preimage(bits as u32 & mask, width, byte)?;
            bits >>= width;
            *digit = lo + Q * hi;
        }
    }

    encode_digits(&digits, out, byte)
}

fn encode_with(
    ct: &[u8; CT_SIZE],
    mut byte: impl FnMut() -> Result<u8, Error>,
) -> Result<[u8; ENCODED_SIZE], Error> {
    let mut encoded = [0; ENCODED_SIZE];
    let mut input = ct.as_slice();
    for (width, out) in WIDTHS
        .into_iter()
        .zip(encoded.as_chunks_mut::<VECTOR_SIZE>().0)
    {
        let (vector, rest) = input.split_at(32 * width);
        encode_vector(vector, width, out, &mut byte)?;
        input = rest;
    }
    Ok(encoded)
}

pub(crate) fn encode(ct: &[u8; CT_SIZE]) -> Result<[u8; ENCODED_SIZE], Error> {
    // Each call draws at least 5 * (256 + 18) = 1370 bytes (~1460 avg).
    let mut random = Zeroizing::new([0u8; 2048]);
    let mut pos = random.len();
    encode_with(ct, || {
        if pos == random.len() {
            getrandom::fill(&mut *random).map_err(|_| Error::Randomness)?;
            pos = 0;
        }
        let byte = random[pos];
        pos += 1;
        Ok(byte)
    })
}

fn compress(a: u32, width: usize) -> u32 {
    (((a << width) + Q / 2) / Q) & ((1 << width) - 1)
}

fn radix_digits(words: &Limbs) -> [u32; 128] {
    // q² > 2^23, so rows with 32*i < 23*start are zero in this block.
    let mut sums = [0; 128];
    accumulate(words, &DECODE_WEIGHTS, |start| start * 23 / 32, &mut sums);
    let mut carry = 0;
    sums.map(|sum| {
        let x = sum + carry;
        carry = x / RADIX;
        (x % RADIX) as u32
    })
}

/// Every encoding is valid. Taking 128 low radix digits implicitly drops
/// the multiplier of q^256, even for bytes sampled independently of ML-KEM.
pub(crate) fn decode(encoded: &[u8; ENCODED_SIZE]) -> [u8; CT_SIZE] {
    let mut ct = [0; CT_SIZE];
    let mut output = ct.as_mut_slice();
    for (width, vector) in WIDTHS.into_iter().zip(encoded.as_chunks::<VECTOR_SIZE>().0) {
        let mut words = [0; VECTOR_SIZE / 4];
        for (word, chunk) in words.iter_mut().zip(vector.as_chunks::<4>().0) {
            *word = u32::from_le_bytes(*chunk);
        }
        let (out, rest) = output.split_at_mut(32 * width);
        let digits = radix_digits(&words);
        for (chunk, group) in out.chunks_exact_mut(width).zip(digits.as_chunks::<4>().0) {
            let mut bits = 0u128;
            for (i, &digit) in group.iter().enumerate() {
                let lo = compress(digit % Q, width);
                let hi = compress(digit / Q, width);
                bits |= u128::from(lo | (hi << width)) << (2 * width * i);
            }
            chunk.copy_from_slice(&bits.to_le_bytes()[..width]);
        }
        output = rest;
    }
    ct
}

#[cfg(test)]
#[path = "kemeleon/properties.rs"]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radix_conversion_matches_long_division() {
        let check = |mut words: Limbs| {
            for digit in radix_digits(&words) {
                let mut rem = 0;
                for word in words.iter_mut().rev() {
                    let x = (rem << 32) | u64::from(*word);
                    *word = (x / RADIX) as u32;
                    rem = x % RADIX;
                }
                assert_eq!(digit, rem as u32);
            }
        };
        check([u32::MAX; VECTOR_SIZE / 4]);
        for i in 0..VECTOR_SIZE / 4 {
            let mut words = [0; VECTOR_SIZE / 4];
            words[i] = u32::MAX;
            check(words);
        }
    }

    #[test]
    fn multiplier_overflow_boundary() {
        // Divide 2^3136 - 1 by q^256. Its quotient and remainder must
        // reconstruct the largest encoding, but one more must retry.
        let m: [u8; MULTIPLIER_BYTES] = [
            0x6c, 0xd3, 0xa0, 0x95, 0xab, 0x16, 0x6d, 0xb7, 0x0c, 0x71, 0x10, 0x3b, 0xa1, 0x10,
            0xed, 0xf2, 0xdb, 0x17,
        ];
        let mut digits = radix_digits(&[u32::MAX; VECTOR_SIZE / 4]);
        let mut out = [0; VECTOR_SIZE];
        let attempt = |digits: &[u32; 128], out: &mut [u8; VECTOR_SIZE]| {
            let mut draws = m.iter().copied();
            encode_digits(digits, out, &mut || draws.next().ok_or(Error::Randomness))
        };
        attempt(&digits, &mut out).unwrap();
        assert_eq!(out, [0xff; VECTOR_SIZE]);

        digits[0] += 1;
        assert!(matches!(attempt(&digits, &mut out), Err(Error::Randomness)));
    }

    #[test]
    fn reference_ciphertexts() {
        for v in crate::vectors::ENCRYPTION {
            for i in v.recipient_indices() {
                let ct = v.bytes(&format!("ct_{i}"));
                let expected = v.bytes_at("header", 4850 + i * 2104);
                assert_eq!(decode(&expected), ct);

                let draws = v.bytes::<{ 5 * (256 + MULTIPLIER_BYTES) }>(&format!("draws_{i}"));
                let mut bytes = draws.into_iter();
                let encoded = encode_with(&ct, || bytes.next().ok_or(Error::Randomness)).unwrap();
                assert_eq!(encoded, expected);
                assert_eq!(bytes.next(), None);
            }
        }
    }

    #[test]
    fn preimages_are_uniform_and_complete() {
        for width in [5, 11] {
            let mut hits = [0u16; Q as usize];
            for c in 0..1 << width {
                for draw in 0..=255u8 {
                    let mut byte = Some(draw);
                    if let Ok(a) = preimage(c, width, &mut || byte.take().ok_or(Error::Randomness))
                    {
                        assert_eq!(compress(a, width), c);
                        hits[a as usize] += 1;
                    }
                }
            }
            let mut counts = vec![0; 1 << width];
            for a in 0..Q {
                counts[compress(a, width) as usize] += 1u16;
            }
            for a in 0..Q {
                let count = counts[compress(a, width) as usize];
                assert_eq!(hits[a as usize], 256 / count.next_power_of_two());
            }
        }
    }

    #[test]
    fn rejection_retries_only_the_current_draw() {
        // Reject index 127 for the first zero, then select residue 1.
        // Reject the largest 141-bit multiplier, then accept zero.
        let mut bytes = [0; 1 + 256 + 2 * MULTIPLIER_BYTES];
        bytes[0] = 127;
        bytes[1] = 1;
        bytes[257..257 + MULTIPLIER_BYTES].fill(0xff);
        let mut draws = bytes.into_iter();
        let mut out = [0xff; VECTOR_SIZE];
        encode_vector(&[0; 160], 5, &mut out, &mut || {
            draws.next().ok_or(Error::Randomness)
        })
        .unwrap();
        assert_eq!(draws.next(), None);
        assert_eq!(out[0], 1);
        assert_eq!(out[1..], [0; VECTOR_SIZE - 1]);
        assert!(matches!(
            encode_with(&[0; CT_SIZE], || Err(Error::Randomness)),
            Err(Error::Randomness)
        ));
    }

    #[test]
    fn randomized_round_trips() {
        for ct in [[0; CT_SIZE], [0xff; CT_SIZE], decode(&[0xff; ENCODED_SIZE])] {
            assert_eq!(decode(&encode(&ct).unwrap()), ct);
        }
        for _ in 0..16 {
            let mut ct = [0; CT_SIZE];
            getrandom::fill(&mut ct).unwrap();
            assert_eq!(decode(&encode(&ct).unwrap()), ct);
        }
    }
}
