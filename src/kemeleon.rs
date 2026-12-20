//! Default Kemeleon ciphertext encoding for ML-KEM-1024 (§5.2).
use fearless_simd::{Level, dispatch, prelude::*, u32x16, u64x8};
use verified_garbage::mlkem1024::EncapsulationKey1024;
use zeroize::Zeroizing;

use crate::Error;

const Q: u32 = 3329;
const RADIX: u64 = (Q * Q) as u64;
const WIDTHS: [usize; 5] = [11, 11, 11, 11, 5];
const VECTOR_SIZE: usize = 384;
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

// Each radix digit holds two coefficients. The carry is below q².
fn mul_add(words: &mut Limbs, digit: u32) -> u32 {
    let mut carry = u64::from(digit);
    for word in words {
        let x = u64::from(*word) * RADIX + carry;
        *word = x as u32;
        carry = x >> 32;
    }
    carry as u32
}

fn encode_vector(
    input: &[u8],
    width: usize,
    out: &mut [u8; VECTOR_SIZE],
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<(), Error> {
    let mut digits = Zeroizing::new([0u32; 128]);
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

    // floor(2^3072 / q^256) has 77 bits. Start Horner evaluation at m to
    // form m*q^256 + x. On overflow retry only m, keeping the preimages fixed.
    let mut words = Zeroizing::new([0u32; VECTOR_SIZE / 4]);
    loop {
        words.fill(0);
        for i in 0..10 {
            words[i / 4] |= u32::from(byte()?) << (8 * (i % 4));
        }
        words[2] &= (1 << 13) - 1;
        let mut overflow = 0;
        for &digit in digits.iter().rev() {
            overflow |= mul_add(&mut words, digit);
        }
        if overflow == 0 {
            break;
        }
    }
    for (word, chunk) in words.iter().zip(out.as_chunks_mut::<4>().0) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Ok(())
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
    let mut random = Zeroizing::new([0u8; 512]);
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

// Row i holds the low 128 base-q² digits of 2^(32*i). Generate each row
// at compile time by shifting the previous row left by one binary limb.
static WEIGHTS: [[u32; 128]; VECTOR_SIZE / 4] = {
    let mut rows = [[0; 128]; VECTOR_SIZE / 4];
    rows[0][0] = 1;
    let mut i = 1;
    while i < rows.len() {
        let mut carry = 0;
        let mut j = 0;
        while j < 128 {
            let x = ((rows[i - 1][j] as u64) << 32) + carry;
            rows[i][j] = (x % RADIX) as u32;
            carry = x / RADIX;
            j += 1;
        }
        i += 1;
    }
    rows
};

// Accumulate 16 adjacent digits at a time. Even with the incoming carry,
// each sum is at most 96 * (2^32 - 1) * q², which fits in u64.
#[inline(always)]
fn accumulate<S: Simd>(simd: S, words: &Limbs) -> [u64; 128] {
    let mut sums = [0; 128];
    for (block, out) in sums.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let start = block * 16;
        let mut lo = u64x8::splat(simd, 0);
        let mut hi = lo;
        // q² > 2^23, so rows with 32*i < 23*start are zero in this block.
        for (&word, row) in words.iter().zip(&WEIGHTS).skip(start * 23 / 32) {
            let weights = u32x16::from_slice(simd, &row[start..start + 16]);
            let (a, b) = weights.widening_mul(u32x16::splat(simd, word));
            lo += a;
            hi += b;
        }
        lo.store_slice(&mut out[..8]);
        hi.store_slice(&mut out[8..]);
    }
    sums
}

fn radix_digits(words: &Limbs) -> [u32; 128] {
    let level = Level::new();
    let sums = dispatch!(level, simd => accumulate(simd, words));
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
    fn reference_ciphertexts() {
        for v in crate::vectors::ENCRYPTION {
            for i in v.assigned_slots() {
                let ct = v.bytes(&format!("ct_{i}"));
                let expected = v.bytes_at("header", 4725 + usize::from(i) * 2032);
                assert_eq!(decode(&expected), ct);

                let draws = v.bytes::<{ 5 * (256 + 10) }>(&format!("draws_{i}"));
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
        // Reject the largest 77-bit multiplier, then accept zero.
        let mut bytes = [0; 1 + 256 + 20];
        bytes[0] = 127;
        bytes[1] = 1;
        bytes[257..267].fill(0xff);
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
