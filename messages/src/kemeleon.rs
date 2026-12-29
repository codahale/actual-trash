//! Kemeleon ciphertext encoding for ML-KEM-1024 (t = 140, 392 bytes/poly, §5.2).
use verified_garbage::mlkem1024::EncapsulationKey1024;

use crate::Error;

pub(crate) const Q: u32 = 3329;
const Q_U64: u64 = Q as u64;
pub(crate) const Q2: u64 = Q_U64 * Q_U64;
const Q4: u64 = Q2 * Q2;
const WIDTHS: [usize; 5] = [11, 11, 11, 11, 5];
const POLYS: usize = WIDTHS.len();
const DIGITS: usize = 64;
const LIMBS: usize = 49;
pub(crate) const VECTOR_SIZE: usize = LIMBS * 8;
pub(crate) const MULTIPLIER_BYTES: usize = 18;
const MULTIPLIER_LIMBS: usize = 3;
const M_SHIFT: u32 = 47;
const M_MASK: u64 = (1 << M_SHIFT) - 1;
const ENCODE_ROWS: usize = DIGITS + MULTIPLIER_LIMBS;
const RNG_BUF_SIZE: usize = 704;
pub(crate) const CT_SIZE: usize = EncapsulationKey1024::CIPHERTEXT_SIZE;
pub(crate) const ENCODED_SIZE: usize = POLYS * VECTOR_SIZE;

const fn compress<const W: usize>(a: u32) -> u32 {
    (((a << W) + Q / 2) / Q) & ((1 << W) - 1)
}

// Preimage interval for Compress_d(a) = c: returns (nonneg_start, end, count).
const fn preimage_interval(c: u32, width: usize) -> (u32, u32, u32) {
    let scaled = (c * Q) as i32 - (Q / 2) as i32 + (1 << width) - 1;
    let start = scaled >> width;
    let end = (scaled + Q as i32) >> width;
    (
        if start > 0 { start as u32 } else { 0 },
        end as u32,
        (end - start) as u32,
    )
}

// Width 11 has 1 or 2 consecutive preimages per value; pack as `a0 | (has_two << 12)`.
static PREIMAGE_11: [u16; 2048] = {
    let mut table = [0u16; 2048];
    let mut c = 0u32;
    while c < 2048 {
        let (base, end, count) = preimage_interval(c, 11);
        assert!(count == 1 || count == 2);
        let a0 = base + if base >= end { Q - count } else { 0 };
        let has_two = count - 1;
        assert!(a0 < 4096 && (has_two == 0 || compress::<11>(a0 + 1) == c));
        table[c as usize] = (a0 as u16) | ((has_two as u16) << 12);
        c += 1;
    }
    table
};

const PREIMAGE_5: [(u16, u16, u8); 32] = {
    let mut table = [(0u16, 0u16, 0u8); 32];
    let mut c = 0u32;
    while c < 32 {
        let (base, end, count) = preimage_interval(c, 5);
        table[c as usize] = (base as u16, end as u16, count as u8);
        c += 1;
    }
    table
};

const fn transpose<const R: usize, const C: usize>(rows: &[[u64; C]; R]) -> [[u64; R]; C] {
    let mut cols = [[0u64; R]; C];
    let mut j = 0;
    while j < C {
        let mut i = 0;
        while i < R {
            cols[j][i] = rows[i][j];
            i += 1;
        }
        j += 1;
    }
    cols
}

const fn col_bounds<const R: usize, const C: usize>(cols: &[[u64; R]; C]) -> [(usize, usize); C] {
    let mut out = [(0, 0); C];
    let mut j = 0;
    while j < C {
        let (mut first, mut last, mut i) = (R, 0, 0);
        while i < R {
            if cols[j][i] != 0 {
                if first == R {
                    first = i;
                }
                last = i + 1;
            }
            i += 1;
        }
        out[j] = if first < last { (first, last) } else { (0, 0) };
        j += 1;
    }
    out
}

// Column-major weights: rows 0..64 hold (q^4)^i in base 2^64; rows 64..67 hold
// q^256, 2^47*q^256, and 2^94*q^256 so a 141-bit multiplier split into three
// 47-bit limbs fuses into the same u128 accumulation without overflowing.
static ENCODE_WEIGHTS: [[u64; ENCODE_ROWS]; LIMBS] = {
    let mut rows = [[0u64; LIMBS]; ENCODE_ROWS];
    rows[0][0] = 1;
    let mut i = 1;
    while i <= DIGITS {
        let (mut carry, mut j) = (0u128, 0);
        while j < LIMBS {
            let x = rows[i - 1][j] as u128 * Q4 as u128 + carry;
            rows[i][j] = x as u64;
            carry = x >> 64;
            j += 1;
        }
        assert!(carry == 0);
        i += 1;
    }
    assert!(rows[DIGITS][47] == 0 && rows[DIGITS][48] == 0);
    let mut k = 1;
    while k < MULTIPLIER_LIMBS {
        let (mut carry, mut j) = (0u64, 0);
        while j < LIMBS {
            let v = rows[DIGITS + k - 1][j];
            rows[DIGITS + k][j] = (v << M_SHIFT) | carry;
            carry = v >> (64 - M_SHIFT);
            j += 1;
        }
        assert!(carry == 0);
        k += 1;
    }
    transpose(&rows)
};

static DECODE_WEIGHTS: [[u64; LIMBS]; DIGITS] = {
    let mut rows = [[0u64; DIGITS]; LIMBS];
    rows[0][0] = 1;
    let mut i = 1;
    while i < LIMBS {
        let (mut carry, mut j) = (0u128, 0);
        while j < DIGITS {
            let x = ((rows[i - 1][j] as u128) << 64) + carry;
            rows[i][j] = (x % Q4 as u128) as u64;
            carry = x / Q4 as u128;
            j += 1;
        }
        i += 1;
    }
    transpose(&rows)
};

const ENCODE_BOUNDS: [(usize, usize); LIMBS] = col_bounds(&ENCODE_WEIGHTS);
const DECODE_BOUNDS: [(usize, usize); DIGITS] = col_bounds(&DECODE_WEIGHTS);

const fn unpack_multiplier(bytes: &[u8; MULTIPLIER_BYTES]) -> [u64; MULTIPLIER_LIMBS] {
    let lo = u128::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let hi = u16::from_le_bytes([bytes[16], bytes[17] & 0x1f]) as u64;
    [
        (lo as u64) & M_MASK,
        ((lo >> M_SHIFT) as u64) & M_MASK,
        ((lo >> (2 * M_SHIFT)) as u64) | (hi << (128 - 2 * M_SHIFT)),
    ]
}

// floor((2^3136 - 1) / q^256). Rejecting m above this upfront avoids ~22% of retries.
const MAX_MULTIPLIER_BYTES: [u8; MULTIPLIER_BYTES] = [
    0x6c, 0xd3, 0xa0, 0x95, 0xab, 0x16, 0x6d, 0xb7, 0x0c, 0x71, 0x10, 0x3b, 0xa1, 0x10, 0xed, 0xf2,
    0xdb, 0x17,
];
const MAX_MULTIPLIER: [u64; MULTIPLIER_LIMBS] = unpack_multiplier(&MAX_MULTIPLIER_BYTES);

#[inline(always)]
const fn multiplier_exceeds_max(m: [u64; MULTIPLIER_LIMBS]) -> bool {
    if m[2] != MAX_MULTIPLIER[2] {
        return m[2] > MAX_MULTIPLIER[2];
    }
    if m[1] != MAX_MULTIPLIER[1] {
        return m[1] > MAX_MULTIPLIER[1];
    }
    m[0] > MAX_MULTIPLIER[0]
}

const _: () = {
    const fn overflows(m: [u64; MULTIPLIER_LIMBS]) -> bool {
        let (mut carry, mut j) = (0u128, 0);
        while j < LIMBS {
            let acc = carry
                + m[0] as u128 * ENCODE_WEIGHTS[j][DIGITS] as u128
                + m[1] as u128 * ENCODE_WEIGHTS[j][DIGITS + 1] as u128
                + m[2] as u128 * ENCODE_WEIGHTS[j][DIGITS + 2] as u128;
            carry = acc >> 64;
            j += 1;
        }
        carry != 0
    }
    assert!(!overflows(MAX_MULTIPLIER));
    let mut next = MAX_MULTIPLIER;
    next[0] += 1;
    assert!(overflows(next));
};

// Buffered OS RBG (~550 B avg per encode: 128 B for u[0..4], ~307 B for v, ~115 B for m).
struct RngBuf<'a> {
    buf: &'a mut [u8; RNG_BUF_SIZE],
    pos: usize,
}

impl<'a> RngBuf<'a> {
    #[cold]
    #[inline(never)]
    fn refill(&mut self) -> Result<(), Error> {
        getrandom::fill(&mut self.buf[..]).map_err(|_| Error::Randomness)?;
        self.pos = 0;
        Ok(())
    }

    #[inline(always)]
    fn next_byte(&mut self) -> Result<u8, Error> {
        if self.pos == self.buf.len() {
            self.refill()?;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[cold]
    #[inline(never)]
    fn next_array_slow<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        for b in &mut out {
            *b = self.next_byte()?;
        }
        Ok(out)
    }

    #[inline(always)]
    fn next_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        if let Some(slice) = self.buf.get(self.pos..self.pos + N) {
            self.pos += N;
            Ok(slice.try_into().unwrap())
        } else {
            self.next_array_slow()
        }
    }
}

#[inline(always)]
fn sample_u_coeff(c: u64, bit: u8) -> u64 {
    let entry = PREIMAGE_11[(c & 0x7ff) as usize];
    u64::from((entry & 0xfff) + ((entry >> 12) & u16::from(bit & 1)))
}

fn sample_u(input: &[u8; 352], rand_bits: &[u8; 32], out: &mut [u64; ENCODE_ROWS]) {
    for (i, (chunk, &rbits)) in input.as_chunks::<11>().0.iter().zip(rand_bits).enumerate() {
        let lo = u64::from_le_bytes(chunk[..8].try_into().unwrap());
        let hi = u64::from(u32::from_le_bytes([chunk[8], chunk[9], chunk[10], 0]));
        let c = [
            lo,
            lo >> 11,
            lo >> 22,
            lo >> 33,
            lo >> 44,
            (lo >> 55) | (hi << 9),
            hi >> 2,
            hi >> 13,
        ];
        for half in 0..2 {
            let b = half * 4;
            let a = [0, 1, 2, 3].map(|k| sample_u_coeff(c[b + k], rbits >> (b + k)));
            out[2 * i + half] = a[0] + Q_U64 * (a[1] + Q_U64 * (a[2] + Q_U64 * a[3]));
        }
    }
}

fn sample_v(
    input: &[u8; 160],
    rng: &mut RngBuf<'_>,
    out: &mut [u64; ENCODE_ROWS],
) -> Result<(), Error> {
    for (i, chunk) in input.as_chunks::<5>().0.iter().enumerate() {
        let mut bits =
            u64::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], 0, 0, 0]);
        for half in 0..2 {
            let mut a = [0u64; 4];
            for slot in &mut a {
                let (base, end, count) = PREIMAGE_5[(bits & 0x1f) as usize];
                let (base, end, count) = (u32::from(base), u32::from(end), u32::from(count));
                *slot = loop {
                    let idx = u32::from(rng.next_byte()? & 0x7f);
                    if idx < count {
                        let v = base + idx;
                        break u64::from(v + u32::from(v >= end) * (Q - count));
                    }
                };
                bits >>= 5;
            }
            out[2 * i + half] = a[0] + Q_U64 * (a[1] + Q_U64 * (a[2] + Q_U64 * a[3]));
        }
    }
    Ok(())
}

fn sample_multiplier(rng: &mut RngBuf<'_>) -> Result<[u64; MULTIPLIER_LIMBS], Error> {
    loop {
        let m = unpack_multiplier(&rng.next_array::<MULTIPLIER_BYTES>()?);
        if !multiplier_exceeds_max(m) {
            return Ok(m);
        }
    }
}

fn encode_batch(
    digits: &[[u64; ENCODE_ROWS]; POLYS],
    out: &mut [u8; ENCODED_SIZE],
) -> [u64; POLYS] {
    let mut carry = [0u128; POLYS];
    let vectors = out.as_chunks_mut::<VECTOR_SIZE>().0;
    for (j, &(start, end)) in ENCODE_BOUNDS.iter().enumerate() {
        let (mut s0, mut s1, mut s2, mut s3, mut s4) =
            (carry[0], carry[1], carry[2], carry[3], carry[4]);
        for (((((&w, &a0), &a1), &a2), &a3), &a4) in ENCODE_WEIGHTS[j][start..end]
            .iter()
            .zip(&digits[0][start..end])
            .zip(&digits[1][start..end])
            .zip(&digits[2][start..end])
            .zip(&digits[3][start..end])
            .zip(&digits[4][start..end])
        {
            let w = u128::from(w);
            s0 += u128::from(a0) * w;
            s1 += u128::from(a1) * w;
            s2 += u128::from(a2) * w;
            s3 += u128::from(a3) * w;
            s4 += u128::from(a4) * w;
        }
        let sums = [s0, s1, s2, s3, s4];
        for p in 0..POLYS {
            vectors[p][j * 8..j * 8 + 8].copy_from_slice(&(sums[p] as u64).to_le_bytes());
            carry[p] = sums[p] >> 64;
        }
    }
    carry.map(|c| c as u64)
}

fn encode_single(digits: &[u64; ENCODE_ROWS], out: &mut [u8; VECTOR_SIZE]) -> bool {
    let mut carry = 0u128;
    for (j, &(start, end)) in ENCODE_BOUNDS.iter().enumerate() {
        let mut s = carry;
        for (&w, &a) in ENCODE_WEIGHTS[j][start..end]
            .iter()
            .zip(&digits[start..end])
        {
            s += u128::from(a) * u128::from(w);
        }
        out[j * 8..j * 8 + 8].copy_from_slice(&(s as u64).to_le_bytes());
        carry = s >> 64;
    }
    carry == 0
}

pub(crate) fn encode(ct: &[u8; CT_SIZE]) -> Result<[u8; ENCODED_SIZE], Error> {
    let mut raw_rng = [0u8; RNG_BUF_SIZE];
    getrandom::fill(&mut raw_rng).map_err(|_| Error::Randomness)?;

    let mut digits = [[0u64; ENCODE_ROWS]; POLYS];
    for p in 0..4 {
        sample_u(
            ct[p * 352..(p + 1) * 352].try_into().unwrap(),
            raw_rng[p * 32..(p + 1) * 32].try_into().unwrap(),
            &mut digits[p],
        );
    }
    let mut rng = RngBuf {
        buf: &mut raw_rng,
        pos: 128,
    };
    sample_v(
        ct[4 * 352..CT_SIZE].try_into().unwrap(),
        &mut rng,
        &mut digits[4],
    )?;
    for poly in &mut digits {
        poly[DIGITS..ENCODE_ROWS].copy_from_slice(&sample_multiplier(&mut rng)?);
    }

    let mut encoded = [0u8; ENCODED_SIZE];
    let carries = encode_batch(&digits, &mut encoded);
    for (p, &c) in carries.iter().enumerate() {
        if c != 0 {
            let out: &mut [u8; VECTOR_SIZE] = (&mut encoded
                [p * VECTOR_SIZE..(p + 1) * VECTOR_SIZE])
                .try_into()
                .unwrap();
            loop {
                digits[p][DIGITS..ENCODE_ROWS].copy_from_slice(&sample_multiplier(&mut rng)?);
                if encode_single(&digits[p], out) {
                    break;
                }
            }
        }
    }
    Ok(encoded)
}

#[inline(always)]
fn compress_pair<const W: usize>(pair: u32) -> u32 {
    compress::<W>(pair % Q) | (compress::<W>(pair / Q) << W)
}

#[inline(always)]
fn pack_chunk<const W: usize>(d0: u64, d1: u64, chunk: &mut [u8]) {
    let g = [
        (d0 % Q2) as u32,
        (d0 / Q2) as u32,
        (d1 % Q2) as u32,
        (d1 / Q2) as u32,
    ]
    .map(compress_pair::<W>);
    if W == 11 {
        let lo = u64::from(g[0]) | (u64::from(g[1]) << 22) | (u64::from(g[2]) << 44);
        let hi = (g[2] >> 20) | (g[3] << 2);
        chunk[..8].copy_from_slice(&lo.to_le_bytes());
        chunk[8..11].copy_from_slice(&hi.to_le_bytes()[..3]);
    } else {
        let bits = u64::from(g[0])
            | (u64::from(g[1]) << 10)
            | (u64::from(g[2]) << 20)
            | (u64::from(g[3]) << 30);
        chunk.copy_from_slice(&bits.to_le_bytes()[..5]);
    }
}

/// Every encoding is valid. Taking 64 low base-q^4 digits implicitly drops
/// the multiplier of q^256, even for bytes sampled independently of ML-KEM.
pub(crate) fn decode(encoded: &[u8; ENCODED_SIZE]) -> [u8; CT_SIZE] {
    const RADIX: u128 = Q4 as u128;
    let vectors = encoded.as_chunks::<VECTOR_SIZE>().0;
    let mut ct = [0u8; CT_SIZE];
    let mut carry = [0u128; POLYS];
    let mut prev = [0u64; POLYS];

    for (j, &(start, end)) in DECODE_BOUNDS.iter().enumerate() {
        let (mut s0, mut s1, mut s2, mut s3, mut s4) =
            (carry[0], carry[1], carry[2], carry[3], carry[4]);
        for (((((&wt, x0), x1), x2), x3), x4) in DECODE_WEIGHTS[j][start..end]
            .iter()
            .zip(&vectors[0].as_chunks::<8>().0[start..end])
            .zip(&vectors[1].as_chunks::<8>().0[start..end])
            .zip(&vectors[2].as_chunks::<8>().0[start..end])
            .zip(&vectors[3].as_chunks::<8>().0[start..end])
            .zip(&vectors[4].as_chunks::<8>().0[start..end])
        {
            let wt = u128::from(wt);
            s0 += u128::from(u64::from_le_bytes(*x0)) * wt;
            s1 += u128::from(u64::from_le_bytes(*x1)) * wt;
            s2 += u128::from(u64::from_le_bytes(*x2)) * wt;
            s3 += u128::from(u64::from_le_bytes(*x3)) * wt;
            s4 += u128::from(u64::from_le_bytes(*x4)) * wt;
        }
        let sums = [s0, s1, s2, s3, s4];
        let mut cur = [0u64; POLYS];
        for p in 0..POLYS {
            cur[p] = (sums[p] % RADIX) as u64;
            carry[p] = sums[p] / RADIX;
        }
        if j & 1 == 0 {
            prev = cur;
        } else {
            let c = j / 2;
            for p in 0..4 {
                pack_chunk::<11>(prev[p], cur[p], &mut ct[p * 352 + c * 11..][..11]);
            }
            pack_chunk::<5>(prev[4], cur[4], &mut ct[4 * 352 + c * 5..][..5]);
        }
    }
    ct
}

#[cfg(any(test, feature = "fuzzing"))]
#[allow(dead_code)]
pub(crate) fn encode_digits(
    digits_q2: &[u32; 128],
    out: &mut [u8; VECTOR_SIZE],
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<(), Error> {
    let mut digits = [0u64; ENCODE_ROWS];
    for (slot, &[lo, hi]) in digits[..DIGITS]
        .iter_mut()
        .zip(digits_q2.as_chunks::<2>().0)
    {
        *slot = u64::from(lo) + Q2 * u64::from(hi);
    }
    let mut raw = [0u8; MULTIPLIER_BYTES];
    loop {
        for b in &mut raw {
            *b = byte()?;
        }
        let m = unpack_multiplier(&raw);
        if multiplier_exceeds_max(m) {
            continue;
        }
        digits[DIGITS..ENCODE_ROWS].copy_from_slice(&m);
        if encode_single(&digits, out) {
            return Ok(());
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
#[allow(dead_code)]
pub(crate) fn encode_with(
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
        let mut digits = [0u32; 128];
        let mask = (1 << width) - 1;
        for (chunk, group) in vector
            .chunks_exact(width)
            .zip(digits.as_chunks_mut::<4>().0)
        {
            let mut bytes = [0; 16];
            bytes[..width].copy_from_slice(chunk);
            let mut bits = u128::from_le_bytes(bytes);
            for digit in group {
                let mut draw = |c: u32| -> Result<u32, Error> {
                    let (base, end, count) = preimage_interval(c, width);
                    let m = count.next_power_of_two() - 1;
                    loop {
                        let idx = u32::from(byte()?) & m;
                        if idx < count {
                            let a = base + idx;
                            return Ok(a + u32::from(a >= end) * (Q - count));
                        }
                    }
                };
                let lo = draw(bits as u32 & mask)?;
                bits >>= width;
                let hi = draw(bits as u32 & mask)?;
                bits >>= width;
                *digit = lo + Q * hi;
            }
        }
        encode_digits(&digits, out, &mut byte)?;
        input = rest;
    }
    Ok(encoded)
}

#[cfg(test)]
#[path = "kemeleon/properties.rs"]
mod properties;

#[cfg(test)]
#[allow(dead_code)]
mod tests {
    use super::*;

    #[test]
    fn multiplier_overflow_boundary() {
        let mut rem_words = [u64::MAX; LIMBS];
        let mut max_q4 = [0u64; DIGITS];
        for d in &mut max_q4 {
            let mut rem = 0u128;
            for w in rem_words.iter_mut().rev() {
                let x = (rem << 64) | u128::from(*w);
                *w = (x / Q4 as u128) as u64;
                rem = x % Q4 as u128;
            }
            *d = rem as u64;
        }
        let mut digits_q2 = [0u32; 128];
        for (pair, &d) in digits_q2.as_chunks_mut::<2>().0.iter_mut().zip(&max_q4) {
            pair[0] = (d % Q2) as u32;
            pair[1] = (d / Q2) as u32;
        }
        let mut out = [0; VECTOR_SIZE];
        let attempt = |digits: &[u32; 128], out: &mut [u8; VECTOR_SIZE]| {
            let mut draws = MAX_MULTIPLIER_BYTES.iter().copied();
            encode_digits(digits, out, &mut || draws.next().ok_or(Error::Randomness))
        };
        attempt(&digits_q2, &mut out).unwrap();
        assert_eq!(out, [0xff; VECTOR_SIZE]);

        digits_q2[0] += 1;
        assert!(matches!(
            attempt(&digits_q2, &mut out),
            Err(Error::Randomness)
        ));

        let mut enc_in = [[0u64; ENCODE_ROWS]; POLYS];
        for poly in &mut enc_in {
            poly[..DIGITS].copy_from_slice(&max_q4);
            poly[DIGITS..ENCODE_ROWS].copy_from_slice(&MAX_MULTIPLIER);
        }
        enc_in[2][0] += 1;
        let mut enc_out = [0u8; ENCODED_SIZE];
        assert_eq!(encode_batch(&enc_in, &mut enc_out), [0, 0, 1, 0, 0]);
        for p in [0, 1, 3, 4] {
            assert_eq!(
                &enc_out[p * VECTOR_SIZE..(p + 1) * VECTOR_SIZE],
                &[0xff; VECTOR_SIZE]
            );
        }
    }

    #[test]
    fn reference_ciphertexts() {
        for v in crate::vectors::ENCRYPTION {
            for i in v.recipient_indices() {
                let ct = v.bytes(&format!("ct_{i}"));
                let expected = v.bytes_at("header", crate::layout::PREFIX + i * 2104);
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
        let mut hits_u = [0u16; Q as usize];
        let mut counts_u = [0u16; 2048];
        for a in 0..Q {
            counts_u[compress::<11>(a) as usize] += 1;
        }
        for c in 0..2048u64 {
            for bit in [0u8, 1u8] {
                let a = sample_u_coeff(c, bit) as u32;
                assert_eq!(compress::<11>(a), c as u32);
                hits_u[a as usize] += 1;
            }
        }
        for a in 0..Q {
            assert_eq!(hits_u[a as usize], 2 / counts_u[compress::<11>(a) as usize]);
        }

        let mut hits_v = [0u16; Q as usize];
        for (c, &(base, end, count)) in PREIMAGE_5.iter().enumerate() {
            for draw in 0..=255u8 {
                let idx = u32::from(draw & 0x7f);
                if idx < u32::from(count) {
                    let a = u32::from(base) + idx;
                    let a = a + u32::from(a >= u32::from(end)) * (Q - u32::from(count));
                    assert_eq!(compress::<5>(a), c as u32);
                    hits_v[a as usize] += 1;
                }
            }
        }
        assert!(hits_v.iter().all(|&h| h == 2));
    }

    #[test]
    fn randomized_round_trips() {
        for ct in [[0; CT_SIZE], [0xff; CT_SIZE], decode(&[0xff; ENCODED_SIZE])] {
            assert_eq!(decode(&encode(&ct).unwrap()), ct);
        }
        for _ in 0..64 {
            let mut ct = [0; CT_SIZE];
            getrandom::fill(&mut ct).unwrap();
            assert_eq!(decode(&encode(&ct).unwrap()), ct);
        }
    }
}
