#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::Cursor;
use actual_trash_messages::__fuzz::kemeleon::{
    CT_SIZE, ENCODED_SIZE, MULTIPLIER_BYTES, Q, VECTOR_SIZE, decode, encode, encode_digits,
    encode_with,
};
use libfuzzer_sys::fuzz_target;

// Independent byte-wise big-integer reference decoder.
fn scalar_decode(encoded: &[u8; ENCODED_SIZE]) -> [u8; CT_SIZE] {
    let mut ct = [0; CT_SIZE];
    let mut bit = 0;
    for (mut bytes, width) in encoded
        .as_chunks::<VECTOR_SIZE>()
        .0
        .iter()
        .copied()
        .zip([11, 11, 11, 11, 5])
    {
        for _ in 0..256 {
            let mut rem = 0u32;
            for b in bytes.iter_mut().rev() {
                let n = 256 * rem + u32::from(*b);
                *b = (n / Q) as u8;
                rem = n % Q;
            }
            let rounded = ((rem << (width + 1)) + Q) / (2 * Q);
            for i in 0..width {
                ct[bit / 8] |= (((rounded >> i) & 1) as u8) << (bit % 8);
                bit += 1;
            }
        }
    }
    assert_eq!(bit, CT_SIZE * 8);
    ct
}

// Independent byte-wise big-integer reference for `encode_digits`.
fn scalar_encode_digits(
    digits: &[u32; 128],
    byte: &mut impl FnMut() -> Result<u8, actual_trash_messages::Error>,
) -> Result<[u8; VECTOR_SIZE], actual_trash_messages::Error> {
    let mut x = [0u8; VECTOR_SIZE];
    for &pair in digits.iter().rev() {
        let hi = pair / Q;
        let lo = pair % Q;
        for coeff in [hi, lo] {
            let mut carry = coeff;
            for b in &mut x {
                let acc = u32::from(*b) * Q + carry;
                *b = acc as u8;
                carry = acc >> 8;
            }
            assert_eq!(carry, 0);
        }
    }
    static Q256_BYTES: LazyLock<[u8; VECTOR_SIZE]> = LazyLock::new(|| {
        let mut q256 = [0u8; VECTOR_SIZE];
        q256[0] = 1;
        for _ in 0..256 {
            let mut carry = 0u32;
            for b in &mut q256 {
                let acc = u32::from(*b) * Q + carry;
                *b = acc as u8;
                carry = acc >> 8;
            }
            assert_eq!(carry, 0);
        }
        q256
    });
    let q256 = &*Q256_BYTES;

    let mut m = [0u8; MULTIPLIER_BYTES];
    loop {
        for b in &mut m {
            *b = byte()?;
        }
        m[MULTIPLIER_BYTES - 1] &= 0x1f;
        let mut out = x;
        let mut overflow = false;
        for (k, &mk) in m.iter().enumerate() {
            if mk == 0 {
                continue;
            }
            let mut carry = 0u32;
            for j in 0..VECTOR_SIZE {
                let prod = u32::from(mk) * u32::from(q256[j]);
                if j + k < VECTOR_SIZE {
                    let acc = u32::from(out[j + k]) + prod + carry;
                    out[j + k] = acc as u8;
                    carry = acc >> 8;
                } else if prod != 0 || carry != 0 {
                    overflow = true;
                    break;
                }
            }
            if carry != 0 {
                overflow = true;
            }
            if overflow {
                break;
            }
        }
        if !overflow {
            return Ok(out);
        }
    }
}

fn fill_array<const N: usize>(input: &mut Cursor<'_>, fill_mode: u8, seed: u8) -> [u8; N] {
    let mut out = match fill_mode % 4 {
        0 => [0u8; N],
        1 => [0xffu8; N],
        2 => [seed; N],
        _ => {
            let mut a = [0u8; N];
            for (i, b) in a.iter_mut().enumerate() {
                *b = seed.wrapping_add((i.wrapping_mul(37)) as u8);
            }
            a
        }
    };
    let raw = input.bytes(N);
    out[..raw.len()].copy_from_slice(raw);
    out
}

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    let mode = input.u8() % 3;
    let fill_mode = input.u8();
    let seed = input.u8();

    match mode {
        // 1. Differential decode on arbitrary 1,960-byte encodings.
        0 => {
            let encoded = fill_array::<ENCODED_SIZE>(&mut input, fill_mode, seed);
            assert_eq!(decode(&encoded), scalar_decode(&encoded));
        }
        // 2. Differential encode_digits with fuzzed coefficients and forced overflow retries.
        1 => {
            let high_coeffs = input.bool();
            let mut digits = [0u32; 128];
            for d in &mut digits {
                let lo_raw = u32::from(input.u16());
                let hi_raw = u32::from(input.u16());
                let (lo, hi) = if high_coeffs {
                    (Q - 1 - (lo_raw % 8), Q - 1 - (hi_raw % 8))
                } else {
                    (lo_raw % Q, hi_raw % Q)
                };
                *d = lo + Q * hi;
            }
            let draw_seed = input.rest();
            let next_draw = |idx: &mut usize| -> u8 {
                let i = *idx;
                *idx += 1;
                // Bound retries so rejection sampling always terminates cleanly.
                if i >= 4 * MULTIPLIER_BYTES {
                    return 0;
                }
                draw_seed
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| seed.wrapping_add(i as u8))
            };

            let mut idx_fast = 0usize;
            let mut fast_out = [0u8; VECTOR_SIZE];
            encode_digits(&digits, &mut fast_out, &mut || Ok(next_draw(&mut idx_fast))).unwrap();

            let mut idx_ref = 0usize;
            let ref_out =
                scalar_encode_digits(&digits, &mut || Ok(next_draw(&mut idx_ref))).unwrap();

            assert_eq!(fast_out, ref_out);
            assert_eq!(idx_fast, idx_ref);
        }
        // 3. Full 5-vector encode_with + production encode -> decode round-trip.
        _ => {
            let ct = fill_array::<CT_SIZE>(&mut input, fill_mode, seed);
            let rng_raw = input.rest();
            let mut idx = 0usize;
            let det_encoded = encode_with(&ct, || {
                let i = idx;
                idx += 1;
                if i >= 2_500 {
                    return Ok(0);
                }
                Ok(rng_raw
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| seed.wrapping_add((i as u8).wrapping_mul(13))))
            })
            .unwrap();
            assert_eq!(decode(&det_encoded), ct);

            let prod_encoded = encode(&ct).unwrap();
            assert_eq!(decode(&prod_encoded), ct);
        }
    }
});
