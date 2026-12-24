// `benches/protocol.rs` compiles `kemeleon.rs` with `harness = false`, which omits `#[test]` items.
#![allow(dead_code)]

use super::*;
use bolero::{ValueGenerator, one_of, one_value_of, produce};

// Divide the little-endian byte string by q once per coefficient. Pack the
// rounded values one bit at a time, independently of the limb conversion.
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
                *b = (n / 3329) as u8;
                rem = n % 3329;
            }
            let rounded = ((rem << (width + 1)) + 3329) / (2 * 3329);
            for i in 0..width {
                ct[bit / 8] |= (((rounded >> i) & 1) as u8) << (bit % 8);
                bit += 1;
            }
        }
    }
    assert_eq!(bit, CT_SIZE * 8);
    ct
}

// Independent byte-wise big-integer reference for `encode_digits`:
// evaluates x = sum_{j=0..255} a[j] * q^j and adds m * q^256 with exact
// overflow retry past 2^3136 (392 bytes), completely independent of
// `ENCODE_WEIGHTS` and 64-bit limb accumulation.
fn scalar_encode_digits(
    digits: &[u32; 128],
    byte: &mut impl FnMut() -> Result<u8, Error>,
) -> Result<[u8; VECTOR_SIZE], Error> {
    // Evaluate x via Horner's rule from the highest coefficient down.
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
    // Precompute q^256 in little-endian bytes.
    static Q256_BYTES: std::sync::LazyLock<[u8; VECTOR_SIZE]> = std::sync::LazyLock::new(|| {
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

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum Pattern {
    Sparse,
    LimbCarryRun,
    LimbBoundary,
    Raw,
}

#[test]
fn ciphertext_decoding_boundaries() {
    let check = |encoded: &[u8; ENCODED_SIZE]| assert_eq!(decode(encoded), scalar_decode(encoded));
    for v in crate::vectors::ENCRYPTION {
        for i in v.recipient_indices() {
            let encoded = v.bytes_at("header", crate::layout::PREFIX + i * 2104);
            assert_eq!(scalar_decode(&encoded), v.bytes(&format!("ct_{i}")));
        }
    }
    for byte in [0, 0xff, 0x55, 0xaa] {
        check(&[byte; ENCODED_SIZE]);
    }
    for at in [0, 3, 4, 63, 64, VECTOR_SIZE - 1] {
        let mut input = [0; ENCODED_SIZE];
        for vector in input.as_chunks_mut::<VECTOR_SIZE>().0 {
            vector[at] = 0xff;
        }
        check(&input);
    }
    for value in [52u32, 53, 3328, 3329, 3330, 3329 * 3329 - 1, 3329 * 3329] {
        let mut input = [0; ENCODED_SIZE];
        for vector in input.as_chunks_mut::<VECTOR_SIZE>().0 {
            vector[..4].copy_from_slice(&value.to_le_bytes());
        }
        check(&input);
    }
}

fn decode_inputs() -> impl ValueGenerator<
    Output = (
        Pattern,
        u8,
        u8,
        [(u16, u8); WIDTHS.len()],
        [u8; ENCODED_SIZE],
    ),
> {
    let edits = [const { (0u16..VECTOR_SIZE as u16, 1u8..=255) }; WIDTHS.len()];
    (
        produce::<Pattern>(),
        produce::<u8>(),
        produce::<u8>(),
        edits,
        produce::<[u8; ENCODED_SIZE]>(),
    )
}

#[test]
fn short_inputs_cover_kemeleon_patterns() {
    use crate::short_cases::short_cases;
    let cases = short_cases::<4, _>((produce::<Pattern>(), produce::<u8>(), produce::<u8>()));
    use Pattern::*;
    for p in [Sparse, LimbCarryRun, LimbBoundary, Raw] {
        assert!(cases.iter().any(|&(pat, ..)| pat == p), "missing {p:?}");
    }
}

#[test]
fn ciphertext_decoding_matches_scalar_reference() {
    let check = |encoded: &[u8; ENCODED_SIZE]| assert_eq!(decode(encoded), scalar_decode(encoded));
    bolero::check!()
        .with_iterations(64)
        .with_generator(decode_inputs())
        .for_each(|(pattern, a, b, edits, raw)| {
            let mut buf = [0u8; ENCODED_SIZE];
            match pattern {
                Pattern::Sparse => {
                    let (vectors, _) = buf.as_chunks_mut::<VECTOR_SIZE>();
                    for (vector, &(at, byte)) in vectors.iter_mut().zip(edits) {
                        vector[usize::from(at)] = byte;
                    }
                    check(&buf);
                }
                Pattern::LimbCarryRun => {
                    // Alternating 0xff/0x00/byte runs to trigger multi-limb carries across 64-bit limbs.
                    let fill = if a & 1 == 0 { 0xff } else { *a };
                    let start = (usize::from(*b) * 4) % VECTOR_SIZE;
                    let len = (usize::from(*a) % 64) + 1;
                    for vector in buf.as_chunks_mut::<VECTOR_SIZE>().0 {
                        for i in 0..len {
                            vector[(start + i) % VECTOR_SIZE] = fill;
                        }
                    }
                    check(&buf);
                }
                Pattern::LimbBoundary => {
                    // Stress 32-bit and 64-bit limb boundaries across the 392-byte vector.
                    let lane =
                        [0usize, 15, 16, 31, 32, 48, 64, 80, 95, 96, 97][usize::from(*a) % 11];
                    let word = u32::from_le_bytes([*b, !*b, 0xff, *a]);
                    for vector in buf.as_chunks_mut::<VECTOR_SIZE>().0 {
                        vector[lane * 4..lane * 4 + 4].copy_from_slice(&word.to_le_bytes());
                    }
                    check(&buf);
                }
                Pattern::Raw => check(raw),
            }
        });
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum DrawMode {
    LowZero,
    ForceMultiplierRetry,
    Patterned,
}

fn encode_inputs() -> impl ValueGenerator<Output = (DrawMode, u8, u8, u8, [u8; 32])> {
    (
        produce::<DrawMode>(),
        one_of((one_value_of([0u8, 0xff, 0x55, 0xaa]), produce::<u8>())),
        produce::<u8>(),
        produce::<u8>(),
        produce::<[u8; 32]>(),
    )
}

#[test]
fn short_inputs_cover_kemeleon_encoding() {
    use crate::short_cases::short_cases;
    let cases = short_cases::<4, _>((produce::<DrawMode>(), produce::<u8>(), produce::<u8>()));
    use DrawMode::*;
    for mode in [LowZero, ForceMultiplierRetry, Patterned] {
        assert!(cases.iter().any(|&(m, ..)| m == mode), "missing {mode:?}");
    }
}

#[test]
fn ciphertext_encoding_matches_scalar_and_round_trips() {
    // Overflow boundary multiplier just above floor((2^3136 - 1) / q^256): forces retry.
    const HIGH_M: [u8; MULTIPLIER_BYTES] = [0xff; MULTIPLIER_BYTES];

    bolero::check!()
        .with_iterations(64)
        .with_generator(encode_inputs())
        .cloned()
        .for_each(|(mode, fill, a, b, seed)| {
            // 1. Test `encode_digits` against independent scalar big-integer reference.
            let mut digits = [0u32; 128];
            for (i, d) in digits.iter_mut().enumerate() {
                let s0 = seed[i % seed.len()];
                let s1 = seed[(i + 7) % seed.len()];
                let lo = match mode {
                    DrawMode::LowZero => u32::from(s0) % Q,
                    DrawMode::ForceMultiplierRetry => Q - 1 - (u32::from(s0) % 4),
                    DrawMode::Patterned => (u32::from(s0) * 13 + u32::from(a)) % Q,
                };
                let hi = match mode {
                    DrawMode::LowZero => u32::from(s1) % Q,
                    DrawMode::ForceMultiplierRetry => Q - 1 - (u32::from(s1) % 4),
                    DrawMode::Patterned => (u32::from(s1) * 17 + u32::from(b)) % Q,
                };
                *d = lo + Q * hi;
            }
            // Build a deterministic draw stream for the multiplier: first attempt may
            // overflow (ForceMultiplierRetry), second attempt always succeeds with small m.
            let mut draws = Vec::with_capacity(2 * MULTIPLIER_BYTES);
            if mode == DrawMode::ForceMultiplierRetry {
                draws.extend_from_slice(&HIGH_M);
            }
            let mut second_m = [0u8; MULTIPLIER_BYTES];
            for (i, byte) in second_m.iter_mut().enumerate() {
                *byte = seed[(i + usize::from(a)) % seed.len()];
            }
            // Keep top byte <= 0x10 so second attempt is guaranteed < floor(2^3136 / q^256).
            second_m[MULTIPLIER_BYTES - 1] &= 0x0f;
            draws.extend_from_slice(&second_m);

            let mut idx1 = 0usize;
            let mut fast_out = [0u8; VECTOR_SIZE];
            encode_digits(&digits, &mut fast_out, &mut || {
                let v = draws[idx1 % draws.len()];
                idx1 += 1;
                Ok(v)
            })
            .unwrap();

            let mut idx2 = 0usize;
            let ref_out = scalar_encode_digits(&digits, &mut || {
                let v = draws[idx2 % draws.len()];
                idx2 += 1;
                Ok(v)
            })
            .unwrap();
            assert_eq!(fast_out, ref_out);
            assert_eq!(idx1, idx2);

            // 2. Test full `encode_with` -> `decode` round-trip over all 5 vectors (11-bit & 5-bit).
            let mut ct = [fill; CT_SIZE];
            for (i, byte) in ct.iter_mut().enumerate().step_by(19) {
                *byte ^= seed[i % seed.len()].wrapping_add(a);
            }
            let mut draw_i = 0usize;
            let encoded = encode_with(&ct, || {
                let v = if mode == DrawMode::LowZero {
                    // Use small values (< 104 for width 5, 0 for width 11, low multiplier)
                    // with occasional rejections at the start.
                    if draw_i == 0 {
                        127
                    } else {
                        seed[draw_i % seed.len()] & 0x0f
                    }
                } else {
                    // Cycling values masked below 0x0f on multiplier retries guarantee termination.
                    let raw = seed[draw_i % seed.len()].wrapping_add(b.wrapping_mul(draw_i as u8));
                    if draw_i > 2000 { raw & 0x07 } else { raw }
                };
                draw_i += 1;
                Ok(v)
            })
            .unwrap();
            assert_eq!(decode(&encoded), ct);
        });
}
