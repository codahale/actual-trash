use super::*;

#[test]
fn ciphertext_decoding_matches_scalar_reference() {
    // Divide the little-endian byte string by q once per coefficient. Pack the
    // rounded values one bit at a time, independently of the limb conversion.
    fn scalar(encoded: &[u8; ENCODED_SIZE]) -> [u8; CT_SIZE] {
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

    let check = |encoded: &[u8; ENCODED_SIZE]| assert_eq!(decode(encoded), scalar(encoded));
    for v in crate::vectors::ENCRYPTION {
        for i in v.recipient_indices() {
            let encoded = v.bytes_at("header", 4850 + i * 2104);
            assert_eq!(scalar(&encoded), v.bytes(&format!("ct_{i}")));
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
    // Fifteen bytes suffice to choose an independent position and nonzero
    // value in every vector, including the final five-bit vector.
    let edits = [const { (0..VECTOR_SIZE, 1u8..=255) }; WIDTHS.len()];
    bolero::check!()
        .with_iterations(64)
        .with_generator((edits, bolero::produce::<[u8; ENCODED_SIZE]>()))
        .for_each(|(edits, encoded)| {
            let mut sparse = [0; ENCODED_SIZE];
            let (vectors, _) = sparse.as_chunks_mut::<VECTOR_SIZE>();
            for (vector, &(at, byte)) in vectors.iter_mut().zip(edits) {
                vector[at] = byte;
            }
            check(&sparse);
            check(encoded);
        });
}
