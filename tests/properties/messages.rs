use super::*;

#[test]
fn damaged_messages_release_only_complete_verified_segments() {
    let (keys, public) = keys();
    let bytes = payload(17, 8 * SEGMENT + 17);
    let fixtures = [
        (0, 0),
        (0, SEGMENT + 1),
        (1, 0),
        (17, 65),
        (SEGMENT - 1, 1),
        (SEGMENT, 0),
        (SEGMENT, 64),
        (SEGMENT + 1, 17),
        (2 * SEGMENT, 0),
        (2 * SEGMENT + 17, 65),
        (8 * SEGMENT + 17, 1),
    ]
    .map(|(len, padding)| {
        let body = &bytes[..len];
        // Two recipient slots. Each leaf is preceded by any new internal
        // nodes on its path. Record the end of each original ciphertext leaf.
        let tree = 4725 + 2 * 2032;
        let mut boundaries = vec![0, 4725, 4725 + 2032, tree];
        let mut ends = Vec::new();
        for (i, leaf) in body.chunks(SEGMENT).enumerate() {
            let start = tree + 128 * tree_nodes(i + 1) + i * SEGMENT;
            boundaries.extend([start, start + leaf.len()]);
            ends.push(start + leaf.len());
        }
        let padding_start = ends.last().copied().unwrap_or(tree);
        let end = padding_start + padding;
        boundaries.extend((padding_start..end).step_by(SEGMENT));
        boundaries.push(end);
        boundaries.dedup();

        let mut frame = Vec::new();
        encrypt_with_padding(
            &keys[0],
            &public,
            2,
            |n| n + padding as u64,
            body,
            Cursor::new(&mut frame),
        )
        .unwrap();
        assert_eq!(frame.len(), end);
        assert_eq!(
            authenticate(&keys, &public, frame.as_slice())
                .unwrap()
                .payload_len,
            len as u64
        );
        let mut plain = Vec::new();
        decrypt_frame(&keys, &public, frame.as_slice(), end as u64, &mut plain).unwrap();
        assert!(plain == body);
        (body, frame, boundaries, ends)
    });

    // A zero mask cuts the input at this byte. At EOF a nonzero mask appends a byte.
    let check = |case: usize, at: usize, mask: u8| {
        let (body, frame, _, ends) = &fixtures[case];
        let end = frame.len();
        let mut changed;
        let input = if mask == 0 {
            &frame[..at]
        } else {
            changed = frame.clone();
            if at == end {
                changed.push(mask);
            } else {
                changed[at] ^= mask;
            }
            changed.as_slice()
        };
        let complete = ends.partition_point(|&pos| pos <= at);
        let verified = (complete * SEGMENT).min(body.len());
        let mut out = Vec::new();
        assert!(matches!(
            authenticate(&keys, &public, input),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            decrypt(&keys, &public, input, &mut out),
            Err(Error::InvalidMessage)
        ));
        assert!(
            out == body[..verified],
            "case {case}, byte {at}, mask {mask}"
        );

        // A transport truncation keeps the signed length. An overlong frame
        // has a mismatched declaration, rejected before any plaintext.
        let declared = end.max(input.len()) as u64;
        out.clear();
        assert!(matches!(
            authenticate_frame(&keys, &public, input, declared),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            decrypt_frame(&keys, &public, input, declared, &mut out),
            Err(Error::InvalidMessage)
        ));
        let expected = if at == end { 0 } else { verified };
        assert!(
            out == body[..expected],
            "case {case}, byte {at}, mask {mask}"
        );
    };

    for (case, (_, frame, boundaries, _)) in fixtures.iter().enumerate() {
        for region in boundaries.windows(2) {
            for mask in [0, 1] {
                check(case, region[0], mask);
                if region[1] - region[0] > 1 {
                    check(case, region[1] - 1, mask);
                }
            }
        }
        check(case, frame.len(), 1);
    }
    let inputs = (
        0..fixtures.len(),
        produce::<usize>(),
        produce::<usize>(),
        produce::<bool>(),
        1u8..=255,
    );
    property!(inputs).for_each(|(case, region, position, truncate, mask)| {
        let boundaries = &fixtures[case].2;
        let i = index(region, boundaries.len() - 1);
        let at = boundaries[i] + index(position, boundaries[i + 1] - boundaries[i]);
        check(case, at, if truncate { 0 } else { mask });
    });
}
