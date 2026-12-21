use super::*;

#[test]
fn damaged_messages_release_only_complete_verified_segments() {
    let (keys, public) = keys();
    let body = payload(17, 2 * SEGMENT + 17);
    // Two slots, 28 nodes before the first leaf, one more before the third.
    let tree = 4725 + 2 * 2032;
    let first = tree + 28 * 128;
    let second = first + SEGMENT;
    let node = second + SEGMENT;
    let third = node + 128;
    let padding = third + 17;
    let end = padding + 65;
    let mut frame = Vec::new();
    encrypt_with_padding(
        &keys[0],
        &public,
        2,
        |_| end as u64,
        body.as_slice(),
        Cursor::new(&mut frame),
    )
    .unwrap();
    assert_eq!(frame.len(), end);
    assert_eq!(
        authenticate(&keys, &public, frame.as_slice())
            .unwrap()
            .payload_len,
        body.len() as u64
    );
    let mut plain = Vec::new();
    decrypt_frame(&keys, &public, frame.as_slice(), end as u64, &mut plain).unwrap();
    assert!(plain == body);

    // A zero mask cuts the input at this byte. At EOF a nonzero mask appends a byte.
    let check = |at: usize, mask: u8| {
        let mut bytes = frame.clone();
        if mask == 0 {
            bytes.truncate(at);
        } else if at == end {
            bytes.push(mask);
        } else {
            bytes[at] ^= mask;
        }
        let verified = if at < second {
            0
        } else if at < node {
            SEGMENT
        } else if at < padding {
            2 * SEGMENT
        } else {
            body.len()
        };
        let input = bytes.as_slice();
        let mut out = Vec::new();
        assert!(matches!(
            authenticate(&keys, &public, input),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            decrypt(&keys, &public, input, &mut out),
            Err(Error::InvalidMessage)
        ));
        assert!(out == body[..verified]);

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
        assert!(out == body[..expected]);
    };

    let boundaries = [
        0,
        4725,
        4725 + 2032,
        tree,
        first,
        second,
        node,
        third,
        padding,
        end,
    ];
    for region in boundaries.windows(2) {
        for at in [region[0], region[1] - 1] {
            check(at, 0);
            check(at, 1);
        }
    }
    check(end, 1);
    let inputs = (
        0..boundaries.len() - 1,
        produce::<usize>(),
        produce::<bool>(),
        1u8..=255,
    );
    property!(inputs).for_each(|(region, position, truncate, mask)| {
        let start = boundaries[region];
        let at = start + index(position, boundaries[region + 1] - start);
        check(at, if truncate { 0 } else { mask });
    });
}
