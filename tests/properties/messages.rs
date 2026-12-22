use super::*;

const FIXTURES: [(usize, usize); 11] = [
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
];

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum Change {
    Intact,
    Flip,
    Truncate,
    Pair,
    FlipThenTruncate,
    Append,
}

type MessageInput = (usize, Change, isize, u8, u8, u8, usize, usize);

fn message_inputs() -> impl ValueGenerator<Output = MessageInput> {
    // Select behavior before byte positions so short inputs reach every mode.
    (
        0..FIXTURES.len(),
        produce::<Change>(),
        one_value_of([0isize, 0, 0, -1, 1]),
        produce::<u8>(),
        produce::<u8>(),
        1u8..=255,
        positions(),
        positions(),
    )
}

#[test]
fn short_inputs_cover_message_changes_and_frame_lengths() {
    let cases = short_cases::<3, _>(message_inputs());
    for case in 0..FIXTURES.len() {
        assert!(
            cases.iter().any(|&(index, ..)| index == case),
            "missing fixture {case}"
        );
    }
    use Change::*;
    for change in [Intact, Flip, Truncate, Pair, FlipThenTruncate, Append] {
        for delta in [-1, 0, 1] {
            assert!(
                cases
                    .iter()
                    .any(|&(_, mode, frame, ..)| mode == change && frame == delta),
                "short inputs missed {change:?} with frame delta {delta}"
            );
        }
    }
}

#[test]
fn damaged_messages_release_only_complete_verified_segments() {
    let (keys, recipients) = keys();
    let sender = SecretKey::from_seed(&[2; 32]).unwrap();
    let senders = [sender.public_key()];
    let bytes = payload(17, 8 * SEGMENT + 17);
    let fixtures = FIXTURES.map(|(len, padding)| {
        let body = &bytes[..len];
        let mut boundaries = vec![0, COMMITMENT, PREFIX, header_len(1), header_len(2)];
        for leaf in ciphertext_leaves(2, len) {
            boundaries.extend([leaf.start, leaf.end]);
        }
        let padding_start = *boundaries.last().unwrap();
        let end = padding_start + padding;
        boundaries.extend((padding_start..end).step_by(SEGMENT));
        boundaries.push(end);
        boundaries.dedup();

        let mut frame = Vec::new();
        encrypt_with_padding(
            &sender,
            &recipients,
            2,
            |n| n + padding as u64,
            body,
            Cursor::new(&mut frame),
        )
        .unwrap();
        assert_eq!(frame.len(), end);
        assert_eq!(
            authenticate(&keys, &senders, frame.as_slice())
                .unwrap()
                .payload_len,
            len as u64
        );
        let mut plain = Vec::new();
        decrypt_frame(&keys, &senders, frame.as_slice(), end as u64, &mut plain).unwrap();
        assert!(plain == body);
        (body, frame, boundaries)
    });

    // Edits are in distinct regions of the original frame. A short read or
    // the earliest altered region determines the last complete verified leaf.
    let check = |case: usize, edits: &[usize], mask: u8, received: usize, declared: usize| {
        let (body, frame, _) = &fixtures[case];
        let end = frame.len();
        let mut changed;
        let input = if edits.is_empty() && received <= end {
            &frame[..received]
        } else {
            changed = frame.clone();
            for &at in edits {
                changed[at] ^= mask;
            }
            changed.resize(received, mask);
            changed.as_slice()
        };
        let first = edits.iter().copied().fold(received, usize::min);
        for framed in [false, true] {
            let mut out = Vec::new();
            let mut auth_input = input;
            let mut decrypt_input = input;
            let (auth, result) = if framed {
                (
                    authenticate_frame(&keys, &senders, &mut auth_input, declared as u64),
                    decrypt_frame(
                        &keys,
                        &senders,
                        &mut decrypt_input,
                        declared as u64,
                        &mut out,
                    ),
                )
            } else {
                (
                    authenticate(&keys, &senders, &mut auth_input),
                    decrypt(&keys, &senders, &mut decrypt_input, &mut out),
                )
            };
            // A correct frame declaration leaves an appended byte for the
            // next message. Whole-message readers must reject that byte.
            let exact = if framed {
                declared == end
            } else {
                received == end
            };
            if first >= end && exact {
                let auth = auth.unwrap();
                assert_eq!(auth.payload_len, body.len() as u64);
                assert_eq!(auth.identities.sender, senders[0]);
                assert_eq!(auth.identities.recipient, recipients[0]);
                assert_eq!(result.unwrap(), auth.identities);
                assert_eq!(auth_input, &input[end..]);
                assert_eq!(decrypt_input, &input[end..]);
                assert!(out == *body);
            } else {
                assert!(matches!(auth, Err(Error::InvalidMessage)));
                assert!(matches!(result, Err(Error::InvalidMessage)));
                // The declaration is checked before releasing any plaintext.
                let expected = if framed && !exact {
                    &[]
                } else {
                    verified_prefix(body, 2, first)
                };
                assert!(
                    out == expected,
                    "case {case}, edits {edits:?}, mask {mask}, received {received}, declared {declared}, framed {framed}"
                );
            }
        }
    };

    for (case, (_, frame, boundaries)) in fixtures.iter().enumerate() {
        let end = frame.len();
        for region in boundaries.windows(2) {
            let boundary = |at| {
                check(case, &[], 1, at, end);
                check(case, &[at], 1, end, end);
            };
            boundary(region[0]);
            if region[1] - region[0] > 1 {
                boundary(region[1] - 1);
            }
        }
        check(case, &[], 1, end + 1, end + 1);
    }
    let case = 9; // Two full leaves, a partial leaf, and padding.
    let end = fixtures[case].1.len();
    check(case, &[], 1, end, end);
    check(case, &[], 1, end + 1, end);
    check(case, &[], 1, end, end - 1);
    check(case, &[COMMITMENT, PREFIX], 1, end, end);
    check(case, &[end - 1, message_len(2, SEGMENT)], 1, end, end);
    check(case, &[message_len(2, 2 * SEGMENT)], 1, end - 1, end);

    property!(message_inputs()).for_each(
        |(case, change, delta, region, other, mask, first_pos, second_pos)| {
            let (_, frame, boundaries) = &fixtures[case];
            let end = frame.len();
            let declared = end.saturating_add_signed(delta);
            let regions = boundaries.len() - 1;
            let i = usize::from(region) % regions;
            let j = (i + 1 + usize::from(other) % (regions - 1)) % regions;
            let a = boundaries[i] + index(first_pos, boundaries[i + 1] - boundaries[i]);
            let b = boundaries[j] + index(second_pos, boundaries[j + 1] - boundaries[j]);
            match change {
                Change::Intact => check(case, &[], mask, end, declared),
                Change::Flip => check(case, &[a], mask, end, declared),
                Change::Truncate => check(case, &[], mask, a, declared),
                Change::Pair => check(case, &[a, b], mask, end, declared),
                Change::FlipThenTruncate => check(case, &[a.min(b)], mask, a.max(b), declared),
                Change::Append => check(case, &[], mask, end + 1, declared),
            }
        },
    );
}
