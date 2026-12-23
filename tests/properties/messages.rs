use super::*;

const FIXTURES: [(usize, usize); 10] = [
    (0, 0),
    (0, CHUNK + 1),
    (1, 0),
    (17, 65),
    (CHUNK - 1, 1),
    (CHUNK, 0),
    (CHUNK, 64),
    (CHUNK + 1, 17),
    (2 * CHUNK, 0),
    (2 * CHUNK + 17, 65),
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

type MessageInput = (usize, Change, u8, u8, u8, usize, usize);

fn message_inputs() -> impl ValueGenerator<Output = MessageInput> {
    // Select behavior before byte positions so short inputs reach every mode.
    (
        0..FIXTURES.len(),
        produce::<Change>(),
        produce::<u8>(),
        produce::<u8>(),
        1u8..=255,
        positions(),
        positions(),
    )
}

struct Damaged<'a> {
    base: &'a [u8],
    edits: [usize; 2],
    edit_len: usize,
    mask: u8,
    len: usize,
    pos: usize,
}

impl<'a> Damaged<'a> {
    fn new(base: &'a [u8], edits: &[usize], mask: u8, len: usize) -> Self {
        let mut arr = [0; 2];
        arr[..edits.len()].copy_from_slice(edits);
        Self {
            base,
            edits: arr,
            edit_len: edits.len(),
            mask,
            len,
            pos: 0,
        }
    }
}

impl Read for Damaged<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let avail = self.len.saturating_sub(self.pos);
        let n = buf.len().min(avail);
        if n == 0 {
            return Ok(0);
        }
        let start = self.pos;
        let end = start + n;
        let from_base = end.min(self.base.len()).saturating_sub(start);
        if from_base > 0 {
            buf[..from_base].copy_from_slice(&self.base[start..start + from_base]);
        }
        if from_base < n {
            buf[from_base..n].fill(self.mask);
        }
        for &at in &self.edits[..self.edit_len] {
            if at >= start && at < end {
                buf[at - start] ^= self.mask;
            }
        }
        self.pos = end;
        Ok(n)
    }
}

#[test]
fn short_inputs_cover_message_changes() {
    let cases = short_cases::<3, _>(message_inputs());
    for case in 0..FIXTURES.len() {
        assert!(
            cases.iter().any(|&(index, ..)| index == case),
            "missing fixture {case}"
        );
    }
    use Change::*;
    for change in [Intact, Flip, Truncate, Pair, FlipThenTruncate, Append] {
        assert!(
            cases.iter().any(|&(_, mode, ..)| mode == change),
            "short inputs missed {change:?}"
        );
    }
}

#[test]
fn damaged_messages_release_only_complete_verified_chunks() {
    let (keys, recipients) = keys();
    let sender = SecretKey::from_seed(&[2; 64]).unwrap();
    let senders = [sender.public_key()];
    let bytes = payload(17, 2 * CHUNK + 17);
    let fixtures = FIXTURES.map(|(len, padding)| {
        let body = &bytes[..len];
        let mut boundaries = vec![0, COMMITMENT, PREFIX, header_len(1), header_len(2)];
        for (i, chunk) in ciphertext_chunks(2, len).enumerate() {
            if i > 0 {
                boundaries.push(chunk.start - CHUNK_HEADER);
            }
            boundaries.extend([chunk.start, chunk.end]);
        }
        let body_finish = body_end(2, len);
        let pad_end = body_finish + padding;
        boundaries.extend((body_finish..pad_end).step_by(CHUNK));
        boundaries.push(pad_end);
        let end = pad_end + trailer_len(len);
        boundaries.push(end);
        boundaries.dedup();

        let mut frame = Vec::new();
        encrypt_with_padding(
            &sender,
            &recipients,
            2,
            |n| n + padding as u64,
            body,
            &mut frame,
        )
        .unwrap();
        assert_eq!(frame.len(), end);
        assert_eq!(
            authenticate(&keys, &senders, frame.as_slice())
                .unwrap()
                .payload_len,
            len as u64
        );
        (body, frame, boundaries)
    });

    // Edits are in distinct regions of the original frame. A short read or
    // the earliest altered region determines the last complete verified chunk.
    let check = |case: usize, edits: &[usize], mask: u8, received: usize| {
        let (body, frame, _) = &fixtures[case];
        let end = frame.len();
        let first = edits.iter().copied().fold(received, usize::min);
        let mut out = Vec::new();
        let auth = authenticate(&keys, &senders, Damaged::new(frame, edits, mask, received));
        let result = decrypt(
            &keys,
            &senders,
            Damaged::new(frame, edits, mask, received),
            &mut out,
        );
        if first >= end && received == end {
            let auth = auth.unwrap();
            assert_eq!(auth.payload_len, body.len() as u64);
            assert_eq!(auth.identities.sender, senders[0]);
            assert_eq!(auth.identities.recipient, recipients[0]);
            assert_eq!(result.unwrap(), auth.identities);
            assert!(out == *body);
        } else {
            assert!(matches!(auth, Err(Error::InvalidMessage)));
            assert!(matches!(result, Err(Error::InvalidMessage)));
            let expected = verified_prefix(body, 2, first);
            assert!(
                out == expected,
                "case {case}, edits {edits:?}, mask {mask}, received {received}"
            );
        }
    };

    for (case, (_, frame, boundaries)) in fixtures.iter().enumerate() {
        let end = frame.len();
        for region in boundaries.windows(2) {
            let boundary = |at| {
                check(case, &[], 1, at);
                check(case, &[at], 1, end);
            };
            boundary(region[0]);
            if region[1] - region[0] > 1 {
                boundary(region[1] - 1);
            }
        }
        check(case, &[], 1, end + 1);
    }
    let case = 9; // Two full chunks, a partial chunk, padding, and trailer.
    let end = fixtures[case].1.len();
    check(case, &[], 1, end);
    check(case, &[], 1, end + 1);
    check(case, &[COMMITMENT, PREFIX], 1, end);
    check(case, &[end - 1, header_len(2) + CHUNK], 1, end);
    check(case, &[body_end(2, 2 * CHUNK)], 1, end - 1);

    property!(message_inputs()).for_each(
        |(case, change, region, other, mask, first_pos, second_pos)| {
            let (_, frame, boundaries) = &fixtures[case];
            let end = frame.len();
            let regions = boundaries.len() - 1;
            let i = usize::from(region) % regions;
            let j = (i + 1 + usize::from(other) % (regions - 1)) % regions;
            let a = boundaries[i] + index(first_pos, boundaries[i + 1] - boundaries[i]);
            let b = boundaries[j] + index(second_pos, boundaries[j + 1] - boundaries[j]);
            match change {
                Change::Intact => check(case, &[], mask, end),
                Change::Flip => check(case, &[a], mask, end),
                Change::Truncate => check(case, &[], mask, a),
                Change::Pair => check(case, &[a, b], mask, end),
                Change::FlipThenTruncate => check(case, &[a.min(b)], mask, a.max(b)),
                Change::Append => check(case, &[], mask, end + 1),
            }
        },
    );
}
