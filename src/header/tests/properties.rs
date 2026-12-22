use super::*;
use crate::{MAX_PAYLOAD_LEN, SEGMENT_SIZE};
use bolero::{ValueGenerator, one_of, one_value_of, produce};

#[path = "../../../tests/support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;

// Sign the supplied fields verbatim. The actual region and tree can be
// small even when a field describes a message at the protocol limit.
fn signed_frame(
    sender: &SecretKey,
    keys: &MessageKeys,
    fields: [u8; METADATA],
    region: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let root = if body.is_empty() {
        tree::empty()
    } else {
        tree::node_hash(body.first_chunk().unwrap())
    };
    let d = digest(&keys.cm, &Sha512::digest(region), &fields, &root);
    let sig = sender.sign_bytes(&d, CONTEXT).unwrap();
    [&keys.cm[..], &manifest(keys, &fields, &sig), region, body].concat()
}

struct Bounded<'a> {
    bytes: &'a [u8],
    max_request: usize,
    chunk: usize,
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        assert!(buf.len() <= self.max_request);
        let n = self.chunk.min(buf.len());
        self.bytes.read(&mut buf[..n])
    }
}

// Count occupied nodes level by level, independently of the layout code.
fn minimum_size(length: u64, count: usize) -> u64 {
    let mut nodes = length.div_ceil(SEGMENT_SIZE as u64);
    let mut minimum = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64 + length;
    for _ in 0..28 {
        nodes = nodes.div_ceil(2);
        minimum += nodes * NODE_SIZE as u64;
    }
    minimum
}

fn signed_field_check() -> impl Fn(u64, u64, usize) {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let senders = [sender.public_key()];
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    // An encrypted root with a zero right child is well formed even for
    // one leaf. Stop before its first child instead of constructing the tree.
    let mut root = [0; NODE_SIZE];
    Dem::new(&keys.stream).node(0, &mut root);
    move |total, length, count: usize| {
        let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
        let body = if length == 0 { &[][..] } else { &root[..] };
        let fields = metadata(total, length, count);
        let frame = signed_frame(&sender, &keys, fields, &region, body);
        let mut input = Bounded {
            bytes: &frame,
            max_request: MANIFEST,
            chunk: usize::MAX,
        };
        // Observe where the opening stops before the public API drains a rejection.
        let result = read_inner(
            |buf, min| read_at_least(&mut input, buf, min),
            &receivers,
            &senders,
        );
        let minimum = minimum_size(length, count);
        let valid = (1..=MAX_RECIPIENTS).contains(&count)
            && length <= MAX_PAYLOAD_LEN
            && (minimum..=MAX_MESSAGE).contains(&total);
        if valid {
            let opened = result.unwrap();
            assert_eq!(opened.identities.sender, senders[0]);
            assert_eq!(opened.identities.recipient, receivers[0].public_key());
            assert_eq!(opened.total, total);
            assert_eq!(opened.tree.body.plaintext_len(), length);
            assert_eq!(opened.padded_recipient_count, count);
            assert_eq!(opened.padding, total - minimum);
            assert_eq!(opened.retained, body);
            assert!(opened.retained.capacity() <= NODE_SIZE);
            assert!(input.bytes.is_empty());
        } else {
            assert!(matches!(result, Err(Error::InvalidMessage)));
            assert_eq!(
                frame.len() - input.bytes.len(),
                PREFIX + RECIPIENT_ENTRY_SIZE
            );
        }
        let input = Bounded {
            bytes: &frame,
            // At most eight leaves, a root path and one extra node per leaf.
            max_request: 8 * SEGMENT_SIZE + (28 + 8) * NODE_SIZE,
            chunk: usize::MAX,
        };
        let mut out = Vec::new();
        let result = crate::decrypt(&receivers, &senders, input, &mut out);
        if valid && length == 0 && total == minimum {
            let matched = result.unwrap();
            assert_eq!(matched.sender, senders[0]);
            assert_eq!(matched.recipient, receivers[0].public_key());
        } else {
            assert!(matches!(result, Err(Error::InvalidMessage)));
        }
        assert!(out.is_empty());
    }
}

#[test]
fn signed_fields_are_checked_before_reading_the_body() {
    let check = signed_field_check();
    let header = (PREFIX + RECIPIENT_ENTRY_SIZE) as u64;
    for delta in -4..=4 {
        check(header.saturating_add_signed(delta), 0, 1);
        check((header + 28 * 128 + 1).saturating_add_signed(delta), 1, 1);
        check(MAX_MESSAGE.saturating_add_signed(delta), 0, 1);
        check(MAX_MESSAGE, MAX_PAYLOAD_LEN.saturating_add_signed(delta), 1);
        check(header + 28 * 128 + 7, 7u64.saturating_add_signed(delta), 1);

        let delta = delta as isize;
        check(MAX_MESSAGE, 0, 1usize.saturating_add_signed(delta));
        check(MAX_MESSAGE, 0, MAX_RECIPIENTS.saturating_add_signed(delta));
        check(
            header + RECIPIENT_ENTRY_SIZE as u64,
            0,
            2usize.saturating_add_signed(delta),
        );
    }
}

fn field_inputs() -> impl ValueGenerator<Output = (u64, u64, usize)> {
    let segment = SEGMENT_SIZE as u64;
    let lengths = one_of((
        one_value_of([0, 1, segment - 1, segment, segment + 1, MAX_PAYLOAD_LEN]),
        MAX_PAYLOAD_LEN - 4..=MAX_PAYLOAD_LEN + 4,
        0..=MAX_PAYLOAD_LEN,
    ));
    let counts = one_of((
        one_value_of([
            1,
            0,
            2,
            MAX_RECIPIENTS - 1,
            MAX_RECIPIENTS,
            MAX_RECIPIENTS + 1,
        ]),
        1..=MAX_RECIPIENTS,
    ));
    // Generate totals relative to the other fields so a small change can
    // switch between a valid opening, a short frame and surplus padding.
    (lengths, counts, 0..=4, one_value_of([0i64, -1, 1, -4, 4])).map_gen(
        |(length, count, base, delta)| {
            let total = match base {
                0 | 1 => minimum_size(length, count),
                2 => MAX_MESSAGE,
                3 => minimum_size(0, count),
                _ => u64::MAX,
            };
            (total.saturating_add_signed(delta), length, count)
        },
    )
}

#[test]
fn short_inputs_cover_signed_field_boundaries() {
    let cases = short_cases::<6, _>(field_inputs());
    assert!(cases.contains(&(minimum_size(0, 1), 0, 1)));
    for length in [SEGMENT_SIZE as u64, MAX_PAYLOAD_LEN, MAX_PAYLOAD_LEN + 1] {
        assert!(
            cases.iter().any(|&(_, len, _)| len == length),
            "missing length {length}"
        );
    }
    for count in [0, 1, MAX_RECIPIENTS, MAX_RECIPIENTS + 1] {
        assert!(
            cases.iter().any(|&(_, _, n)| n == count),
            "missing count {count}"
        );
    }
    for delta in [-1, 0, 1] {
        assert!(
            cases.iter().any(|&(total, length, count)| {
                length <= MAX_PAYLOAD_LEN
                    && (1..=MAX_RECIPIENTS).contains(&count)
                    && total == minimum_size(length, count).saturating_add_signed(delta)
            }),
            "missing minimum size delta {delta}"
        );
    }
}

#[test]
fn signed_field_combinations() {
    let check = signed_field_check();
    bolero::check!()
        .with_iterations(64)
        .with_generator(field_inputs())
        .cloned()
        .for_each(|(total, length, count)| check(total, length, count));
}

#[test]
fn discovery_preserves_wire_order_and_the_entire_tree() {
    let v = &ENCRYPTION[8];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let senders = [sender.public_key()];
    let receiver = |i| SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
    let receivers = [[receiver(1), receiver(2)], [receiver(2), receiver(1)]];
    let first = receivers[0][0].public_key();
    let entries =
        v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
    let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
    let mut body = Vec::new();
    tree::write(
        plain.as_slice(),
        &mut Cursor::new(&mut body),
        Dem::new(&keys.stream),
    )
    .unwrap();
    let check = |position: usize, chunk: usize, reverse: bool, parallel: bool| {
        // One-based position of A. Put B immediately after A whenever it fits.
        let count = if position < MAX_RECIPIENTS {
            position + 1
        } else {
            position
        };
        let mut region = vec![0; count * RECIPIENT_ENTRY_SIZE];
        let tail = &mut region[(position - 1) * RECIPIENT_ENTRY_SIZE..];
        tail.copy_from_slice(&entries[..tail.len()]);
        let total = PREFIX + region.len() + body.len();
        let fields = metadata(total as u64, plain.len() as u64, count);
        let frame = signed_frame(&sender, &keys, fields, &region, &body);
        let mut input = Bounded {
            bytes: &frame,
            max_request: 128 * RECIPIENT_ENTRY_SIZE,
            chunk,
        };
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(if parallel { 4 } else { 1 })
            .build()
            .unwrap();
        let result = pool.install(|| {
            read_inner(
                |buf, min| read_at_least(&mut input, buf, min),
                &receivers[usize::from(reverse)],
                &senders,
            )
        });
        if position > MAX_RECIPIENTS {
            assert!(matches!(result, Err(Error::InvalidMessage)));
            assert_eq!(
                frame.len() - input.bytes.len(),
                PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE
            );
            return;
        }
        let opened = result.unwrap();
        assert_eq!(opened.identities.recipient, first);
        assert_eq!(opened.identities.sender, senders[0]);
        assert_eq!(opened.retained, body[..opened.retained.len()]);
        assert_eq!(input.bytes, &body[opened.retained.len()..]);
        let mut stream = opened.retained.as_slice().chain(input);
        let mut out = Vec::new();
        opened.tree.verify(&mut stream, Some(&mut out)).unwrap();
        assert!(out == plain);
    };
    // Full reads end after 1, 1+8, 1+8+32, ... entries. Also straddle the
    // individual batch widths and the hard limit with fragmented reads.
    let positions = [
        1, 2, 8, 9, 10, 32, 33, 41, 42, 128, 129, 169, 170, 1023, 1024, 1025,
    ];
    for position in positions {
        check(position, usize::MAX, true, true);
        check(position, RECIPIENT_ENTRY_SIZE + 1, false, false);
    }
    check(9, 1, true, false);
    check(41, RECIPIENT_ENTRY_SIZE - 1, true, true);
    check(169, RECIPIENT_ENTRY_SIZE, false, true);
    let inputs = (
        one_value_of(positions),
        1..=128 * RECIPIENT_ENTRY_SIZE,
        produce::<bool>(),
        produce::<bool>(),
    );
    bolero::check!()
        .with_iterations(64)
        .with_generator(inputs)
        .cloned()
        .for_each(|(position, chunk, reverse, parallel)| check(position, chunk, reverse, parallel));
}
