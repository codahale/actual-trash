use super::*;
use crate::{CHUNK_SIZE, chunks};
use bolero::{ValueGenerator, one_of, one_value_of, produce};

#[path = "../../../tests/support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;

fn signed_frame(
    sender: &SecretKey,
    keys: &MessageKeys,
    fields: [u8; METADATA_SIZE],
    region: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let mut reg = region_hasher();
    reg.update(region);
    let d_0 = header_digest(&keys.cm, &reg.finalize(), &fields);
    let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
    [
        &keys.cm[..],
        &seal_manifest(keys, &fields, &sig),
        region,
        body,
    ]
    .concat()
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

fn signed_field_check() -> impl Fn(u32, u8, u64, usize, bool) {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let senders = [sender.public_key()];
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let empty_h0 = chunks::empty_chunk_hash();
    let mut bogus_h0 = empty_h0;
    bogus_h0[0] ^= 1;

    move |len_0, is_final_byte, p_0, count, good_h0| {
        let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
        let h_0 = if good_h0 { empty_h0 } else { bogus_h0 };
        let mut fields = build_metadata_0(sender.as_ref().hash(), count, len_0, false, p_0, &h_0);
        fields[70] = is_final_byte;
        let frame = signed_frame(&sender, &keys, fields, &region, &[]);
        let mut input = Bounded {
            bytes: &frame,
            max_request: MANIFEST_SIZE,
            chunk: usize::MAX,
        };
        let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
        let result = read(&mut reader, &receivers, &senders);

        let valid_count = (1..=MAX_RECIPIENTS).contains(&count);
        let h = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64;
        let valid = valid_count
            && match is_final_byte {
                1 => {
                    len_0 as usize <= CHUNK_SIZE
                        && p_0 <= MAX_MESSAGE_LEN - (h + u64::from(len_0))
                        && (len_0 != 0 || good_h0)
                }
                0 => len_0 as usize == CHUNK_SIZE && p_0 == 0,
                _ => false,
            };

        if valid {
            let opened = result.unwrap();
            assert_eq!(opened.identities.sender, senders[0]);
            assert_eq!(opened.identities.recipient, receivers[0].public_key());
            assert_eq!(opened.len_0, len_0);
            assert_eq!(opened.is_final_0, is_final_byte == 1);
            assert_eq!(opened.p_0, p_0);
            assert_eq!(opened.padded_recipient_count, count);
            assert!(opened.retained.is_empty());
            assert!(input.bytes.is_empty());
        } else {
            assert!(matches!(result, Err(Error::InvalidMessage)));
            assert_eq!(
                frame.len() - input.bytes.len(),
                PREFIX + RECIPIENT_ENTRY_SIZE
            );
        }

        let mut out = Vec::new();
        let dec = crate::decrypt(&receivers, &senders, frame.as_slice(), &mut out);
        if valid && is_final_byte == 1 && len_0 == 0 && p_0 == 0 {
            let matched = dec.unwrap();
            assert_eq!(matched.sender, senders[0]);
            assert_eq!(matched.recipient, receivers[0].public_key());
        } else {
            assert!(matches!(dec, Err(Error::InvalidMessage)));
        }
        assert!(out.is_empty());
    }
}

#[test]
fn signed_fields_are_checked_before_reading_the_body() {
    let check = signed_field_check();
    let c = CHUNK_SIZE as u32;
    let h1 = (PREFIX + RECIPIENT_ENTRY_SIZE) as u64;
    for delta in -2..=2i64 {
        check(0, 1, 0u64.saturating_add_signed(delta), 1, true);
        check(0, 1, 0, 1, false);
        check(c.saturating_add_signed(delta as i32), 1, 0, 1, true);
        check(c.saturating_add_signed(delta as i32), 0, 0, 1, true);
        check(c, 0, 0u64.saturating_add_signed(delta), 1, true);
        check(
            0,
            1,
            (MAX_MESSAGE_LEN - h1).saturating_add_signed(delta),
            1,
            true,
        );
        check(0, 2, 0, 1, true);
        check(0, 1, 0, 1usize.saturating_add_signed(delta as isize), true);
        check(
            0,
            1,
            0,
            MAX_RECIPIENTS.saturating_add_signed(delta as isize),
            true,
        );
    }
}

fn field_inputs() -> impl ValueGenerator<Output = (u32, u8, u64, usize, bool)> {
    let c = CHUNK_SIZE as u32;
    let lens = one_of((
        one_value_of([0, 1, c - 1, c, c + 1]),
        c - 4..=c + 4,
        0..=c + 4,
    ));
    let flags = one_value_of([0u8, 1, 2, 255]);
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
    (
        lens,
        flags,
        counts,
        0..=3,
        one_value_of([0i64, -1, 1]),
        produce::<bool>(),
    )
        .map_gen(|(len_0, flag, count, pad_mode, delta, good_h0)| {
            let h = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64;
            let max_pad = MAX_MESSAGE_LEN.saturating_sub(h + u64::from(len_0));
            let p_0 = match pad_mode {
                0 => 0,
                1 => max_pad,
                2 => 214,
                _ => u64::MAX,
            }
            .saturating_add_signed(delta);
            (len_0, flag, p_0, count, good_h0)
        })
}

#[test]
fn short_inputs_cover_signed_field_boundaries() {
    let cases = short_cases::<6, _>(field_inputs());
    let c = CHUNK_SIZE as u32;
    assert!(
        cases
            .iter()
            .any(|&(l, f, p, n, g)| l == 0 && f == 1 && p == 0 && n == 1 && g)
    );
    for len in [0, c, c + 1] {
        assert!(cases.iter().any(|&(l, ..)| l == len), "missing len {len}");
    }
    for flag in [0u8, 1, 2] {
        assert!(
            cases.iter().any(|&(_, f, ..)| f == flag),
            "missing flag {flag}"
        );
    }
    for count in [0, 1, MAX_RECIPIENTS, MAX_RECIPIENTS + 1] {
        assert!(
            cases.iter().any(|&(_, _, _, n, _)| n == count),
            "missing count {count}"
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
        .for_each(|(len_0, flag, p_0, count, good_h0)| check(len_0, flag, p_0, count, good_h0));
}

#[test]
fn discovery_preserves_wire_order_and_body() {
    let v = &ENCRYPTION[7]; // [-, A, B, -]
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let senders = [sender.public_key()];
    let receiver = |i| SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
    let receivers = [[receiver(1), receiver(2)], [receiver(2), receiver(1)]];
    let first = receivers[0][0].public_key();
    let entries =
        v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
    let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
    let mut body = plain.clone();
    Dem::new(&keys.stream).apply_chunk(0, &mut body);
    let h_0 = chunks::first_chunk_hash(&body);

    static POOLS: std::sync::LazyLock<(rayon::ThreadPool, rayon::ThreadPool)> =
        std::sync::LazyLock::new(|| {
            let make = |n| {
                rayon::ThreadPoolBuilder::new()
                    .num_threads(n)
                    .build()
                    .unwrap()
            };
            (make(1), make(4))
        });

    let check = |position: usize, chunk: usize, reverse: bool, parallel: bool| {
        let count = if position < MAX_RECIPIENTS {
            position + 1
        } else {
            position
        };
        let mut region = vec![0; count * RECIPIENT_ENTRY_SIZE];
        let tail = &mut region[(position - 1) * RECIPIENT_ENTRY_SIZE..];
        tail.copy_from_slice(&entries[..tail.len()]);
        let fields = build_metadata_0(
            sender.as_ref().hash(),
            count,
            body.len() as u32,
            true,
            0,
            &h_0,
        );
        let frame = signed_frame(&sender, &keys, fields, &region, &body);
        let mut input = Bounded {
            bytes: &frame,
            max_request: 128 * RECIPIENT_ENTRY_SIZE,
            chunk,
        };
        let pool = if parallel { &POOLS.1 } else { &POOLS.0 };
        let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
        let result = pool.install(|| read(&mut reader, &receivers[usize::from(reverse)], &senders));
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
        assert_eq!(reader.inner().bytes, &body[opened.retained.len()..]);
        let retained = opened.retained.clone();
        let mut stream = reader.with_retained(retained);
        let mut out = Vec::new();
        chunks::verify_body(&opened, &mut stream, Some(&mut out)).unwrap();
        assert!(out == plain);
    };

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
