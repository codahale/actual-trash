use super::*;
use crate::{CHUNK_SIZE, chunks};
use bolero::{ValueGenerator, one_of, one_value_of, produce};

use crate::short_cases::short_cases;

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

const PROP_MAX_RECIPIENTS: usize = 1024;

fn signed_field_check() -> impl Fn(u32, u8, u64, usize, usize, bool) {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let senders = [sender.public_key()];
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let empty_h0 = chunks::empty_chunk_hash();
    let mut bogus_h0 = empty_h0;
    bogus_h0[0] ^= 1;

    move |len_0, is_final_byte, p_0, count, max_recipients, good_h0| {
        let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
        let h_0 = if good_h0 { empty_h0 } else { bogus_h0 };
        let mut fields = build_metadata_0(sender.as_ref().hash(), count, len_0, false, p_0, &h_0);
        fields[70] = is_final_byte;
        let frame = signed_frame(&sender, &keys, fields, &region, &[]);
        let mut input = Bounded {
            bytes: &frame,
            max_request: 64 * 1024,
            chunk: usize::MAX,
        };
        let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
        let result = read(&mut reader, &receivers, &senders, max_recipients);

        let valid_count = (1..=max_recipients).contains(&count);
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
        let options = crate::DecryptOptions::new()
            .with_max_recipients(max_recipients)
            .unwrap();
        let dec =
            crate::decrypt_with_options(&receivers, &senders, options, frame.as_slice(), &mut out);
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
        check(
            0,
            1,
            0u64.saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(0, 1, 0, 1, PROP_MAX_RECIPIENTS, false);
        check(
            c.saturating_add_signed(delta as i32),
            1,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(
            c.saturating_add_signed(delta as i32),
            0,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(
            c,
            0,
            0u64.saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(
            0,
            1,
            (MAX_MESSAGE_LEN - h1).saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(0, 2, 0, 1, PROP_MAX_RECIPIENTS, true);
        check(
            0,
            1,
            0,
            1usize.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
        );
        check(
            0,
            1,
            0,
            PROP_MAX_RECIPIENTS.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
        );
    }
    // Also exercise the exact u16::MAX protocol ceiling.
    check(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS, true);
    check(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS - 1, true);
}

fn field_inputs() -> impl ValueGenerator<Output = (u32, u8, u64, usize, usize, bool)> {
    let c = CHUNK_SIZE as u32;
    let lens = one_of((
        one_value_of([0, 1, c - 1, c, c + 1]),
        c - 4..=c + 4,
        0..=c + 4,
    ));
    let flags = one_value_of([0u8, 1, 2, 255]);
    let limits = one_value_of([1u16, 2, 16, PROP_MAX_RECIPIENTS as u16]);
    let counts = one_of((
        one_value_of([
            1u16,
            0,
            2,
            (PROP_MAX_RECIPIENTS - 1) as u16,
            PROP_MAX_RECIPIENTS as u16,
            (PROP_MAX_RECIPIENTS + 1) as u16,
        ]),
        1u16..=(PROP_MAX_RECIPIENTS as u16 + 1),
    ));
    (
        lens,
        flags,
        counts,
        limits,
        0u8..=3,
        one_value_of([0i8, -1, 1]),
        produce::<bool>(),
    )
        .map_gen(|(len_0, flag, count, limit, pad_mode, delta, good_h0)| {
            let count = usize::from(count);
            let limit = usize::from(limit);
            let h = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64;
            let max_pad = MAX_MESSAGE_LEN.saturating_sub(h + u64::from(len_0));
            let p_0 = match pad_mode {
                0 => 0,
                1 => max_pad,
                2 => 214,
                _ => u64::MAX,
            }
            .saturating_add_signed(i64::from(delta));
            (len_0, flag, p_0, count, limit, good_h0)
        })
}

#[test]
fn short_inputs_cover_signed_field_boundaries() {
    let cases = short_cases::<7, _>(field_inputs());
    let c = CHUNK_SIZE as u32;
    assert!(cases.iter().any(|&(l, f, p, n, m, g)| l == 0
        && f == 1
        && p == 0
        && n == 1
        && n <= m
        && g));
    for len in [0, c, c + 1] {
        assert!(cases.iter().any(|&(l, ..)| l == len), "missing len {len}");
    }
    for flag in [0u8, 1, 2] {
        assert!(
            cases.iter().any(|&(_, f, ..)| f == flag),
            "missing flag {flag}"
        );
    }
    for count in [0, 1, PROP_MAX_RECIPIENTS, PROP_MAX_RECIPIENTS + 1] {
        assert!(
            cases.iter().any(|&(_, _, _, n, ..)| n == count),
            "missing count {count}"
        );
    }
    assert!(cases.iter().any(|&(_, _, _, n, m, _)| n > m));
}

#[test]
fn signed_field_combinations() {
    let check = signed_field_check();
    bolero::check!()
        .with_iterations(64)
        .with_generator(field_inputs())
        .cloned()
        .for_each(|(len_0, flag, p_0, count, limit, good_h0)| {
            check(len_0, flag, p_0, count, limit, good_h0);
        });
}

#[derive(Clone, Copy, Debug, PartialEq, bolero::TypeGenerator)]
enum DiscoveryScenario {
    Normal,
    MultipleSenders,
    SkipDecoyWithWrongSender,
    TruncatedRegion,
    ExceedsMaxRecipients,
}

struct DiscoveryFixture {
    sender: SecretKey,
    decoy_sender: PublicKey,
    keys: MessageKeys,
    decoy_entry: [u8; RECIPIENT_ENTRY_SIZE],
    receivers: [[SecretKey; 2]; 2],
    first: PublicKey,
    entries: [u8; 2 * RECIPIENT_ENTRY_SIZE],
    plain: Vec<u8>,
    body: Vec<u8>,
    h_0: [u8; 64],
}

fn discovery_fixture() -> &'static DiscoveryFixture {
    static FIXTURE: std::sync::LazyLock<DiscoveryFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[7]; // [-, A, B, -]
        let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
        let decoy_sender = SecretKey::from_seed(&[9; 64]).unwrap().public_key();
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
        let receiver = |i| SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
        let receivers = [[receiver(1), receiver(2)], [receiver(2), receiver(1)]];
        let first = receivers[0][0].public_key();
        let entries =
            v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
        let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
        let mut body = plain.clone();
        Dem::new(&keys.stream).apply_chunk(0, &mut body);
        let h_0 = chunks::first_chunk_hash(&body);

        // Build an entry that unwraps to a different master secret Z' for receiver A
        // (valid rcm and wrap, but its manifest open fails, so discovery must skip it).
        let mut wrong_z = v.bytes::<64>("z");
        wrong_z[0] ^= 0x80;
        let decoy_entry = recipients::generate(Some(&first), &keys.cm, &wrong_z).unwrap();

        DiscoveryFixture {
            sender,
            decoy_sender,
            keys,
            decoy_entry,
            receivers,
            first,
            entries,
            plain,
            body,
            h_0,
        }
    });
    &FIXTURE
}

fn discovery_pools() -> &'static (rayon::ThreadPool, rayon::ThreadPool) {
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
    &POOLS
}

fn check_discovery(
    position: usize,
    chunk: usize,
    reverse: bool,
    parallel: bool,
    scenario: DiscoveryScenario,
) {
    let f = discovery_fixture();
    let count = if position < PROP_MAX_RECIPIENTS {
        position + 1
    } else {
        position
    };
    let max_recipients = if scenario == DiscoveryScenario::ExceedsMaxRecipients {
        position.min(PROP_MAX_RECIPIENTS)
    } else {
        PROP_MAX_RECIPIENTS
    };
    let mut region = vec![0; count * RECIPIENT_ENTRY_SIZE];
    if scenario == DiscoveryScenario::SkipDecoyWithWrongSender && position > 1 {
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.decoy_entry);
    }
    let tail = &mut region[(position - 1) * RECIPIENT_ENTRY_SIZE..];
    tail.copy_from_slice(&f.entries[..tail.len()]);
    let fields = build_metadata_0(
        f.sender.as_ref().hash(),
        count,
        f.body.len() as u32,
        true,
        0,
        &f.h_0,
    );
    let mut frame = signed_frame(&f.sender, &f.keys, fields, &region, &f.body);
    let senders: Vec<PublicKey> = match scenario {
        DiscoveryScenario::MultipleSenders => vec![
            f.decoy_sender.clone(),
            f.sender.public_key(),
            f.sender.public_key(),
        ],
        _ => vec![f.sender.public_key()],
    };
    if scenario == DiscoveryScenario::TruncatedRegion {
        // Truncate inside the region before the matching entry completes.
        let cut = PREFIX + (position - 1) * RECIPIENT_ENTRY_SIZE + (chunk % RECIPIENT_ENTRY_SIZE);
        frame.truncate(cut.min(frame.len() - 1));
    }
    let mut input = Bounded {
        bytes: &frame,
        max_request: 128 * RECIPIENT_ENTRY_SIZE,
        chunk,
    };
    let pool = if parallel {
        &discovery_pools().1
    } else {
        &discovery_pools().0
    };
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    let result = pool.install(|| {
        read(
            &mut reader,
            &f.receivers[usize::from(reverse)],
            &senders,
            max_recipients,
        )
    });
    if scenario == DiscoveryScenario::TruncatedRegion {
        assert!(matches!(result, Err(Error::InvalidMessage)));
        return;
    }
    if position > max_recipients {
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert_eq!(
            frame.len() - input.bytes.len(),
            PREFIX + max_recipients * RECIPIENT_ENTRY_SIZE
        );
        return;
    }
    if count > max_recipients {
        assert!(matches!(result, Err(Error::InvalidMessage)));
        return;
    }
    let opened = result.unwrap();
    assert_eq!(opened.identities.recipient, f.first);
    assert_eq!(opened.identities.sender, f.sender.public_key());
    assert_eq!(opened.retained, f.body[..opened.retained.len()]);
    assert_eq!(reader.inner().bytes, &f.body[opened.retained.len()..]);
    let retained = opened.retained.clone();
    let mut stream = reader.with_retained(retained);
    let mut out = Vec::new();
    chunks::verify_body(&opened, &mut stream, Some(&mut out)).unwrap();
    assert!(out == f.plain);
}

const DISCOVERY_POSITIONS: [u16; 16] = [
    1, 2, 8, 9, 10, 32, 33, 41, 42, 128, 129, 169, 170, 1023, 1024, 1025,
];

fn discovery_inputs() -> impl ValueGenerator<Output = (usize, usize, bool, bool, DiscoveryScenario)>
{
    let pos = one_of((
        one_value_of(DISCOVERY_POSITIONS),
        1u16..=(PROP_MAX_RECIPIENTS as u16 + 1),
    ));
    let chunk = one_of((
        one_value_of([
            1u32,
            RECIPIENT_ENTRY_SIZE as u32 - 1,
            RECIPIENT_ENTRY_SIZE as u32,
            RECIPIENT_ENTRY_SIZE as u32 + 1,
            (8 * RECIPIENT_ENTRY_SIZE) as u32,
            (128 * RECIPIENT_ENTRY_SIZE) as u32,
        ]),
        1u32..=(128 * RECIPIENT_ENTRY_SIZE) as u32,
    ));
    // Place booleans and scenario before the 4-byte chunk size so short inputs reach all modes.
    (
        produce::<DiscoveryScenario>(),
        produce::<bool>(),
        produce::<bool>(),
        pos,
        chunk,
    )
        .map_gen(|(scenario, reverse, parallel, pos, chunk)| {
            (
                usize::from(pos),
                chunk as usize,
                reverse,
                parallel,
                scenario,
            )
        })
}

#[test]
fn short_inputs_cover_discovery_options() {
    let cases = short_cases::<6, _>(discovery_inputs());
    use DiscoveryScenario::*;
    for scenario in [
        Normal,
        MultipleSenders,
        SkipDecoyWithWrongSender,
        TruncatedRegion,
        ExceedsMaxRecipients,
    ] {
        assert!(
            cases.iter().any(|&(.., s)| s == scenario),
            "missing scenario {scenario:?}"
        );
    }
    for reverse in [false, true] {
        assert!(cases.iter().any(|&(_, _, r, ..)| r == reverse));
    }
    for parallel in [false, true] {
        assert!(cases.iter().any(|&(_, _, _, p, _)| p == parallel));
    }
}

#[test]
fn discovery_wire_order_boundaries() {
    for position in DISCOVERY_POSITIONS {
        let pos = usize::from(position);
        check_discovery(pos, usize::MAX, true, true, DiscoveryScenario::Normal);
        check_discovery(
            pos,
            RECIPIENT_ENTRY_SIZE + 1,
            false,
            false,
            DiscoveryScenario::Normal,
        );
    }
    check_discovery(9, 1, true, false, DiscoveryScenario::Normal);
    check_discovery(
        41,
        RECIPIENT_ENTRY_SIZE - 1,
        true,
        true,
        DiscoveryScenario::MultipleSenders,
    );
    check_discovery(
        169,
        RECIPIENT_ENTRY_SIZE,
        false,
        true,
        DiscoveryScenario::SkipDecoyWithWrongSender,
    );
    check_discovery(
        10,
        RECIPIENT_ENTRY_SIZE - 1,
        false,
        true,
        DiscoveryScenario::TruncatedRegion,
    );
    check_discovery(
        10,
        RECIPIENT_ENTRY_SIZE,
        true,
        true,
        DiscoveryScenario::ExceedsMaxRecipients,
    );
}

#[test]
fn discovery_preserves_wire_order_and_body() {
    bolero::check!()
        .with_iterations(64)
        .with_generator(discovery_inputs())
        .cloned()
        .for_each(|(position, chunk, reverse, parallel, scenario)| {
            check_discovery(position, chunk, reverse, parallel, scenario);
        });
}
