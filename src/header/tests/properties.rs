use super::*;
use crate::{CHUNK_SIZE, chunks, hypertree::WOTS_N};
use bolero::{ValueGenerator, one_of, one_value_of, produce};

use crate::short_cases::short_cases;

fn signed_frame(
    sender: &SecretKey,
    keys: &MessageKeys,
    fields: [u8; METADATA_SIZE],
    region: &[u8],
    body: &[u8],
    sign_real: bool,
) -> Vec<u8> {
    let sig = if sign_real {
        sender
            .sign_bytes(&header_sign_message(&keys.cm, &fields), HEADER_SIG_CTX)
            .unwrap()
    } else {
        Box::new(Zeroizing::new([0u8; SLH_SIGNATURE_SIZE]))
    };
    [
        &keys.cm[..],
        &*seal_manifest(keys, &fields, &sig),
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

fn signed_field_check() -> impl Fn(u32, u8, u64, usize, usize, bool, bool) {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_slh_seed(&v.bytes("sender_slh_seed"));
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.identity());
    let receiver = v.recipient_secret(0);
    let expected_rec = receiver.receiver_entries().unwrap()[0].1.clone();
    let receivers = [receiver];
    let senders = [sender.identity()];
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let empty_h0 = chunks::empty_chunk_hash();
    let mut bogus_h0 = empty_h0;
    bogus_h0[0] ^= 1;

    move |len_0, is_final_byte, p_0, count, max_recipients, good_h0, zero_ht| {
        let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
        let mut reg = region_hasher();
        reg.update(&region);
        let h_r = reg.finalize();
        let h_0 = if good_h0 { empty_h0 } else { bogus_h0 };
        let ht = if zero_ht {
            [0u8; WOTS_N]
        } else {
            [1u8; WOTS_N]
        };
        let mut fields = ManifestMetadata {
            vk_s: sender.identity(),
            padded_recipient_count: count,
            h_r,
            chunk0: Chunk0Summary {
                len: len_0,
                is_final: false,
                pad: p_0,
                h_0,
                ht_root: ht,
                trailer_pk: ht,
            },
        }
        .encode();
        fields[70] = is_final_byte;

        let valid_count = (1..=max_recipients).contains(&count);
        let h = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64;
        let valid = valid_count
            && match is_final_byte {
                1 => {
                    len_0 as usize <= CHUNK_SIZE
                        && zero_ht
                        && p_0 <= MAX_MESSAGE_LEN - (h + u64::from(len_0))
                        && (len_0 != 0 || good_h0)
                }
                0 => len_0 as usize == CHUNK_SIZE && p_0 == 0,
                _ => false,
            };

        // Metadata bounds reject before verifying σ_0; only sign valid combinations
        // so fuzzing throughput is not bottlenecked by SLH-DSA signing on invalid headers.
        let frame = signed_frame(&sender, &keys, fields, &region, &[], valid);
        let mut input = Bounded {
            bytes: &frame,
            max_request: 64 * 1024,
            chunk: usize::MAX,
        };
        let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
        let result = read(&mut reader, &receivers, &senders, max_recipients);

        if valid {
            let opened = result.unwrap();
            assert_eq!(opened.identities.sender, senders[0]);
            assert_eq!(opened.identities.recipient, expected_rec);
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
            assert_eq!(matched.recipient, expected_rec);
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
            true,
        );
        check(0, 1, 0, 1, PROP_MAX_RECIPIENTS, false, true);
        check(0, 1, 0, 1, PROP_MAX_RECIPIENTS, true, false);
        check(
            c.saturating_add_signed(delta as i32),
            1,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check(
            c.saturating_add_signed(delta as i32),
            0,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
            false,
        );
        check(
            c,
            0,
            0u64.saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
            false,
        );
        check(
            0,
            1,
            (MAX_MESSAGE_LEN - h1).saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check(0, 2, 0, 1, PROP_MAX_RECIPIENTS, true, true);
        check(
            0,
            1,
            0,
            1usize.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check(
            0,
            1,
            0,
            PROP_MAX_RECIPIENTS.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
    }
    check(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS, true, true);
    check(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS - 1, true, true);
}

fn field_inputs() -> impl ValueGenerator<Output = (u32, u8, u64, usize, usize, bool, bool)> {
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
        produce::<bool>(),
    )
        .map_gen(
            |(len_0, flag, count, limit, pad_mode, delta, good_h0, zero_ht)| {
                let count = usize::from(count);
                let limit = usize::from(limit);
                let h = (PREFIX + count * RECIPIENT_ENTRY_SIZE) as u64;
                let max_pad = MAX_MESSAGE_LEN.saturating_sub(h + u64::from(len_0));
                let p_0 = match pad_mode {
                    0 => 0,
                    1 => max_pad,
                    2 => 521,
                    _ => u64::MAX,
                }
                .saturating_add_signed(i64::from(delta));
                (len_0, flag, p_0, count, limit, good_h0, zero_ht)
            },
        )
}

#[test]
fn short_inputs_cover_signed_field_boundaries() {
    let cases = short_cases::<8, _>(field_inputs());
    let c = CHUNK_SIZE as u32;
    assert!(cases.iter().any(|&(l, f, p, n, m, g, z)| l == 0
        && f == 1
        && p == 0
        && n == 1
        && n <= m
        && g
        && z));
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
    assert!(cases.iter().any(|&(_, _, _, n, m, ..)| n > m));
}

#[test]
fn signed_field_combinations() {
    let check = signed_field_check();
    bolero::check!()
        .with_iterations(64)
        .with_generator(field_inputs())
        .cloned()
        .for_each(|(len_0, flag, p_0, count, limit, good_h0, zero_ht)| {
            check(len_0, flag, p_0, count, limit, good_h0, zero_ht);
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
    decoy_sender: Identity,
    keys: MessageKeys,
    decoy_entry: [u8; RECIPIENT_ENTRY_SIZE],
    receivers: [[SecretKey; 2]; 2],
    first: Recipient,
    entries: [u8; 2 * RECIPIENT_ENTRY_SIZE],
    plain: Vec<u8>,
    body: Vec<u8>,
    h_0: [u8; 64],
}

fn discovery_fixture() -> &'static DiscoveryFixture {
    static FIXTURE: std::sync::LazyLock<DiscoveryFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[7]; // [-, A, B, -]
        let sender = SecretKey::from_slh_seed(&v.bytes("sender_slh_seed"));
        let decoy_sender = SecretKey::from_slh_seed(&[9; 96]).identity();
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.identity());
        let r1 = v.recipient_secret(1);
        let r2 = v.recipient_secret(2);
        let first = r1.receiver_entries().unwrap()[0].1.clone();
        let receivers = [[r1, r2], [v.recipient_secret(2), v.recipient_secret(1)]];
        let entries =
            v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
        let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
        let mut body = plain.clone();
        Dem::new(&keys.stream).apply_chunk(0, &mut body);
        let h_0 = chunks::first_chunk_hash(&body);

        let mut wrong_z = v.bytes::<64>("z");
        wrong_z[0] ^= 0x80;
        let decoy_entry = recipients::generate_real(&first, &keys.cm, &wrong_z).unwrap();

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
    let mut reg = region_hasher();
    reg.update(&region);
    let zero = [0u8; WOTS_N];
    let fields = ManifestMetadata {
        vk_s: f.sender.identity(),
        padded_recipient_count: count,
        h_r: reg.finalize(),
        chunk0: Chunk0Summary {
            len: f.body.len() as u32,
            is_final: true,
            pad: 0,
            h_0: f.h_0,
            ht_root: zero,
            trailer_pk: zero,
        },
    }
    .encode();
    let will_verify = scenario != DiscoveryScenario::TruncatedRegion
        && position <= max_recipients
        && count <= max_recipients;
    let mut frame = signed_frame(&f.sender, &f.keys, fields, &region, &f.body, will_verify);
    let senders: Vec<Identity> = match scenario {
        DiscoveryScenario::MultipleSenders => {
            vec![f.decoy_sender, f.sender.identity(), f.sender.identity()]
        }
        _ => vec![f.sender.identity()],
    };
    if scenario == DiscoveryScenario::TruncatedRegion {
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
    assert_eq!(opened.identities.sender, f.sender.identity());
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
