use super::*;
use crate::{CHUNK_SIZE, boxed, chunks, hypertree::WOTS_N};
use proptest::prelude::*;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

struct ManifestCache<K>(Mutex<HashMap<K, Arc<[u8]>>>);

impl<K: Eq + Hash> ManifestCache<K> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    fn sealed(
        &self,
        key: K,
        sender: &SigningKey256s,
        keys: &MessageKeys,
        fields: &[u8; METADATA_SIZE],
        sign_real: bool,
    ) -> Arc<[u8]> {
        if !sign_real {
            let zero = boxed::zeroed();
            return Arc::from(&seal_manifest(keys, fields, &zero)[..]);
        }
        if let Some(cached) = self.0.lock().unwrap().get(&key).cloned() {
            return cached;
        }
        let sig = sign_bytes(
            sender,
            &header_sign_message(&keys.cm, fields),
            HEADER_SIG_CTX,
        )
        .unwrap();
        let sealed: Arc<[u8]> = Arc::from(&seal_manifest(keys, fields, &sig)[..]);
        self.0
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| Arc::clone(&sealed))
            .clone()
    }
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

struct SignedFieldFixture {
    sender: SigningKey256s,
    keys: MessageKeys,
    receiver_vk: VerifyingKey256s,
    receiver_dk: DecapsulationKey1024,
    senders: [VerifyingKey256s; 1],
    expected_rec: (VerifyingKey256s, EncapsulationKey1024),
    entry: [u8; RECIPIENT_ENTRY_SIZE],
    empty_h0: [u8; 64],
    bogus_h0: [u8; 64],
    signed_manifests: ManifestCache<[u8; METADATA_SIZE]>,
}

fn signed_field_fixture() -> &'static SignedFieldFixture {
    static FIXTURE: std::sync::LazyLock<SignedFieldFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[0];
        let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
        let (receiver_vk, receiver_dk) = v.recipient_secret(0);
        let expected_rec = (receiver_vk.clone(), receiver_dk.encapsulation_key().clone());
        let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
        let empty_h0 = chunks::empty_chunk_hash();
        let mut bogus_h0 = empty_h0;
        bogus_h0[0] ^= 1;
        SignedFieldFixture {
            senders: [sender.verifying_key().clone()],
            sender,
            keys,
            receiver_vk,
            receiver_dk,
            expected_rec,
            entry,
            empty_h0,
            bogus_h0,
            signed_manifests: ManifestCache::new(),
        }
    });
    &FIXTURE
}

fn check_signed_fields(
    len_0: u32,
    is_final_byte: u8,
    p_0: u64,
    count: usize,
    max_recipients: usize,
    good_h0: bool,
    zero_ht: bool,
) {
    let f = signed_field_fixture();
    let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
    region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.entry);
    let mut reg = region_hasher();
    reg.update(&region);
    let h_r = reg.finalize();
    let h_0 = if good_h0 { f.empty_h0 } else { f.bogus_h0 };
    let ht = if zero_ht {
        [0u8; WOTS_N]
    } else {
        [1u8; WOTS_N]
    };
    let mut fields = ManifestMetadata {
        vk_s: f.sender.verifying_key().clone(),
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
    // and reuse cached signatures across identical manifests.
    let sealed = f
        .signed_manifests
        .sealed(fields, &f.sender, &f.keys, &fields, valid);
    let frame = [&f.keys.cm[..], &sealed[..], &region[..]].concat();
    let mut input = Bounded {
        bytes: &frame,
        max_request: 64 * 1024,
        chunk: usize::MAX,
    };
    let receivers = [(&f.receiver_vk, &f.receiver_dk)];
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    let result = read(&mut reader, &receivers, &f.senders, max_recipients);

    if valid {
        let opened = result.unwrap();
        assert_eq!(opened.identities.sender, f.senders[0]);
        assert_eq!(opened.identities.recipient, f.expected_rec);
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
        crate::decrypt_with_options(&receivers, &f.senders, options, frame.as_slice(), &mut out);
    if valid && is_final_byte == 1 && len_0 == 0 && p_0 == 0 {
        let matched = dec.unwrap();
        assert_eq!(matched.sender, f.senders[0]);
        assert_eq!(matched.recipient, f.expected_rec);
    } else {
        assert!(matches!(dec, Err(Error::InvalidMessage)));
    }
    assert!(out.is_empty());
}

#[test]
fn signed_fields_are_checked_before_reading_the_body() {
    let c = CHUNK_SIZE as u32;
    let h1 = (PREFIX + RECIPIENT_ENTRY_SIZE) as u64;
    check_signed_fields(0, 1, 0, 1, PROP_MAX_RECIPIENTS, false, true);
    check_signed_fields(0, 1, 0, 1, PROP_MAX_RECIPIENTS, true, false);
    check_signed_fields(0, 2, 0, 1, PROP_MAX_RECIPIENTS, true, true);
    for delta in -1..=1i64 {
        check_signed_fields(
            0,
            1,
            0u64.saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check_signed_fields(
            c.saturating_add_signed(delta as i32),
            1,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check_signed_fields(
            c.saturating_add_signed(delta as i32),
            0,
            0,
            1,
            PROP_MAX_RECIPIENTS,
            true,
            false,
        );
        check_signed_fields(
            c,
            0,
            0u64.saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
            false,
        );
        check_signed_fields(
            0,
            1,
            (MAX_MESSAGE_LEN - h1).saturating_add_signed(delta),
            1,
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check_signed_fields(
            0,
            1,
            0,
            1usize.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
        check_signed_fields(
            0,
            1,
            0,
            PROP_MAX_RECIPIENTS.saturating_add_signed(delta as isize),
            PROP_MAX_RECIPIENTS,
            true,
            true,
        );
    }
    check_signed_fields(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS, true, true);
    check_signed_fields(0, 1, 0, MAX_RECIPIENTS, MAX_RECIPIENTS - 1, true, true);
}

fn field_inputs() -> impl Strategy<Value = (u32, u8, u64, usize, usize, bool, bool)> {
    const C: u32 = CHUNK_SIZE as u32;
    let lens = prop_oneof![
        prop::sample::select(&[0u32, 1, C - 1, C, C + 1][..]),
        (C - 4)..=(C + 4),
        0..=(C + 4),
    ];
    let flags = prop::sample::select(&[0u8, 1, 2, 255][..]);
    let limits = prop::sample::select(&[1usize, 2, 16, PROP_MAX_RECIPIENTS][..]);
    let counts = prop_oneof![
        prop::sample::select(
            &[
                1usize,
                0,
                2,
                PROP_MAX_RECIPIENTS - 1,
                PROP_MAX_RECIPIENTS,
                PROP_MAX_RECIPIENTS + 1,
            ][..],
        ),
        1usize..=(PROP_MAX_RECIPIENTS + 1),
    ];
    (
        lens,
        flags,
        counts,
        limits,
        0u8..=3,
        -1i8..=1,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(len_0, flag, count, limit, pad_mode, delta, good_h0, zero_ht)| {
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
fn signed_field_combinations() {
    proptest!(
        crate::proptest_config(64, file!()),
        |((len_0, flag, p_0, count, limit, good_h0, zero_ht) in field_inputs())| {
            check_signed_fields(len_0, flag, p_0, count, limit, good_h0, zero_ht);
        }
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum DiscoveryScenario {
    Normal,
    MultipleSenders,
    SkipDecoyWithWrongSender,
    TruncatedRegion,
    ExceedsMaxRecipients,
}

fn discovery_scenario_strategy() -> impl Strategy<Value = DiscoveryScenario> {
    prop_oneof![
        Just(DiscoveryScenario::Normal),
        Just(DiscoveryScenario::MultipleSenders),
        Just(DiscoveryScenario::SkipDecoyWithWrongSender),
        Just(DiscoveryScenario::TruncatedRegion),
        Just(DiscoveryScenario::ExceedsMaxRecipients),
    ]
}

struct DiscoveryFixture {
    sender: SigningKey256s,
    decoy_sender: VerifyingKey256s,
    keys: MessageKeys,
    decoy_entry: [u8; RECIPIENT_ENTRY_SIZE],
    receivers: [[(VerifyingKey256s, DecapsulationKey1024); 2]; 2],
    first: (VerifyingKey256s, EncapsulationKey1024),
    entries: [u8; 2 * RECIPIENT_ENTRY_SIZE],
    plain: Vec<u8>,
    body: Vec<u8>,
    h_0: [u8; 64],
    signed_manifests: ManifestCache<(usize, bool)>,
}

fn discovery_fixture() -> &'static DiscoveryFixture {
    static FIXTURE: std::sync::LazyLock<DiscoveryFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[7]; // [-, A, B, -]
        let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
        let decoy_sender = SigningKey256s::from_seed(&[9; 96]).verifying_key().clone();
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
        let r1 = v.recipient_secret(1);
        let r2 = v.recipient_secret(2);
        let first = (r1.0.clone(), r1.1.encapsulation_key().clone());
        let receivers = [[r1, r2], [v.recipient_secret(2), v.recipient_secret(1)]];
        let entries =
            v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
        let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
        let mut body = plain.clone();
        Dem::new(&keys.stream).apply_chunk(0, &mut body);
        let h_0 = chunks::first_chunk_hash(&body);

        let mut wrong_z = v.bytes::<64>("z");
        wrong_z[0] ^= 0x80;
        let decoy_entry =
            recipients::generate_real(&first.0, &first.1, &keys.cm, &wrong_z).unwrap();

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
            signed_manifests: ManifestCache::new(),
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
    let has_decoy = scenario == DiscoveryScenario::SkipDecoyWithWrongSender && position > 1;
    let mut region = vec![0; count * RECIPIENT_ENTRY_SIZE];
    if has_decoy {
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.decoy_entry);
    }
    let tail = &mut region[(position - 1) * RECIPIENT_ENTRY_SIZE..];
    tail.copy_from_slice(&f.entries[..tail.len()]);
    let mut reg = region_hasher();
    reg.update(&region);
    let zero = [0u8; WOTS_N];
    let fields = ManifestMetadata {
        vk_s: f.sender.verifying_key().clone(),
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
    let sealed = f.signed_manifests.sealed(
        (position, has_decoy),
        &f.sender,
        &f.keys,
        &fields,
        will_verify,
    );
    let mut frame = [&f.keys.cm[..], &sealed[..], &region[..], &f.body[..]].concat();
    let senders: Vec<&VerifyingKey256s> = match scenario {
        DiscoveryScenario::MultipleSenders => {
            vec![
                &f.decoy_sender,
                f.sender.verifying_key(),
                f.sender.verifying_key(),
            ]
        }
        _ => vec![f.sender.verifying_key()],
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
    let receiver_pair = &f.receivers[usize::from(reverse)];
    let receivers = [
        (&receiver_pair[0].0, &receiver_pair[0].1),
        (&receiver_pair[1].0, &receiver_pair[1].1),
    ];
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    let result = pool.install(|| read(&mut reader, &receivers, &senders, max_recipients));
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
    assert_eq!(opened.identities.sender, *f.sender.verifying_key());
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

fn discovery_inputs() -> impl Strategy<Value = (usize, usize, bool, bool, DiscoveryScenario)> {
    let pos = prop_oneof![
        prop::sample::select(&DISCOVERY_POSITIONS[..]).prop_map(usize::from),
        1usize..=(PROP_MAX_RECIPIENTS + 1),
    ];
    let chunk = prop_oneof![
        prop::sample::select(
            &[
                1usize,
                RECIPIENT_ENTRY_SIZE - 1,
                RECIPIENT_ENTRY_SIZE,
                RECIPIENT_ENTRY_SIZE + 1,
                8 * RECIPIENT_ENTRY_SIZE,
                128 * RECIPIENT_ENTRY_SIZE,
            ][..],
        ),
        1usize..=(128 * RECIPIENT_ENTRY_SIZE),
    ];
    (
        discovery_scenario_strategy(),
        any::<bool>(),
        any::<bool>(),
        pos,
        chunk,
    )
        .prop_map(|(scenario, reverse, parallel, pos, chunk)| {
            (pos, chunk, reverse, parallel, scenario)
        })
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
    proptest!(
        crate::proptest_config(32, file!()),
        |((position, chunk, reverse, parallel, scenario) in discovery_inputs())| {
            check_discovery(position, chunk, reverse, parallel, scenario);
        }
    );
}
