use super::*;
use crate::{
    MAX_MESSAGE_LEN, boxed, chunks,
    hypertree::{HypertreeSigner, WOTS_N, WotsAddr, pub_seed_of, wots_sign},
    layout::{
        MIN_PADDED_RECIPIENTS, TRAILER_SIZE, is_valid_padded_recipient_count,
        padded_recipient_count, padding_len,
    },
};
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
    ht_root: [u8; WOTS_N],
    trailer_pk: [u8; WOTS_N],
    empty_body: Vec<u8>,
    empty_trailer: [u8; TRAILER_SIZE],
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
        let (_, ref_frame) = reconstruct_reference_frame(v);
        let body_off = v.u64("body_offset") as usize;
        let body_len = v.u64("body_length") as usize;
        let empty_body = ref_frame[body_off..body_off + body_len].to_vec();
        let empty_trailer = ref_frame[ref_frame.len() - TRAILER_SIZE..]
            .try_into()
            .unwrap();
        SignedFieldFixture {
            senders: [sender.verifying_key().clone()],
            sender,
            keys,
            receiver_vk,
            receiver_dk,
            expected_rec,
            entry,
            ht_root: v.bytes("ht_root"),
            trailer_pk: v.bytes("trailer_pk"),
            empty_body,
            empty_trailer,
            signed_manifests: ManifestCache::new(),
        }
    });
    &FIXTURE
}

fn check_signed_fields(count: usize, max_recipients: usize) {
    let f = signed_field_fixture();
    let mut region = vec![0; count.max(1) * RECIPIENT_ENTRY_SIZE];
    region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.entry);
    let mut reg = region_hasher();
    reg.update(&region);
    let h_r = reg.finalize();
    let fields = ManifestMetadata {
        vk_s: f.sender.verifying_key().clone(),
        padded_recipient_count: count as u32,
        h_r,
        ht_root: f.ht_root,
        trailer_pk: f.trailer_pk,
    }
    .encode();

    let valid = is_valid_padded_recipient_count(count) && count <= max_recipients;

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
        assert_eq!(opened.padded_recipient_count, count);
        assert_eq!(opened.ht_root, f.ht_root);
        assert_eq!(opened.trailer_pk, f.trailer_pk);
        assert!(opened.retained.is_empty());
        assert!(input.bytes.is_empty());
    } else {
        assert!(matches!(result, Err(Error::InvalidMessage)));
        assert_eq!(
            frame.len() - input.bytes.len(),
            PREFIX + RECIPIENT_ENTRY_SIZE
        );
    }

    let mut full = frame;
    if valid {
        full.extend_from_slice(&f.empty_body);
        let pad = padding_len(
            header_len(count).unwrap() + f.empty_body.len() as u64 + TRAILER_SIZE as u64,
        );
        chunks::write_padding(&mut full, &Dem::new(&f.keys.stream), pad).unwrap();
        full.extend_from_slice(&f.empty_trailer);
    }
    let mut out = Vec::new();
    let options = crate::DecryptOptions::new()
        .with_max_recipients(max_recipients)
        .unwrap();
    let dec =
        crate::decrypt_with_options(&receivers, &f.senders, options, full.as_slice(), &mut out);
    if valid {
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
    for delta in -1..=1isize {
        check_signed_fields(
            MIN_PADDED_RECIPIENTS.saturating_add_signed(delta),
            PROP_MAX_RECIPIENTS,
        );
        check_signed_fields(
            PROP_MAX_RECIPIENTS.saturating_add_signed(delta),
            PROP_MAX_RECIPIENTS,
        );
    }
    for bad_count in [0, 1, 7, 9, 11, 15, 65_535, MAX_RECIPIENTS + 1] {
        check_signed_fields(bad_count, MAX_RECIPIENTS);
    }
    check_signed_fields(MAX_RECIPIENTS, MAX_RECIPIENTS);
    check_signed_fields(MAX_RECIPIENTS, MAX_RECIPIENTS - 1);
}

fn field_inputs() -> impl Strategy<Value = (usize, usize)> {
    let limits = prop::sample::select(&[8usize, 10, 16, PROP_MAX_RECIPIENTS][..]);
    let counts = prop_oneof![
        prop::sample::select(
            &[
                0usize,
                1,
                7,
                8,
                9,
                10,
                16,
                PROP_MAX_RECIPIENTS - 1,
                PROP_MAX_RECIPIENTS,
                PROP_MAX_RECIPIENTS + 1,
            ][..],
        ),
        0usize..=(PROP_MAX_RECIPIENTS + 1),
    ];
    (counts, limits)
}

#[test]
fn signed_field_combinations() {
    proptest!(
        crate::proptest_config(64, file!()),
        |((count, limit) in field_inputs())| {
            check_signed_fields(count, limit);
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
    ht_root: [u8; WOTS_N],
    trailer_pk: [u8; WOTS_N],
    trailer: [u8; TRAILER_SIZE],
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
        let dem = Dem::new(&keys.stream);
        let (mut ht, ht_root, trailer_pk) =
            HypertreeSigner::from_seed(Zeroizing::new([0x33; 32]), &keys.cm);
        let (certs, sub3) = ht.prepare_chunk(0, &dem, &keys.cm);
        let mut ct_0 = plain.clone();
        dem.apply_chunk(0, &mut ct_0);
        let meta = chunks::chunk_meta(ct_0.len() as u32, true);
        let salt = [0x44; chunks::CHUNK_SALT_SIZE];
        let d_0 = chunks::chunk_digest(&keys.cm, 0, &salt, &meta, &ct_0);
        let sig_0 = wots_sign(
            ht.tree_seed(),
            pub_seed_of(&keys.cm),
            WotsAddr::chunk(0),
            &d_0,
        );
        let path_0 = sub3.auth_path(0);
        let hdr_0 = chunks::seal_chunk_header(&dem, &keys.cm, 0, &meta, &salt, &sig_0, &path_0);
        let mut body = Vec::new();
        for cert in &certs {
            body.extend_from_slice(cert);
        }
        body.extend_from_slice(&*hdr_0);
        body.extend_from_slice(&ct_0);
        let d_end = chunks::trailer_digest(&keys.cm, plain.len() as u64);
        let trailer =
            *chunks::seal_trailer(&dem, &keys.cm, plain.len() as u64, &ht.sign_trailer(&d_end));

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
            ht_root,
            trailer_pk,
            trailer,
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
    let count = padded_recipient_count(position).unwrap();
    let max_recipients = if scenario == DiscoveryScenario::ExceedsMaxRecipients {
        position.clamp(MIN_PADDED_RECIPIENTS, PROP_MAX_RECIPIENTS)
    } else {
        PROP_MAX_RECIPIENTS
    };
    let has_decoy = scenario == DiscoveryScenario::SkipDecoyWithWrongSender && position > 1;
    let mut region = vec![0; count * RECIPIENT_ENTRY_SIZE];
    if has_decoy {
        region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.decoy_entry);
    }
    let tail = &mut region[(position - 1) * RECIPIENT_ENTRY_SIZE..];
    let copy_len = tail.len().min(f.entries.len());
    tail[..copy_len].copy_from_slice(&f.entries[..copy_len]);
    let mut reg = region_hasher();
    reg.update(&region);
    let fields = ManifestMetadata {
        vk_s: f.sender.verifying_key().clone(),
        padded_recipient_count: count as u32,
        h_r: reg.finalize(),
        ht_root: f.ht_root,
        trailer_pk: f.trailer_pk,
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
    let pad = padding_len(header_len(count).unwrap() + f.body.len() as u64 + TRAILER_SIZE as u64);
    let mut suffix = f.body.clone();
    chunks::write_padding(&mut suffix, &Dem::new(&f.keys.stream), pad).unwrap();
    suffix.extend_from_slice(&f.trailer);
    let mut frame = [&f.keys.cm[..], &sealed[..], &region[..], &suffix[..]].concat();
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
    assert_eq!(opened.retained, suffix[..opened.retained.len()]);
    assert_eq!(reader.inner().bytes, &suffix[opened.retained.len()..]);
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
        9,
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
