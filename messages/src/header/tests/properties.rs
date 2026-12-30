use super::*;
use crate::{
    chunks,
    digest::{Hash, TreeDomain},
    keys::sign_bytes,
    layout::{
        MIN_PADDED_RECIPIENTS, TRAILER_SIZE, is_valid_padded_recipient_count,
        padded_recipient_count, padding_len,
    },
};
use proptest::prelude::*;
use std::collections::HashMap;
use std::hash::Hash as StdHash;
use std::sync::{Arc, Mutex};

struct TrailerCache<K>(Mutex<HashMap<K, Arc<[u8]>>>);

impl<K: Eq + StdHash> TrailerCache<K> {
    fn new() -> Self {
        Self(Mutex::new(HashMap::new()))
    }

    #[allow(clippy::too_many_arguments)]
    fn sealed(
        &self,
        key: K,
        sender: &SigningKey87,
        keys: &MessageKeys,
        s: u16,
        h_r: &[u8; 64],
        payload_len: u64,
        body_root: &Hash,
        h_pad: &[u8; 64],
    ) -> Arc<[u8]> {
        if let Some(cached) = self.0.lock().unwrap().get(&key).cloned() {
            return cached;
        }
        let sender_id = Identity::from_verifying_key(sender.verifying_key());
        let msg = chunks::message_sign_message(
            &keys.cm,
            sender_id.as_bytes(),
            s,
            h_r,
            payload_len,
            body_root,
            h_pad,
        );
        let sig = sign_bytes(sender, &msg, chunks::MESSAGE_SIG_CTX).unwrap();
        let sealed: Arc<[u8]> = Arc::from(
            &chunks::seal_trailer(
                &Dem::new(&keys.stream),
                &keys.cm,
                payload_len,
                body_root,
                h_pad,
                &sig,
            )[..],
        );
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

const DISCOVERY_MAX_POS: usize = 1024;

struct SignedFieldFixture {
    sender: SigningKey87,
    keys: MessageKeys,
    receiver_id: Identity,
    receiver_dk: DecapsulationKey1024,
    senders: [Identity; 1],
    expected_rec: (Identity, EncapsulationKey1024),
    entry: [u8; RECIPIENT_ENTRY_SIZE],
    empty_body: Vec<u8>,
    empty_root: Hash,
    trailers: TrailerCache<(u16, [u8; 64], [u8; 64])>,
}

fn signed_field_fixture() -> &'static SignedFieldFixture {
    static FIXTURE: std::sync::LazyLock<SignedFieldFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[0];
        let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
        let sender_id = Identity::from(sender.verifying_key());
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
        let (receiver_id, receiver_dk) = v.recipient_secret(0);
        let expected_rec = (receiver_id, receiver_dk.encapsulation_key().clone());
        let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
        let (_, ref_frame) = reconstruct_reference_frame(v);
        let body_off = v.u64("body_offset") as usize;
        let body_len = v.u64("body_length") as usize;
        let empty_body = ref_frame[body_off..body_off + body_len].to_vec();
        let empty_root = TreeDomain::BODY.empty(&keys.cm);
        SignedFieldFixture {
            senders: [sender_id],
            sender,
            keys,
            receiver_id,
            receiver_dk,
            expected_rec,
            entry,
            empty_body,
            empty_root,
            trailers: TrailerCache::new(),
        }
    });
    &FIXTURE
}

fn check_signed_fields(count: u16) {
    let f = signed_field_fixture();
    let count_usize = usize::from(count);
    let valid = is_valid_padded_recipient_count(count_usize);
    let region_entries = if valid { count_usize } else { 2 };
    let mut region = vec![0; region_entries * RECIPIENT_ENTRY_SIZE];
    region[..RECIPIENT_ENTRY_SIZE].copy_from_slice(&f.entry);
    let mut reg = region_hasher();
    reg.update(&region);
    let h_r = reg.finalize();

    let sealed = seal_manifest(&f.keys, f.sender.verifying_key(), count, &h_r);
    let frame = [&f.keys.cm[..], &sealed[..], &region[..]].concat();
    let mut input = Bounded {
        bytes: &frame,
        max_request: 64 * 1024,
        chunk: usize::MAX,
    };
    let receivers = [(f.receiver_id, &f.receiver_dk)];
    let result = read(&mut input, &receivers, &f.senders);

    if valid {
        let opened = result.unwrap();
        assert_eq!(opened.identities.sender, *f.sender.verifying_key());
        assert_eq!(opened.identities.recipient, f.expected_rec);
        assert_eq!(opened.padded_recipient_count, count);
        assert_eq!(opened.region_digest, h_r);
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
            header_len(count_usize).unwrap() + f.empty_body.len() as u64 + TRAILER_SIZE as u64,
        );
        // Use deterministic zero padding so identical `(count, h_r, h_pad)` reuse cached σ_end.
        let mut pad_h = chunks::padding_hasher(&f.keys.cm);
        let zeros = vec![0u8; pad as usize];
        pad_h.update(&zeros);
        let h_pad = pad_h.finalize();
        full.extend_from_slice(&zeros);
        let trailer = f.trailers.sealed(
            (count, h_r, h_pad),
            &f.sender,
            &f.keys,
            count,
            &h_r,
            0,
            &f.empty_root,
            &h_pad,
        );
        full.extend_from_slice(&trailer);
    }
    let mut out = Vec::new();
    let dec = crate::decrypt(&receivers, &f.senders, full.as_slice(), &mut out);
    if valid {
        let matched = dec.unwrap();
        assert_eq!(matched.sender, *f.sender.verifying_key());
        assert_eq!(matched.recipient, f.expected_rec);
    } else {
        std::assert_matches!(dec, Err(Error::InvalidMessage));
    }
    assert!(out.is_empty());
}

#[test]
fn signed_fields_are_checked_before_reading_the_body() {
    let min = MIN_PADDED_RECIPIENTS as u16;
    let max = MAX_RECIPIENTS as u16;
    for count in [
        0u16,
        1,
        min - 1,
        min,
        min + 1,
        10,
        11,
        15,
        3_968,
        3_969,
        max - 1,
        max,
        max + 1,
        u16::MAX,
    ] {
        check_signed_fields(count);
    }
}

fn field_inputs() -> impl Strategy<Value = u16> {
    const MAX: u16 = MAX_RECIPIENTS as u16;
    prop_oneof![
        prop::sample::select(
            &[
                0u16,
                1,
                7,
                8,
                9,
                10,
                16,
                1024,
                3_968,
                3_969,
                MAX - 1,
                MAX,
                MAX + 1,
                u16::MAX,
            ][..],
        ),
        0u16..=(MAX + 1),
    ]
}

#[test]
fn signed_field_combinations() {
    proptest!(
        crate::proptest_config(64, file!()),
        |(count in field_inputs())| {
            check_signed_fields(count);
        }
    );
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum DiscoveryScenario {
    Normal,
    MultipleSenders,
    SkipDecoyWithWrongSender,
    TruncatedRegion,
}

fn discovery_scenario_strategy() -> impl Strategy<Value = DiscoveryScenario> {
    prop_oneof![
        Just(DiscoveryScenario::Normal),
        Just(DiscoveryScenario::MultipleSenders),
        Just(DiscoveryScenario::SkipDecoyWithWrongSender),
        Just(DiscoveryScenario::TruncatedRegion),
    ]
}

struct DiscoveryFixture {
    sender: SigningKey87,
    sender_id: Identity,
    decoy_sender: Identity,
    keys: MessageKeys,
    decoy_entry: [u8; RECIPIENT_ENTRY_SIZE],
    receivers: [[(Identity, DecapsulationKey1024); 2]; 2],
    first: (Identity, EncapsulationKey1024),
    entries: [u8; 2 * RECIPIENT_ENTRY_SIZE],
    plain: Vec<u8>,
    body: Vec<u8>,
    body_root: Hash,
    trailers: TrailerCache<(usize, bool)>,
}

fn discovery_fixture() -> &'static DiscoveryFixture {
    static FIXTURE: std::sync::LazyLock<DiscoveryFixture> = std::sync::LazyLock::new(|| {
        let v = &ENCRYPTION[7]; // [-, A, B, -]
        let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
        let sender_id = Identity::from(sender.verifying_key());
        let decoy_sender =
            Identity::from(SigningKey87::from_seed(&[9; 32]).unwrap().verifying_key());
        let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
        let r1 = v.recipient_secret(1);
        let r2 = v.recipient_secret(2);
        let first = (r1.0, r1.1.encapsulation_key().clone());
        let receivers = [[r1, r2], [v.recipient_secret(2), v.recipient_secret(1)]];
        let entries =
            v.bytes_at::<{ 2 * RECIPIENT_ENTRY_SIZE }>("header", PREFIX + RECIPIENT_ENTRY_SIZE);
        let plain = crate::vectors::contents(8 * RECIPIENT_ENTRY_SIZE);
        let dem = Dem::new(&keys.stream);
        let mut ct_0 = plain.clone();
        dem.apply_chunk(0, &mut ct_0);
        let meta = chunks::chunk_meta(ct_0.len() as u32, true);
        let hdr_0 = chunks::seal_chunk_header(&dem, &keys.cm, 0, &meta);
        let body_root = TreeDomain::BODY.leaf(&keys.cm, 0, &ct_0);
        let mut body = Vec::new();
        body.extend_from_slice(&hdr_0);
        body.extend_from_slice(&ct_0);

        let mut wrong_z = v.bytes::<64>("z");
        wrong_z[0] ^= 0x80;
        let decoy_entry =
            recipients::generate_real(&first.0, &first.1, &keys.cm, &wrong_z).unwrap();

        DiscoveryFixture {
            sender,
            sender_id,
            decoy_sender,
            keys,
            decoy_entry,
            receivers,
            first,
            entries,
            plain,
            body,
            body_root,
            trailers: TrailerCache::new(),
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
    let h_r = reg.finalize();
    let sealed = seal_manifest(&f.keys, f.sender.verifying_key(), count as u16, &h_r);
    let pad = padding_len(header_len(count).unwrap() + f.body.len() as u64 + TRAILER_SIZE as u64);
    let mut suffix = f.body.clone();
    let zeros = vec![0u8; pad as usize];
    let mut pad_h = chunks::padding_hasher(&f.keys.cm);
    pad_h.update(&zeros);
    let h_pad = pad_h.finalize();
    suffix.extend_from_slice(&zeros);
    if scenario != DiscoveryScenario::TruncatedRegion {
        let trailer = f.trailers.sealed(
            (position, has_decoy),
            &f.sender,
            &f.keys,
            count as u16,
            &h_r,
            f.plain.len() as u64,
            &f.body_root,
            &h_pad,
        );
        suffix.extend_from_slice(&trailer);
    } else {
        suffix.extend_from_slice(&[0u8; TRAILER_SIZE]);
    }
    let mut frame = [&f.keys.cm[..], &sealed[..], &region[..], &suffix[..]].concat();
    let senders: Vec<Identity> = match scenario {
        DiscoveryScenario::MultipleSenders => {
            vec![f.decoy_sender, f.sender_id, f.sender_id]
        }
        _ => vec![f.sender_id],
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
        (receiver_pair[0].0, &receiver_pair[0].1),
        (receiver_pair[1].0, &receiver_pair[1].1),
    ];
    let result = pool.install(|| read(&mut input, &receivers, &senders));
    if scenario == DiscoveryScenario::TruncatedRegion {
        assert!(matches!(result, Err(Error::InvalidMessage)));
        return;
    }
    let opened = result.unwrap();
    assert_eq!(opened.identities.recipient, f.first);
    assert_eq!(opened.identities.sender, *f.sender.verifying_key());
    assert_eq!(opened.retained, suffix[..opened.retained.len()]);
    assert_eq!(input.bytes, &suffix[opened.retained.len()..]);
    let mut stream = opened.retained.as_slice().chain(&mut input);
    let mut out = Vec::new();
    chunks::verify_body(&opened, &mut stream, Some(&mut out)).unwrap();
    assert!(crate::io_util::next_byte(&mut stream).unwrap().is_none());
    assert!(out == f.plain);
}

const DISCOVERY_POSITIONS: [u16; 15] = [
    1, 2, 8, 9, 10, 32, 33, 41, 42, 128, 129, 169, 170, 1023, 1024,
];

fn discovery_inputs() -> impl Strategy<Value = (usize, usize, bool, bool, DiscoveryScenario)> {
    let pos = prop_oneof![
        prop::sample::select(&DISCOVERY_POSITIONS[..]).prop_map(usize::from),
        1usize..=DISCOVERY_MAX_POS,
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
