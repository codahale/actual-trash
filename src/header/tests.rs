use std::io::{self, Cursor, Read};

mod properties;

use super::*;
use crate::{
    chunks,
    hypertree::{WOTS_N, open_and_verify_subtree_cert, seal_subtree_cert},
    layout::{
        CHUNK_HEADER_SIZE, SUBTREE_CERT_SIZE, TRAILER_SIZE, chunk_count, chunk_hdr_offset,
        chunk_record_offset,
    },
    vectors::{ENCRYPTION, REJECT, Vector},
};

fn reference_header(v: &Vector) -> Vec<u8> {
    let mut bytes = v.bytes_at::<PREFIX>("header", 0).to_vec();
    for _ in 0..v.padded_recipient_count() {
        bytes.extend_from_slice(&v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", bytes.len()));
    }
    bytes
}

fn reconstruct_reference_frame(v: &Vector) -> (Vec<u8>, Vec<u8>) {
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    assert_eq!(sender.verifying_key().as_bytes(), &v.bytes::<64>("vk_s"));
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
    assert_eq!(keys.cm, v.bytes("cm"));
    assert_eq!(*keys.stream, v.bytes("k"));
    assert_eq!(*keys.manifest, v.bytes("a"));

    let header = reference_header(v);
    let mut reg = region_hasher();
    reg.update(&header[PREFIX..]);
    let region_digest = reg.finalize();
    assert_eq!(region_digest, v.bytes("recipient_digest"));

    let dem = Dem::new(&keys.stream);
    let file = v.file();
    let length = file.len() as u64;
    let multi = length > CHUNK_SIZE as u64;
    let chunk_n = chunk_count(length);

    let mut ct_0 = file[..file.len().min(CHUNK_SIZE)].to_vec();
    dem.apply_chunk(0, &mut ct_0);
    let h_0 = chunks::first_chunk_hash(&ct_0);
    assert_eq!(h_0, v.bytes("h_0"));

    let (ht_root, trailer_pk) = if multi {
        (
            v.bytes::<WOTS_N>("ht_root"),
            v.bytes::<WOTS_N>("trailer_pk"),
        )
    } else {
        ([0u8; WOTS_N], [0u8; WOTS_N])
    };

    let padding = v.u64("padding_length");
    let metadata_0 = ManifestMetadata {
        vk_s: sender.verifying_key().clone(),
        padded_recipient_count: v.padded_recipient_count(),
        h_r: region_digest,
        chunk0: Chunk0Summary {
            len: ct_0.len() as u32,
            is_final: !multi,
            pad: if multi { 0 } else { padding },
            h_0,
            ht_root,
            trailer_pk,
        },
    }
    .encode();
    assert_eq!(metadata_0, v.bytes("metadata_0"));
    assert_eq!(
        *seal_manifest(&keys, &metadata_0, &v.bytes("signature_0")),
        v.bytes_at::<MANIFEST_SIZE>("header", 64)
    );

    let mut body = ct_0;
    if multi {
        let mut cur_roots = [[0u8; WOTS_N]; 4];
        cur_roots[0] = ht_root;
        for i in 1..chunk_n {
            let j = i - 1;
            for (layer, stride) in crate::layout::LAYER_STRIDES {
                if j.is_multiple_of(stride) {
                    let t_l = (j / stride) as u32;
                    let mut cert = v.bytes::<SUBTREE_CERT_SIZE>(&format!("cert_{layer}_{t_l}"));
                    body.extend_from_slice(&cert);
                    let root_l = open_and_verify_subtree_cert(
                        &dem,
                        &keys.cm,
                        layer,
                        t_l,
                        &cur_roots[usize::from(layer - 1)],
                        &mut cert,
                    )
                    .unwrap();
                    assert_eq!(root_l, v.bytes::<WOTS_N>(&format!("root_{layer}_{t_l}")));
                    cur_roots[usize::from(layer)] = root_l;
                }
            }
            let start = (i as usize) * CHUNK_SIZE;
            let end = (start + CHUNK_SIZE).min(file.len());
            let mut ct_i = file[start..end].to_vec();
            dem.apply_chunk(i, &mut ct_i);
            let is_final = i == chunk_n - 1;
            let meta_i = chunks::chunk_meta(
                ct_i.len() as u32,
                is_final,
                if is_final { padding } else { 0 },
            );
            assert_eq!(meta_i, v.bytes(&format!("chunk_meta_{i}")));
            let salt_i = v.bytes(&format!("chunk_salt_{i}"));
            let d_i = chunks::chunk_digest(&keys.cm, i, &salt_i, &meta_i, &ct_i);
            assert_eq!(d_i, v.bytes(&format!("chunk_d_{i}")));
            let wots_sig_i = v.bytes(&format!("chunk_wots_sig_{i}"));
            let auth_path_i = v.bytes(&format!("chunk_auth_path_{i}"));
            let hdr_i = chunks::seal_chunk_header(
                &dem,
                &keys.cm,
                i,
                &meta_i,
                &salt_i,
                &wots_sig_i,
                &auth_path_i,
            );
            assert_eq!(*hdr_i, v.bytes(&format!("chunk_hdr_{i}")));
            body.extend_from_slice(&*hdr_i);
            body.extend_from_slice(&ct_i);
        }
    }
    assert_eq!(Sha512::digest(&body), v.bytes("body_sha512"));

    let mut pad_bytes = Vec::new();
    chunks::write_padding(&mut pad_bytes, &dem, padding).unwrap();
    assert_eq!(Sha512::digest(&pad_bytes), v.bytes("padding_sha512"));

    let mut frame = Vec::with_capacity(v.message_len() as usize);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&pad_bytes);

    if multi {
        let total = v.message_len();
        let d_end = chunks::trailer_digest(&keys.cm, total, length);
        assert_eq!(d_end, v.bytes("trailer_d"));
        let sig_end = v.bytes("trailer_wots_sig");
        let trailer = chunks::seal_trailer(&dem, &keys.cm, total, length, &sig_end);
        assert_eq!(*trailer, v.bytes("trailer"));
        frame.extend_from_slice(&*trailer);
    }

    assert_eq!(frame.len() as u64, v.message_len());
    assert_eq!(Sha512::digest(&frame), v.bytes("message_sha512"));
    (file, frame)
}

#[test]
fn reference_messages() {
    for v in ENCRYPTION {
        let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
        let (file, frame) = reconstruct_reference_frame(&v);
        let senders = [sender.verifying_key()];
        for i in v.recipient_indices() {
            let (rec_vk, rec_dk) = v.recipient_secret(i);
            let expected_recipient = (rec_vk.clone(), rec_dk.encapsulation_key().clone());
            let receivers = [(&rec_vk, &rec_dk)];
            let verified = crate::authenticate(&receivers, &senders, frame.as_slice()).unwrap();
            assert_eq!(verified.identities.sender, *senders[0]);
            assert_eq!(verified.identities.recipient, expected_recipient);
            assert_eq!(verified.payload_len, file.len() as u64);

            let mut output = Vec::new();
            let matched =
                crate::decrypt(&receivers, &senders, frame.as_slice(), &mut output).unwrap();
            assert_eq!(matched, verified.identities);
            assert_eq!(output, file);

            let (matched, mut reader) =
                crate::decrypt_reader(&receivers, &senders, Cursor::new(frame.as_slice())).unwrap();
            assert_eq!(matched, verified.identities);
            assert_eq!(reader.payload_len(), file.len() as u64);
            output.clear();
            reader.read_to_end(&mut output).unwrap();
            assert_eq!(output, file);
        }
    }

    // ENCRYPTION[8] has [B, -, A2, A]: A holding both KEM seeds must match A2 (slot 2) first.
    let v8 = &ENCRYPTION[8];
    let sender = SigningKey256s::from_seed(&v8.bytes("sender_slh_seed"));
    let (_, frame8) = reconstruct_reference_frame(v8);
    // Pass A (slot 3) before A2 (slot 2) to prove wire order wins over local key order.
    let a_sk = SigningKey256s::from_seed(&[1; 96]);
    let a_vk = a_sk.verifying_key();
    let dk_a = DecapsulationKey1024::from_seed(&v8.bytes("recipient_kem_seed_3")).unwrap();
    let dk_a2 = DecapsulationKey1024::from_seed(&v8.bytes("recipient_kem_seed_2")).unwrap();
    let expected_a2 = (a_vk.clone(), dk_a2.encapsulation_key().clone());
    let auth = crate::authenticate(
        &[(a_vk, &dk_a), (a_vk, &dk_a2)],
        &[sender.verifying_key()],
        frame8.as_slice(),
    )
    .unwrap();
    assert_eq!(auth.identities.recipient, expected_a2);
}

#[test]
fn reject_context_exchange_and_wots_address_vectors() {
    let v0 = &ENCRYPTION[0];
    let sender = SigningKey256s::from_seed(&v0.bytes("sender_slh_seed"));
    let (rec_vk, rec_dk) = v0.recipient_secret(0);
    let senders = [sender.verifying_key()];
    let receivers = [(&rec_vk, &rec_dk)];
    let (_, frame0) = reconstruct_reference_frame(v0);

    let mut bad = frame0.clone();
    bad[64..PREFIX].copy_from_slice(&REJECT.bytes::<MANIFEST_SIZE>("manifest_detached_ctx"));
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert!(out.is_empty());

    // Identity misbinding: valid frame addressed to (vk_B, ek_A) must fail for (vk_A, dk_A).
    let misbound = REJECT.bytes_vec("misbound_frame");
    assert!(matches!(
        crate::authenticate(&receivers, &senders, misbound.as_slice()),
        Err(Error::InvalidMessage)
    ));

    // Message 16777217: cert(3,0), chunk_hdr_1, and trailer with wrong WOTS+ addresses.
    let v1 = &ENCRYPTION[6];
    let (file1, frame1) = reconstruct_reference_frame(v1);
    let body_off = v1.u64("body_offset");
    let cert3_off = (chunk_record_offset(body_off, 1) + 2 * SUBTREE_CERT_SIZE as u64) as usize;
    let mut bad_cert = frame1.clone();
    bad_cert[cert3_off..cert3_off + SUBTREE_CERT_SIZE]
        .copy_from_slice(&REJECT.bytes::<SUBTREE_CERT_SIZE>("cert_wrong_addr"));
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad_cert.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad_cert.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert!(out == file1[..CHUNK_SIZE] || out.is_empty());

    let chunk1_hdr_off = chunk_hdr_offset(body_off, 1) as usize;
    let mut bad_chunk = frame1.clone();
    bad_chunk[chunk1_hdr_off..chunk1_hdr_off + CHUNK_HEADER_SIZE]
        .copy_from_slice(&REJECT.bytes::<CHUNK_HEADER_SIZE>("chunk_hdr_wrong_addr"));
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad_chunk.as_slice()),
        Err(Error::InvalidMessage)
    ));
    out.clear();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad_chunk.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(out, file1[..CHUNK_SIZE]);

    let mut bad_trailer = frame1;
    let trailer_off = bad_trailer.len() - TRAILER_SIZE;
    bad_trailer[trailer_off..].copy_from_slice(&REJECT.bytes::<TRAILER_SIZE>("trailer_wrong_addr"));
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad_trailer.as_slice()),
        Err(Error::InvalidMessage)
    ));
    assert!(matches!(
        crate::decrypt_reader(&receivers, &senders, Cursor::new(bad_trailer.as_slice())),
        Err(Error::InvalidMessage)
    ));
    out.clear();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad_trailer.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(out, file1);
}

#[test]
fn random_assignment_and_streaming_round_trip() {
    let sender = SigningKey256s::from_seed(&[21; 96]);
    let r0_sk = SigningKey256s::from_seed(&[22; 96]);
    let r1_sk = SigningKey256s::from_seed(&[23; 96]);
    let r0_dk = DecapsulationKey1024::from_seed(&[22; 64]).unwrap();
    let r1_dk = DecapsulationKey1024::from_seed(&[23; 64]).unwrap();
    let receivers = [
        (r0_sk.verifying_key(), &r0_dk),
        (r1_sk.verifying_key(), &r1_dk),
    ];
    let recipients = [
        (r0_sk.verifying_key(), r0_dk.encapsulation_key()),
        (r1_sk.verifying_key(), r1_dk.encapsulation_key()),
    ];
    let mut frame = b"prefix".to_vec();
    let base = frame.len();
    crate::encrypt(
        &sender,
        &recipients,
        Padding {
            recipients: crate::PaddingPolicy::Extra(3),
            message: crate::PaddingPolicy::Extra(17),
        },
        b"hello".as_slice(),
        &mut frame,
    )
    .unwrap();
    assert_eq!(&frame[..base], b"prefix");
    let message = &frame[base..];
    let expected_total = header_len(5).unwrap() + 5 + 17;
    assert_eq!(message.len() as u64, expected_total);

    for (receiver, &(exp_vk, exp_ek)) in receivers.iter().zip(&recipients) {
        let (first, rest) = message.split_at(PREFIX + 17);
        let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
        let opened = read(
            &mut reader,
            std::slice::from_ref(receiver),
            &[r0_sk.verifying_key(), sender.verifying_key()],
            MAX_RECIPIENTS,
        )
        .unwrap();
        assert_eq!(
            opened.identities.recipient,
            (exp_vk.clone(), exp_ek.clone())
        );
        assert_eq!(opened.identities.sender, *sender.verifying_key());
        assert_eq!(
            (
                opened.len_0,
                opened.is_final_0,
                opened.p_0,
                opened.padded_recipient_count
            ),
            (5, true, 17, 5)
        );
        let retained = opened.retained.clone();
        let mut stream = reader.with_retained(retained);
        let mut plain = Vec::new();
        chunks::verify_body(&opened, &mut stream, Some(&mut plain)).unwrap();
        assert_eq!(plain, b"hello");
    }
}

#[test]
fn every_recipient_opens_messages_across_batches_and_worker_counts() {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let one = pool(1);
    let four = pool(4);
    let sender = SigningKey256s::from_seed(&[30; 96]);
    // Create 33 distinct recipient targets (using distinct KEM seeds) quickly.
    let vks: Vec<_> = (0u8..4)
        .map(|i| {
            SigningKey256s::from_seed(&[31 + i; 96])
                .verifying_key()
                .clone()
        })
        .collect();
    let dks: Vec<_> = (0u8..33)
        .map(|i| DecapsulationKey1024::from_seed(&[100 + i; 64]).unwrap())
        .collect();
    let targets: Vec<_> = (0..33)
        .map(|i| (&vks[i % 4], dks[i].encapsulation_key()))
        .collect();
    let senders = [sender.verifying_key()];
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut frame = Vec::new();
        writer.install(|| {
            crate::encrypt(
                &sender,
                &targets,
                Padding {
                    recipients: crate::PaddingPolicy::Extra((2 * BATCH + 3 - targets.len()) as u64),
                    message: crate::PaddingPolicy::Extra(19),
                },
                b"body".as_slice(),
                &mut frame,
            )
            .unwrap();
        });
        reader.install(|| {
            for i in 0..33 {
                let mut out = Vec::new();
                let matched = crate::decrypt(
                    &[(&vks[i % 4], &dks[i])],
                    &senders,
                    frame.as_slice(),
                    &mut out,
                )
                .unwrap();
                assert_eq!(
                    matched.recipient,
                    (vks[i % 4].clone(), dks[i].encapsulation_key().clone())
                );
                assert_eq!(out, b"body");
            }
        });
    }
}

#[test]
fn discovery_excludes_body_bytes_from_the_region_hash() {
    let sender = SigningKey256s::from_seed(&[40; 96]);
    let k0_vk = SigningKey256s::from_seed(&[41; 96]).verifying_key().clone();
    let k1_vk = SigningKey256s::from_seed(&[42; 96]).verifying_key().clone();
    let k0_dk = DecapsulationKey1024::from_seed(&[41; 64]).unwrap();
    let k1_dk = DecapsulationKey1024::from_seed(&[42; 64]).unwrap();
    let keys = [(&k0_vk, &k0_dk), (&k1_vk, &k1_dk)];
    let targets = [
        (&k0_vk, k0_dk.encapsulation_key()),
        (&k1_vk, k1_dk.encapsulation_key()),
    ];
    let senders = [sender.verifying_key()];
    let mut frame = Vec::new();
    crate::encrypt(
        &sender,
        &targets,
        Padding::none(),
        io::repeat(42).take((8 * RECIPIENT_ENTRY_SIZE) as u64),
        &mut frame,
    )
    .unwrap();

    let mut r1_reader = FrameReader::new(frame.as_slice(), MAX_MESSAGE_LEN);
    let first = read(&mut r1_reader, &keys, &senders, MAX_RECIPIENTS).unwrap();
    let second = if first.identities.recipient == (k0_vk.clone(), k0_dk.encapsulation_key().clone())
    {
        &keys[1..]
    } else {
        &keys[..1]
    };
    let mut input = frame.as_slice();
    let mut r2 = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    let opened = read(&mut r2, second, &senders, MAX_RECIPIENTS).unwrap();
    let body = &frame[PREFIX + 2 * RECIPIENT_ENTRY_SIZE..];
    assert_eq!(opened.retained, &body[..7 * RECIPIENT_ENTRY_SIZE]);
    assert_eq!(input, &body[7 * RECIPIENT_ENTRY_SIZE..]);
}

#[test]
fn wire_order_precedes_identity_order() {
    // ENCRYPTION[4] = 16777215 with 3 entries [B, -, A], pad = C_SIZE + 15.
    let v = &ENCRYPTION[4];
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    let (b_vk, b_dk) = v.recipient_secret(0);
    let (a_vk, a_dk) = v.recipient_secret(2);
    let b_rec = (b_vk.clone(), b_dk.encapsulation_key().clone());
    let a_rec = (a_vk.clone(), a_dk.encapsulation_key().clone());
    let receivers = [(&a_vk, &a_dk), (&b_vk, &b_dk)]; // A listed first, B is at index 0 in wire order.
    let senders = [sender.verifying_key(), sender.verifying_key()];
    let mut header = reference_header(v);
    let body_offset = PREFIX + 3 * RECIPIENT_ENTRY_SIZE;
    assert_eq!(header.len(), body_offset);

    for split in [
        PREFIX + RECIPIENT_ENTRY_SIZE,
        PREFIX + RECIPIENT_ENTRY_SIZE + 7,
        header.len(),
    ] {
        let (first, rest) = header.split_at(split);
        let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
        let opened = read(&mut reader, &receivers, &senders, MAX_RECIPIENTS).unwrap();
        assert_eq!(opened.identities.recipient, b_rec);
        assert!(opened.retained.is_empty());
    }

    let (first, rest) = header.split_at(PREFIX + 2 * RECIPIENT_ENTRY_SIZE + 7);
    let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
    let opened = read(&mut reader, &receivers[..1], &senders, MAX_RECIPIENTS).unwrap();
    assert_eq!(opened.identities.recipient, a_rec);

    struct Paused;
    impl Read for Paused {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read past the opening")
        }
    }
    let mut reader = FrameReader::new(header.as_slice().chain(Paused), MAX_MESSAGE_LEN);
    read(&mut reader, &receivers, &senders, MAX_RECIPIENTS).unwrap();

    // Mutating the dummy entry in R must fail H_R verification.
    header[PREFIX + RECIPIENT_ENTRY_SIZE] ^= 1;
    assert!(matches!(
        crate::authenticate(&receivers, &senders, header.as_slice()),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn discovery_matches_the_last_entry_and_stops_at_the_limit() {
    let v = &ENCRYPTION[0];
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    let senders = [sender.verifying_key()];
    let (rec_vk, rec_dk) = v.recipient_secret(0);
    let expected_rec = (rec_vk.clone(), rec_dk.encapsulation_key().clone());
    let receivers = [(&rec_vk, &rec_dk)];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let h_0 = chunks::empty_chunk_hash();
    let zero = [0u8; WOTS_N];

    let limit = 1024;
    let total = PREFIX + limit * RECIPIENT_ENTRY_SIZE;
    let mut frame = vec![0; total];
    frame[..64].copy_from_slice(&keys.cm);
    frame[total - RECIPIENT_ENTRY_SIZE..].copy_from_slice(&entry);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..]);
    let fields = ManifestMetadata {
        vk_s: sender.verifying_key().clone(),
        padded_recipient_count: limit,
        h_r: reg.finalize(),
        chunk0: Chunk0Summary {
            len: 0,
            is_final: true,
            pad: 0,
            h_0,
            ht_root: zero,
            trailer_pk: zero,
        },
    }
    .encode();
    let sig = sign_bytes(
        &sender,
        &header_sign_message(&keys.cm, &fields),
        HEADER_SIG_CTX,
    )
    .unwrap();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &fields, &sig));
    let opts = crate::DecryptOptions::new()
        .with_max_recipients(limit)
        .unwrap();
    let opened =
        crate::authenticate_with_options(&receivers, &senders, opts, frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, expected_rec);

    // Put the only match one entry beyond `limit`.
    frame.extend_from_within(total - RECIPIENT_ENTRY_SIZE..);
    frame[total - RECIPIENT_ENTRY_SIZE..total].fill(0);
    let mut input = frame.as_slice();
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    assert!(matches!(
        read(&mut reader, &receivers, &senders, limit),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input, &frame[total..]);

    // Full MAX_RECIPIENTS header succeeds by default and rejects immediately when s > max_recipients.
    let max_total = PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let mut max_frame = vec![0; max_total];
    max_frame[..64].copy_from_slice(&keys.cm);
    max_frame[PREFIX..PREFIX + RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
    let mut reg = region_hasher();
    reg.update(&max_frame[PREFIX..]);
    let max_fields = ManifestMetadata {
        vk_s: sender.verifying_key().clone(),
        padded_recipient_count: MAX_RECIPIENTS,
        h_r: reg.finalize(),
        chunk0: Chunk0Summary {
            len: 0,
            is_final: true,
            pad: 0,
            h_0,
            ht_root: zero,
            trailer_pk: zero,
        },
    }
    .encode();
    let sig = sign_bytes(
        &sender,
        &header_sign_message(&keys.cm, &max_fields),
        HEADER_SIG_CTX,
    )
    .unwrap();
    max_frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &max_fields, &sig));

    let opened = crate::authenticate(&receivers, &senders, max_frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, expected_rec);

    let mut input = max_frame.as_slice();
    let tighter = crate::DecryptOptions::new()
        .with_max_recipients(MAX_RECIPIENTS - 1)
        .unwrap();
    assert!(matches!(
        crate::authenticate_with_options(&receivers, &senders, tighter, &mut input),
        Err(Error::InvalidMessage)
    ));
    // Immediate rejection without draining the remaining 138 MiB of R (§6.2).
    assert_eq!(input.len(), max_total - (PREFIX + RECIPIENT_ENTRY_SIZE));
}

#[test]
fn rejected_openings_fail_immediately() {
    let v = &ENCRYPTION[0];
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    let (rec_vk, rec_dk) = v.recipient_secret(0);
    let receivers = [(&rec_vk, &rec_dk)];
    let senders = [sender.verifying_key()];
    let header = reference_header(v);
    let reject = |bytes: &[u8]| {
        assert!(matches!(
            crate::authenticate(&receivers, &senders, bytes),
            Err(Error::InvalidMessage)
        ));
    };
    for end in [0, 63, PREFIX - 1, PREFIX, header.len() - 1] {
        reject(&header[..end]);
    }
    let mut frame = header.clone();
    frame.extend_from_slice(&[42; RECIPIENT_ENTRY_SIZE + 19]);
    for pos in [0, PREFIX - 1, header.len() - 1] {
        frame[pos] ^= 1;
        reject(&frame);
        frame[pos] ^= 1;
    }

    // Sign malformed metadata_0 layouts so that only metadata checks reject.
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
    let region = v.bytes("recipient_digest");
    let h_0 = chunks::empty_chunk_hash();
    let mut bad_h_0 = h_0;
    bad_h_0[0] ^= 1;
    let zero = [0u8; WOTS_N];
    let nonzero = [1u8; WOTS_N];
    let h1 = header_len(1).unwrap();
    for (s, len_0, is_final_0, p_0, digest_0, ht_root, trailer_pk) in [
        (0, 0, true, 0, h_0, zero, zero),
        (1, CHUNK_SIZE as u32 + 1, true, 0, h_0, zero, zero),
        (1, 0, true, MAX_MESSAGE_LEN - h1 + 1, h_0, zero, zero),
        (1, 0, true, 0, bad_h_0, zero, zero),
        (1, 0, true, 0, h_0, nonzero, zero),
        (1, 0, true, 0, h_0, zero, nonzero),
        (1, 0, false, 0, h_0, nonzero, nonzero),
        (1, CHUNK_SIZE as u32, false, 1, h_0, nonzero, nonzero),
    ] {
        let fields = ManifestMetadata {
            vk_s: sender.verifying_key().clone(),
            padded_recipient_count: s,
            h_r: region,
            chunk0: Chunk0Summary {
                len: len_0,
                is_final: is_final_0,
                pad: p_0,
                h_0: digest_0,
                ht_root,
                trailer_pk,
            },
        }
        .encode();
        let sig = sign_bytes(
            &sender,
            &header_sign_message(&keys.cm, &fields),
            HEADER_SIG_CTX,
        )
        .unwrap();
        frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &fields, &sig));
        reject(&frame);
    }
}

#[test]
fn signed_padded_recipient_count_must_include_the_selected_recipient() {
    let v = &ENCRYPTION[4]; // [B, -, A] -> A is at index 2
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    let (rec_vk, rec_dk) = v.recipient_secret(2);
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
    let mut frame = reference_header(v);
    let s = 2;
    let h = PREFIX + s * RECIPIENT_ENTRY_SIZE;
    let h_0 = chunks::empty_chunk_hash();
    let zero = [0u8; WOTS_N];
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..h]);
    let fields = ManifestMetadata {
        vk_s: sender.verifying_key().clone(),
        padded_recipient_count: s,
        h_r: reg.finalize(),
        chunk0: Chunk0Summary {
            len: 0,
            is_final: true,
            pad: 0,
            h_0,
            ht_root: zero,
            trailer_pk: zero,
        },
    }
    .encode();
    let sig = sign_bytes(
        &sender,
        &header_sign_message(&keys.cm, &fields),
        HEADER_SIG_CTX,
    )
    .unwrap();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &fields, &sig));

    assert!(matches!(
        crate::authenticate(
            &[(&rec_vk, &rec_dk)],
            &[sender.verifying_key()],
            frame.as_slice()
        ),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn a_recipient_cannot_reseal_changed_metadata_without_the_senders_signature() {
    let v = &ENCRYPTION[3]; // 17-byte single-chunk message
    let sender = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"));
    let (rec_vk, rec_dk) = v.recipient_secret(0);
    let receiver = [(&rec_vk, &rec_dk)];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.verifying_key());
    let (_, mut frame) = reconstruct_reference_frame(v);
    let region = v.bytes::<64>("recipient_digest");
    let h_0 = v.bytes::<64>("h_0");
    let zero = [0u8; WOTS_N];
    let original_signature = v.bytes("signature_0");
    let senders = [sender.verifying_key()];

    for (len, pad) in [(17, 1), (16, 0)] {
        let fields = ManifestMetadata {
            vk_s: sender.verifying_key().clone(),
            padded_recipient_count: 1,
            h_r: region,
            chunk0: Chunk0Summary {
                len,
                is_final: true,
                pad,
                h_0,
                ht_root: zero,
                trailer_pk: zero,
            },
        }
        .encode();
        frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &fields, &original_signature));
        let mut output = Vec::new();
        assert!(matches!(
            crate::decrypt(&receiver, &senders, frame.as_slice(), &mut output),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());

        let sig = sign_bytes(
            &sender,
            &header_sign_message(&keys.cm, &fields),
            HEADER_SIG_CTX,
        )
        .unwrap();
        frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, &fields, &sig));
        let mut reader = FrameReader::new(frame.as_slice(), MAX_MESSAGE_LEN);
        let opened = read(&mut reader, &receiver, &senders, MAX_RECIPIENTS).unwrap();
        assert_eq!(
            opened.len_0,
            u32::from_be_bytes(fields[66..70].try_into().unwrap())
        );
        assert_eq!(
            opened.p_0,
            u64::from_be_bytes(fields[71..79].try_into().unwrap())
        );
    }
}

#[test]
fn invalid_recipients_do_not_write_a_header() {
    let sender = SigningKey256s::from_seed(&[50; 96]);
    let dk = DecapsulationKey1024::from_seed(&[50; 64]).unwrap();
    let rec = (sender.verifying_key(), dk.encapsulation_key());
    let targets = [rec, rec];
    for (recipients, extra_recipients) in [
        (&targets[..0], crate::PaddingPolicy::None),
        (&targets[..0], crate::PaddingPolicy::Extra(1)),
        (&targets[..], crate::PaddingPolicy::None),
        (&targets[..], crate::PaddingPolicy::Extra(1)),
        (
            &targets[..1],
            crate::PaddingPolicy::Extra(MAX_RECIPIENTS as u64),
        ),
        (&targets[..1], crate::PaddingPolicy::Extra(u64::MAX)),
    ] {
        let mut frame = Vec::new();
        assert!(matches!(
            crate::encrypt(
                &sender,
                recipients,
                Padding {
                    recipients: extra_recipients,
                    message: crate::PaddingPolicy::None,
                },
                io::empty(),
                &mut frame,
            ),
            Err(Error::InvalidRecipients)
        ));
        assert!(frame.is_empty());
    }
}

#[test]
fn recipient_binding_allows_shared_ek_and_rejects_misbinding_and_duplicate_targets() {
    let a_sk = SigningKey256s::from_seed(&[1; 96]);
    let b_sk = SigningKey256s::from_seed(&[2; 96]);
    let a_dk = DecapsulationKey1024::from_seed(&[1; 64]).unwrap();
    let b_dk = DecapsulationKey1024::from_seed(&[2; 64]).unwrap();
    let rec_a = (a_sk.verifying_key(), a_dk.encapsulation_key());
    // Pair A's encapsulation key with B's identity.
    let mixed = (b_sk.verifying_key(), a_dk.encapsulation_key());

    // Exact duplicate `(vk_R, ek_R)` targets must be rejected (§6.1).
    assert!(matches!(
        recipients::assign(&[rec_a, rec_a], 2),
        Err(Error::InvalidRecipients)
    ));

    // The same `ek_R` under distinct identities is allowed (§§2.1, 6.1).
    let sender = SigningKey256s::from_seed(&[3; 96]);
    let senders = [sender.verifying_key()];
    let mut shared_ek = Vec::new();
    crate::encrypt(
        &sender,
        &[rec_a, mixed],
        Padding::none(),
        b"shared ek".as_slice(),
        &mut shared_ek,
    )
    .unwrap();
    for (receiver, expected_vk) in [
        ((a_sk.verifying_key(), &a_dk), a_sk.verifying_key()),
        ((b_sk.verifying_key(), &a_dk), b_sk.verifying_key()),
    ] {
        let mut out = Vec::new();
        let matched =
            crate::decrypt(&[receiver], &senders, shared_ek.as_slice(), &mut out).unwrap();
        assert_eq!(&matched.recipient.0, expected_vk);
        assert_eq!(&matched.recipient.1, a_dk.encapsulation_key());
        assert_eq!(out, b"shared ek");
    }
    assert!(matches!(
        crate::authenticate(
            &[(b_sk.verifying_key(), &b_dk)],
            &senders,
            shared_ek.as_slice()
        ),
        Err(Error::InvalidMessage)
    ));

    // Identity misbinding: a frame addressed only to `(vk_B, ek_A)` must fail
    // for `(vk_A, dk_A)` and `(vk_B, dk_B)`.
    let mut mixed_only = Vec::new();
    crate::encrypt(
        &sender,
        &[mixed],
        Padding::none(),
        io::empty(),
        &mut mixed_only,
    )
    .unwrap();
    for receiver in [(a_sk.verifying_key(), &a_dk), (b_sk.verifying_key(), &b_dk)] {
        assert!(matches!(
            crate::authenticate(&[receiver], &senders, mixed_only.as_slice()),
            Err(Error::InvalidMessage)
        ));
    }
}

#[test]
fn subtree_rollover_and_cache_invalidation_in_seekable_reader() {
    // Exercise layer-3 (j = 64, chunk 65) and layer-2 (j = 4096, chunk 4097) subtree
    // certificate rollovers and cached_roots invalidation on the same SeekableState via
    // a virtual sparse seekable stream without allocating 64 GiB in memory.
    use crate::hypertree::{HypertreeSigner, Subtree, WotsAddr, pub_seed_of, wots_sign};
    use crate::layout::{body_len, cert_offset};

    let v = &ENCRYPTION[6];
    let cm = v.bytes("cm");
    let stream_key = v.bytes("k");
    let dem = Dem::new(&stream_key);
    let header_len_val = header_len(1).unwrap();
    let payload_len = 4097 * CHUNK_SIZE as u64 + 17;
    let total_frame = header_len_val + body_len(payload_len).unwrap() + TRAILER_SIZE as u64;

    let (mut ht, ht_root, trailer_pk) = HypertreeSigner::from_seed(Zeroizing::new([0x77; 32]), &cm);
    let (certs_0, sub_3_0) = ht.prepare_chunk(0, &dem, &cm);
    let (certs_64, sub_3_1) = ht.prepare_chunk(64, &dem, &cm);
    let (certs_4096, sub_3_64) = ht.prepare_chunk(4096, &dem, &cm);
    assert_eq!(certs_0.len(), 3);
    assert_eq!(certs_64.len(), 1);
    assert_eq!(certs_4096.len(), 2);

    let seal_chunk = |chunk_idx: u64, salt_byte: u8, is_final: bool, ct: &[u8], sub: &Subtree| {
        let salt = [salt_byte; 32];
        let meta = chunks::chunk_meta(ct.len() as u32, is_final, 0);
        let d = chunks::chunk_digest(&cm, chunk_idx, &salt, &meta, ct);
        let sig = wots_sign(
            ht.tree_seed(),
            pub_seed_of(&cm),
            WotsAddr::chunk(chunk_idx),
            &d,
        );
        let path = sub.auth_path(((chunk_idx - 1) % 64) as u8);
        chunks::seal_chunk_header(&dem, &cm, chunk_idx, &meta, &salt, &sig, &path)
    };

    // Non-final chunks 1 and 65 use zero ciphertext (served directly by OverlayStream).
    let zero_ct = vec![0u8; CHUNK_SIZE];
    let hdr_1 = seal_chunk(1, 0x11, false, &zero_ct, &sub_3_0);
    let hdr_65 = seal_chunk(65, 0x55, false, &zero_ct, &sub_3_1);

    let plain_4097 = b"layer-2 rollover!";
    let mut ct_4097 = plain_4097.to_vec();
    dem.apply_chunk(4097, &mut ct_4097);
    let hdr_4097 = seal_chunk(4097, 0x99, true, &ct_4097, &sub_3_64);
    let mut chunk_4097_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_4097.len());
    chunk_4097_bytes.extend_from_slice(&*hdr_4097);
    chunk_4097_bytes.extend_from_slice(&ct_4097);

    let d_end = chunks::trailer_digest(&cm, total_frame, payload_len);
    let trailer = chunks::seal_trailer(
        &dem,
        &cm,
        total_frame,
        payload_len,
        &ht.sign_trailer(&d_end),
    );

    let overlays: Vec<(u64, Vec<u8>)> = vec![
        (cert_offset(header_len_val, 1, 0), certs_0[0].to_vec()),
        (cert_offset(header_len_val, 2, 0), certs_0[1].to_vec()),
        (cert_offset(header_len_val, 3, 0), certs_0[2].to_vec()),
        (cert_offset(header_len_val, 3, 1), certs_64[0].to_vec()),
        (cert_offset(header_len_val, 2, 1), certs_4096[0].to_vec()),
        (cert_offset(header_len_val, 3, 64), certs_4096[1].to_vec()),
        (chunk_hdr_offset(header_len_val, 1), hdr_1.to_vec()),
        (chunk_hdr_offset(header_len_val, 65), hdr_65.to_vec()),
        (chunk_hdr_offset(header_len_val, 4097), chunk_4097_bytes),
        (total_frame - TRAILER_SIZE as u64, trailer.to_vec()),
    ];

    struct OverlayStream {
        len: u64,
        pos: u64,
        overlays: Vec<(u64, Vec<u8>)>,
    }
    impl Read for OverlayStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.len || buf.is_empty() {
                return Ok(0);
            }
            let avail = (self.len - self.pos).min(buf.len() as u64) as usize;
            let start = self.pos;
            let end = start + avail as u64;
            buf[..avail].fill(0);
            for (rstart, bytes) in &self.overlays {
                let rend = rstart + bytes.len() as u64;
                let lo = start.max(*rstart);
                let hi = end.min(rend);
                if lo < hi {
                    let dst = (lo - start) as usize;
                    let src = (lo - rstart) as usize;
                    let n = (hi - lo) as usize;
                    buf[dst..dst + n].copy_from_slice(&bytes[src..src + n]);
                }
            }
            self.pos = end;
            Ok(avail)
        }
    }
    impl io::Seek for OverlayStream {
        fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
            let next = match pos {
                io::SeekFrom::Start(n) => Some(n),
                io::SeekFrom::End(n) => self.len.checked_add_signed(n),
                io::SeekFrom::Current(n) => self.pos.checked_add_signed(n),
            };
            self.pos = next.ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            Ok(self.pos)
        }
    }

    let sender_id = SigningKey256s::from_seed(&v.bytes("sender_slh_seed"))
        .verifying_key()
        .clone();
    let (rec_vk, rec_dk) = v.recipient_secret(0);
    let rec = (rec_vk, rec_dk.encapsulation_key().clone());
    let opened = Opened {
        identities: Identities {
            sender: sender_id,
            recipient: rec,
        },
        cm,
        dem,
        padded_recipient_count: 1,
        header_len: header_len_val,
        len_0: CHUNK_SIZE as u32,
        is_final_0: false,
        p_0: 0,
        h_0: v.bytes("h_0"),
        ht_root,
        trailer_pk,
        retained: Vec::new(),
    };

    let mut expected_1 = vec![0u8; CHUNK_SIZE];
    Dem::new(&stream_key).apply_chunk(1, &mut expected_1);
    let mut expected_65 = vec![0u8; CHUNK_SIZE];
    Dem::new(&stream_key).apply_chunk(65, &mut expected_65);

    let mut stream = OverlayStream {
        len: total_frame,
        pos: 0,
        overlays,
    };
    let mut state = chunks::SeekableState::open(opened, 0, total_frame, &mut stream).unwrap();
    let mut out = chunks::ChunkBuf::sensitive(Vec::new());

    // Populate (t_1=0, t_2=0, t_3=0), roll across layer-3 to t_3=1, roll across
    // layer-2 to (t_2=1, t_3=64) (invalidating cached_roots[1..]), then roll back.
    state.read_chunk(&mut stream, 1, &mut out).unwrap();
    assert!(*out == expected_1);
    state.read_chunk(&mut stream, 65, &mut out).unwrap();
    assert!(*out == expected_65);
    state.read_chunk(&mut stream, 4097, &mut out).unwrap();
    assert_eq!(&*out, plain_4097);
    state.read_chunk(&mut stream, 65, &mut out).unwrap();
    assert!(*out == expected_65);

    // Corrupt cert(3, 1), evict cached_roots[2] by reading chunk 1 on the same
    // SeekableState, and verify reloading chunk 65 rejects the corrupted cert.
    stream.overlays[3].1[0] ^= 1;
    state.read_chunk(&mut stream, 1, &mut out).unwrap();
    assert!(*out == expected_1);
    assert!(matches!(
        state.read_chunk(&mut stream, 65, &mut out),
        Err(Error::InvalidMessage)
    ));

    // Corrupt cert(2, 1) and verify rolling across layer-2 rejects on the same state.
    stream.overlays[4].1[0] ^= 1;
    assert!(matches!(
        state.read_chunk(&mut stream, 4097, &mut out),
        Err(Error::InvalidMessage)
    ));
    let _ = seal_subtree_cert;
}
