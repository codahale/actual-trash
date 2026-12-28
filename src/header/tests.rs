use std::io::{self, Cursor, Read};

mod properties;

use verified_garbage::hashes::sha3::Shake256;

use super::*;
use crate::{
    CHUNK_SIZE, chunks,
    layout::{
        CHUNK_HEADER_SIZE, MIN_PADDED_RECIPIENTS, TRAILER_SIZE, body_len, chunk_count,
        chunk_offset, padding_len, padme,
    },
    signcryption::FrameReader,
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
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    assert_eq!(sender.verifying_key().as_bytes(), &v.bytes::<2592>("vk_s"));
    assert_eq!(sender_id.as_bytes(), &v.bytes::<64>("id_s"));
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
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
    let chunk_n = chunk_count(length);
    let ephem_vk = VerifyingKey87::from_bytes(&v.bytes("ephem_vk"));

    let padding = v.u64("padding_length");
    let ephem_id = pkh_mldsa(&ephem_vk);
    let header_msg = header_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        v.padded_recipient_count() as u16,
        &region_digest,
        &ephem_id,
    );
    assert_eq!(header_msg, v.bytes("header_msg"));
    assert_eq!(
        *seal_manifest(
            &keys,
            sender.verifying_key(),
            v.padded_recipient_count() as u16,
            &region_digest,
            &ephem_vk,
            &v.bytes("header_sig"),
        ),
        v.bytes_at::<MANIFEST_SIZE>("header", 64)
    );

    let mut body = Vec::new();
    for i in 0..chunk_n {
        let start = (i as usize) * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(file.len());
        let mut ct_i = file[start..end].to_vec();
        dem.apply_chunk(i, &mut ct_i);
        let is_final = i == chunk_n - 1;
        let meta_i = chunks::chunk_meta(ct_i.len() as u32, is_final);
        assert_eq!(meta_i, v.bytes(&format!("chunk_meta_{i}")));
        let d_i = chunks::chunk_digest(&keys.cm, i, &meta_i, &ct_i);
        assert_eq!(d_i, v.bytes(&format!("chunk_d_{i}")));
        let sig_i = v.bytes(&format!("chunk_sig_{i}"));
        let hdr_i = chunks::seal_chunk_header(&dem, &keys.cm, i, &meta_i, &sig_i);
        assert_eq!(*hdr_i, v.bytes(&format!("chunk_hdr_{i}")));
        body.extend_from_slice(&*hdr_i);
        body.extend_from_slice(&ct_i);
    }
    assert_eq!(Sha512::digest(&body), v.bytes("body_sha512"));

    let mut pad_bytes = vec![0u8; padding as usize];
    if !pad_bytes.is_empty() {
        let mut shake = Shake256::new();
        shake.update(b"padding");
        shake.update(length.to_string().as_bytes());
        shake.finalize(&mut pad_bytes);
    }
    assert_eq!(Sha512::digest(&pad_bytes), v.bytes("padding_sha512"));
    let mut pad_h = chunks::padding_hasher(&keys.cm);
    pad_h.update(&pad_bytes);
    let h_pad = pad_h.finalize();
    assert_eq!(h_pad, v.bytes("padding_digest"));

    let mut frame = Vec::with_capacity(v.message_len() as usize);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&pad_bytes);

    let sig_end = v.bytes("trailer_sig");
    let trailer = chunks::seal_trailer(&dem, &keys.cm, length, &h_pad, &sig_end);
    assert_eq!(*trailer, v.bytes("trailer"));
    frame.extend_from_slice(&*trailer);

    assert_eq!(frame.len() as u64, v.message_len());
    assert_eq!(Sha512::digest(&frame), v.bytes("message_sha512"));
    (file, frame)
}

#[test]
fn reference_messages() {
    for v in ENCRYPTION {
        let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
        let sender_id = Identity::from(sender.verifying_key());
        let (file, frame) = reconstruct_reference_frame(&v);
        let senders = [sender_id];
        for i in v.recipient_indices() {
            let (rec_id, rec_dk) = v.recipient_secret(i);
            let expected_recipient = (rec_id, rec_dk.encapsulation_key().clone());
            let receivers = [(rec_id, &rec_dk)];
            let verified = crate::authenticate(&receivers, &senders, frame.as_slice()).unwrap();
            assert_eq!(verified.identities.sender, *sender.verifying_key());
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
    let sender = SigningKey87::from_seed(&v8.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (_, frame8) = reconstruct_reference_frame(v8);
    // Pass A (slot 3) before A2 (slot 2) to prove wire order wins over local key order.
    let (a_id, dk_a) = v8.recipient_secret(3);
    let (a2_id, dk_a2) = v8.recipient_secret(2);
    assert_eq!(a_id, a2_id);
    let expected_a2 = (a_id, dk_a2.encapsulation_key().clone());
    let auth = crate::authenticate(
        &[(a_id, &dk_a), (a_id, &dk_a2)],
        &[sender_id],
        frame8.as_slice(),
    )
    .unwrap();
    assert_eq!(auth.identities.recipient, expected_a2);
}

#[test]
fn reject_context_exchange_and_ephemeral_signature_vectors() {
    let v0 = &ENCRYPTION[0];
    let sender = SigningKey87::from_seed(&v0.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (rec_id, rec_dk) = v0.recipient_secret(0);
    let senders = [sender_id];
    let receivers = [(rec_id, &rec_dk)];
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

    // Identity misbinding: valid frame addressed to (id_B, ek_A) must fail for (id_A, dk_A).
    let misbound = REJECT.bytes_vec("misbound_frame");
    assert!(matches!(
        crate::authenticate(&receivers, &senders, misbound.as_slice()),
        Err(Error::InvalidMessage)
    ));

    // Message 16777217: chunk_hdr_1 with wrong index or wrong context, and trailer with wrong context or key.
    let v1 = &ENCRYPTION[6];
    let (file1, frame1) = reconstruct_reference_frame(v1);
    let body_off = v1.u64("body_offset");
    let chunk1_hdr_off = chunk_offset(body_off, 1) as usize;
    for field in ["chunk_hdr_wrong_idx", "chunk_hdr_trailer_ctx"] {
        let mut bad_chunk = frame1.clone();
        bad_chunk[chunk1_hdr_off..chunk1_hdr_off + CHUNK_HEADER_SIZE]
            .copy_from_slice(&REJECT.bytes::<CHUNK_HEADER_SIZE>(field));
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
    }

    for field in ["trailer_chunk_ctx", "trailer_sender_key"] {
        let mut bad_trailer = frame1.clone();
        let trailer_off = bad_trailer.len() - TRAILER_SIZE;
        bad_trailer[trailer_off..].copy_from_slice(&REJECT.bytes::<TRAILER_SIZE>(field));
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
}

#[test]
fn random_assignment_and_streaming_round_trip() {
    let sender = SigningKey87::from_seed(&[21; 32]).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let r0_sk = SigningKey87::from_seed(&[22; 32]).unwrap();
    let r1_sk = SigningKey87::from_seed(&[23; 32]).unwrap();
    let r0_id = Identity::from(r0_sk.verifying_key());
    let r1_id = Identity::from(r1_sk.verifying_key());
    let r0_dk = DecapsulationKey1024::from_seed(&[22; 64]).unwrap();
    let r1_dk = DecapsulationKey1024::from_seed(&[23; 64]).unwrap();
    let receivers = [(r0_id, &r0_dk), (r1_id, &r1_dk)];
    let recipients = [
        (r0_id, r0_dk.encapsulation_key()),
        (r1_id, r1_dk.encapsulation_key()),
    ];
    let mut frame = b"prefix".to_vec();
    let base = frame.len();
    crate::encrypt(&sender, &recipients, b"hello".as_slice(), &mut frame).unwrap();
    assert_eq!(&frame[..base], b"prefix");
    let message = &frame[base..];
    let expected_total = padme(
        header_len(MIN_PADDED_RECIPIENTS).unwrap() + body_len(5).unwrap() + TRAILER_SIZE as u64,
    );
    assert_eq!(message.len() as u64, expected_total);

    for (receiver, &(exp_id, exp_ek)) in receivers.iter().zip(&recipients) {
        let (first, rest) = message.split_at(PREFIX + 17);
        let mut reader = first.chain(rest);
        let opened = read(
            &mut reader,
            std::slice::from_ref(receiver),
            &[r0_id, sender_id],
        )
        .unwrap();
        assert_eq!(opened.identities.recipient, (exp_id, exp_ek.clone()));
        assert_eq!(opened.identities.sender, *sender.verifying_key());
        assert_eq!(opened.padded_recipient_count, MIN_PADDED_RECIPIENTS);
        let mut stream =
            FrameReader::new(reader, crate::MAX_MESSAGE_LEN).with_retained(opened.retained.clone());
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
    let sender = SigningKey87::from_seed(&[30; 32]).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let ids: Vec<_> = (0u8..4)
        .map(|i| {
            Identity::from(
                SigningKey87::from_seed(&[31 + i; 32])
                    .unwrap()
                    .verifying_key(),
            )
        })
        .collect();
    let dks: Vec<_> = (0u8..33)
        .map(|i| DecapsulationKey1024::from_seed(&[100 + i; 64]).unwrap())
        .collect();
    let targets: Vec<_> = (0..33)
        .map(|i| (ids[i % 4], dks[i].encapsulation_key()))
        .collect();
    let senders = [sender_id];
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut frame = Vec::new();
        writer.install(|| {
            crate::encrypt(&sender, &targets, b"body".as_slice(), &mut frame).unwrap();
        });
        reader.install(|| {
            for i in 0..33 {
                let mut out = Vec::new();
                let matched = crate::decrypt(
                    &[(ids[i % 4], &dks[i])],
                    &senders,
                    frame.as_slice(),
                    &mut out,
                )
                .unwrap();
                assert_eq!(
                    matched.recipient,
                    (ids[i % 4], dks[i].encapsulation_key().clone())
                );
                assert_eq!(out, b"body");
            }
        });
    }
}

#[test]
fn discovery_excludes_body_bytes_from_the_region_hash() {
    let sender = SigningKey87::from_seed(&[40; 32]).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let k0_id = Identity::from(SigningKey87::from_seed(&[41; 32]).unwrap().verifying_key());
    let k1_id = Identity::from(SigningKey87::from_seed(&[42; 32]).unwrap().verifying_key());
    let k0_dk = DecapsulationKey1024::from_seed(&[41; 64]).unwrap();
    let k1_dk = DecapsulationKey1024::from_seed(&[42; 64]).unwrap();
    let keys = [(k0_id, &k0_dk), (k1_id, &k1_dk)];
    let targets = [
        (k0_id, k0_dk.encapsulation_key()),
        (k1_id, k1_dk.encapsulation_key()),
    ];
    let senders = [sender_id];
    let mut frame = Vec::new();
    crate::encrypt(
        &sender,
        &targets,
        io::repeat(42).take((8 * RECIPIENT_ENTRY_SIZE) as u64),
        &mut frame,
    )
    .unwrap();

    let first = read(&mut frame.as_slice(), &keys, &senders).unwrap();
    let second = if first.identities.recipient == (k0_id, k0_dk.encapsulation_key().clone()) {
        &keys[1..]
    } else {
        &keys[..1]
    };
    let mut input = frame.as_slice();
    let opened = read(&mut input, second, &senders).unwrap();
    let body = &frame[PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE..];
    // Batch 1 reads slot 0; batch 2 reads slots 1..9 (7 remaining header entries + 1 body entry).
    assert_eq!(opened.retained, &body[..RECIPIENT_ENTRY_SIZE]);
    assert_eq!(input, &body[RECIPIENT_ENTRY_SIZE..]);
}

#[test]
fn wire_order_precedes_identity_order() {
    // ENCRYPTION[4] = 16777215 with 8 entries [B, -, A, -, -, -, -, -].
    let v = &ENCRYPTION[4];
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (b_id, b_dk) = v.recipient_secret(0);
    let (a_id, a_dk) = v.recipient_secret(2);
    let b_rec = (b_id, b_dk.encapsulation_key().clone());
    let a_rec = (a_id, a_dk.encapsulation_key().clone());
    let receivers = [(a_id, &a_dk), (b_id, &b_dk)]; // A listed first, B is at index 0 in wire order.
    let senders = [sender_id, sender_id];
    let mut header = reference_header(v);
    let body_offset = PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    assert_eq!(header.len(), body_offset);

    for split in [
        PREFIX + RECIPIENT_ENTRY_SIZE,
        PREFIX + RECIPIENT_ENTRY_SIZE + 7,
        header.len(),
    ] {
        let (first, rest) = header.split_at(split);
        let opened = read(&mut first.chain(rest), &receivers, &senders).unwrap();
        assert_eq!(opened.identities.recipient, b_rec);
        assert!(opened.retained.is_empty());
    }

    let (first, rest) = header.split_at(PREFIX + 2 * RECIPIENT_ENTRY_SIZE + 7);
    let opened = read(&mut first.chain(rest), &receivers[..1], &senders).unwrap();
    assert_eq!(opened.identities.recipient, a_rec);

    struct Paused;
    impl Read for Paused {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read past the opening")
        }
    }
    read(&mut header.as_slice().chain(Paused), &receivers, &senders).unwrap();

    // An unacceptable sender halts search at the first matching entry without
    // scanning remaining entries (§6.2).
    let wrong_sender = Identity::from(SigningKey87::from_seed(&[99; 32]).unwrap().verifying_key());
    assert!(matches!(
        read(
            &mut header[..PREFIX + RECIPIENT_ENTRY_SIZE].chain(Paused),
            &receivers,
            &[wrong_sender],
        ),
        Err(Error::InvalidMessage)
    ));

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
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let senders = [sender_id];
    let (rec_id, rec_dk) = v.recipient_secret(0);
    let expected_rec = (rec_id, rec_dk.encapsulation_key().clone());
    let receivers = [(rec_id, &rec_dk)];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let dem = Dem::new(&keys.stream);
    let (_, ref_frame0) = reconstruct_reference_frame(v);
    let empty_body = &ref_frame0[v.u64("body_offset") as usize
        ..v.u64("body_offset") as usize + v.u64("body_length") as usize];
    let ephem = SigningKey87::from_seed(&v.bytes("ephem_seed")).unwrap();
    let ephem_vk = ephem.verifying_key();
    let ephem_id = pkh_mldsa(ephem_vk);
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);

    let header_size = PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let pad = padding_len(header_size as u64 + empty_body.len() as u64 + TRAILER_SIZE as u64);
    let mut frame = vec![0; header_size];
    frame[..64].copy_from_slice(&keys.cm);
    frame[header_size - RECIPIENT_ENTRY_SIZE..].copy_from_slice(&entry);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..]);
    let h_r = reg.finalize();
    let s_u16 = MAX_RECIPIENTS as u16;
    let sig_msg = header_sign_message(&keys.cm, sender_id.as_bytes(), s_u16, &h_r, &ephem_id);
    let sig = sign_bytes(&sender, &sig_msg, HEADER_SIG_CTX).unwrap();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        s_u16,
        &h_r,
        ephem_vk,
        &sig,
    ));
    frame.extend_from_slice(empty_body);
    let h_pad = chunks::write_padding(&mut frame, &keys.cm, pad).unwrap();
    let trailer_msg = chunks::trailer_sign_message(&keys.cm, 0, &h_pad);
    let sig_end = sign_bytes(&ephem, &trailer_msg, chunks::TRAILER_SIG_CTX).unwrap();
    let trailer = chunks::seal_trailer(&dem, &keys.cm, 0, &h_pad, &sig_end);
    frame.extend_from_slice(&*trailer);

    let opened = crate::authenticate(&receivers, &senders, frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, expected_rec);

    // Put the only match one entry beyond `MAX_RECIPIENTS`.
    let mut beyond = frame[..header_size].to_vec();
    beyond.extend_from_within(header_size - RECIPIENT_ENTRY_SIZE..);
    beyond[header_size - RECIPIENT_ENTRY_SIZE..header_size].fill(0);
    let mut input = beyond.as_slice();
    assert!(matches!(
        read(&mut input, &receivers, &senders),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input, &beyond[header_size..]);
}

#[test]
fn rejected_openings_fail_immediately() {
    let v = &ENCRYPTION[0];
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (rec_id, rec_dk) = v.recipient_secret(0);
    let receivers = [(rec_id, &rec_dk)];
    let senders = [sender_id];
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

    // Sign malformed manifest_meta layouts so that only metadata checks reject.
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let region = v.bytes("recipient_digest");
    let ephem_vk = VerifyingKey87::from_bytes(&v.bytes("ephem_vk"));
    let ephem_id = pkh_mldsa(&ephem_vk);
    for s in [
        0u16,
        1,
        7,
        9,
        MAX_RECIPIENTS as u16 - 1,
        MAX_RECIPIENTS as u16 + 1,
    ] {
        let sig_msg = header_sign_message(&keys.cm, sender_id.as_bytes(), s, &region, &ephem_id);
        let sig = sign_bytes(&sender, &sig_msg, HEADER_SIG_CTX).unwrap();
        frame[64..PREFIX].copy_from_slice(&*seal_manifest(
            &keys,
            sender.verifying_key(),
            s,
            &region,
            &ephem_vk,
            &sig,
        ));
        reject(&frame);
    }
}

#[test]
fn signed_padded_recipient_count_must_include_the_selected_recipient() {
    let v = &ENCRYPTION[0];
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (rec_id, rec_dk) = v.recipient_secret(0);
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let s = MIN_PADDED_RECIPIENTS;
    let h = PREFIX + s * RECIPIENT_ENTRY_SIZE;
    // Place the matching entry at index `s` (just outside the signed `s`-entry region).
    let mut frame = vec![0; h + RECIPIENT_ENTRY_SIZE];
    frame[..64].copy_from_slice(&keys.cm);
    frame[h..h + RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..h]);
    let h_r = reg.finalize();
    let ephem_vk = VerifyingKey87::from_bytes(&v.bytes("ephem_vk"));
    let ephem_id = pkh_mldsa(&ephem_vk);
    let sig_msg = header_sign_message(&keys.cm, sender_id.as_bytes(), s as u16, &h_r, &ephem_id);
    let sig = sign_bytes(&sender, &sig_msg, HEADER_SIG_CTX).unwrap();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        s as u16,
        &h_r,
        &ephem_vk,
        &sig,
    ));

    assert!(matches!(
        crate::authenticate(&[(rec_id, &rec_dk)], &[sender_id], frame.as_slice()),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn a_recipient_cannot_reseal_changed_metadata_without_the_senders_signature() {
    let v = &ENCRYPTION[2]; // 17-byte message
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let idx = v.recipient_indices().next().unwrap();
    let (rec_id, rec_dk) = v.recipient_secret(idx);
    let receiver = [(rec_id, &rec_dk)];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let (_, mut frame) = reconstruct_reference_frame(v);
    let region = v.bytes::<64>("recipient_digest");
    let mut altered_ephem_bytes = v.bytes::<MLDSA_PUBLIC_KEY_SIZE>("ephem_vk");
    altered_ephem_bytes[0] ^= 1;
    let altered_ephem_vk = VerifyingKey87::from_bytes(&altered_ephem_bytes);
    let original_signature = v.bytes("header_sig");
    let senders = [sender_id];

    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        MIN_PADDED_RECIPIENTS as u16,
        &region,
        &altered_ephem_vk,
        &original_signature,
    ));
    let mut output = Vec::new();
    assert!(matches!(
        crate::decrypt(&receiver, &senders, frame.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    ));
    assert!(output.is_empty());

    let ephem_id = pkh_mldsa(&altered_ephem_vk);
    let sig_msg = header_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        MIN_PADDED_RECIPIENTS as u16,
        &region,
        &ephem_id,
    );
    let sig = sign_bytes(&sender, &sig_msg, HEADER_SIG_CTX).unwrap();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        MIN_PADDED_RECIPIENTS as u16,
        &region,
        &altered_ephem_vk,
        &sig,
    ));
    let opened = read(&mut frame.as_slice(), &receiver, &senders).unwrap();
    assert_eq!(opened.ephem_vk.verifying_key(), &altered_ephem_vk);
}

#[test]
fn invalid_recipients_do_not_write_a_header() {
    let sender = SigningKey87::from_seed(&[50; 32]).unwrap();
    let dk = DecapsulationKey1024::from_seed(&[50; 64]).unwrap();
    let rec = (
        Identity::from(sender.verifying_key()),
        dk.encapsulation_key(),
    );
    let targets = [rec, rec];
    for recipients in [&targets[..0], &targets[..]] {
        let mut frame = Vec::new();
        assert!(matches!(
            crate::encrypt(&sender, recipients, io::empty(), &mut frame),
            Err(Error::InvalidRecipients)
        ));
        assert!(frame.is_empty());
    }
}

#[test]
fn recipient_binding_allows_shared_ek_and_rejects_misbinding_and_duplicate_targets() {
    let a_sk = SigningKey87::from_seed(&[1; 32]).unwrap();
    let b_sk = SigningKey87::from_seed(&[2; 32]).unwrap();
    let a_id = Identity::from(a_sk.verifying_key());
    let b_id = Identity::from(b_sk.verifying_key());
    let a_dk = DecapsulationKey1024::from_seed(&[1; 64]).unwrap();
    let b_dk = DecapsulationKey1024::from_seed(&[2; 64]).unwrap();
    let rec_a = (a_id, a_dk.encapsulation_key());
    // Pair A's encapsulation key with B's identity.
    let mixed = (b_id, a_dk.encapsulation_key());

    // Exact duplicate `(id_R, ek_R)` targets must be rejected (§6.1).
    assert!(matches!(
        recipients::assign(&[rec_a, rec_a], MIN_PADDED_RECIPIENTS),
        Err(Error::InvalidRecipients)
    ));

    // The same `ek_R` under distinct identities is allowed (§§2.1, 6.1).
    let sender = SigningKey87::from_seed(&[3; 32]).unwrap();
    let senders = [Identity::from(sender.verifying_key())];
    let mut shared_ek = Vec::new();
    crate::encrypt(
        &sender,
        &[rec_a, mixed],
        b"shared ek".as_slice(),
        &mut shared_ek,
    )
    .unwrap();
    for (receiver, expected_id) in [((a_id, &a_dk), a_id), ((b_id, &a_dk), b_id)] {
        let mut out = Vec::new();
        let matched =
            crate::decrypt(&[receiver], &senders, shared_ek.as_slice(), &mut out).unwrap();
        assert_eq!(matched.recipient.0, expected_id);
        assert_eq!(&matched.recipient.1, a_dk.encapsulation_key());
        assert_eq!(out, b"shared ek");
    }
    assert!(matches!(
        crate::authenticate(&[(b_id, &b_dk)], &senders, shared_ek.as_slice()),
        Err(Error::InvalidMessage)
    ));

    // Identity misbinding: a frame addressed only to `(id_B, ek_A)` must fail
    // for `(id_A, dk_A)` and `(id_B, dk_B)`.
    let mut mixed_only = Vec::new();
    crate::encrypt(&sender, &[mixed], io::empty(), &mut mixed_only).unwrap();
    for receiver in [(a_id, &a_dk), (b_id, &b_dk)] {
        assert!(matches!(
            crate::authenticate(&[receiver], &senders, mixed_only.as_slice()),
            Err(Error::InvalidMessage)
        ));
    }
}

#[test]
fn large_offset_seekable_reads_and_corruption_rejection() {
    // Exercise O(1) linear-offset seekable reads across distant chunk indices
    // (0, 64, 4096) on a virtual sparse stream without allocating 64 GiB.
    let v = &ENCRYPTION[6];
    let cm = v.bytes("cm");
    let stream_key = v.bytes("k");
    let dem = Dem::new(&stream_key);
    let header_len_val = header_len(MIN_PADDED_RECIPIENTS).unwrap();
    let payload_len = 4096 * CHUNK_SIZE as u64 + 17;
    let total_frame = padme(header_len_val + body_len(payload_len).unwrap() + TRAILER_SIZE as u64);

    let ephem = SigningKey87::from_seed(&[0x77; 32]).unwrap().prepare();

    let seal_chunk = |chunk_idx: u64, is_final: bool, ct: &[u8]| {
        let meta = chunks::chunk_meta(ct.len() as u32, is_final);
        let d = chunks::chunk_digest(&cm, chunk_idx, &meta, ct);
        let msg = chunks::chunk_sign_message(&cm, chunk_idx, &meta, &d);
        let sig = crate::keys::sign_prepared(&ephem, &msg, chunks::CHUNK_SIG_CTX).unwrap();
        chunks::seal_chunk_header(&dem, &cm, chunk_idx, &meta, &sig)
    };

    let zero_ct = vec![0u8; CHUNK_SIZE];
    let hdr_0 = seal_chunk(0, false, &zero_ct);
    let hdr_64 = seal_chunk(64, false, &zero_ct);

    let plain_4096 = b"chunk 4096 seeks!";
    let mut ct_4096 = plain_4096.to_vec();
    dem.apply_chunk(4096, &mut ct_4096);
    let hdr_4096 = seal_chunk(4096, true, &ct_4096);
    let mut chunk_4096_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_4096.len());
    chunk_4096_bytes.extend_from_slice(&*hdr_4096);
    chunk_4096_bytes.extend_from_slice(&ct_4096);

    let h_pad = [0u8; 64];
    let trailer_msg = chunks::trailer_sign_message(&cm, payload_len, &h_pad);
    let trailer_sig =
        crate::keys::sign_prepared(&ephem, &trailer_msg, chunks::TRAILER_SIG_CTX).unwrap();
    let trailer = chunks::seal_trailer(&dem, &cm, payload_len, &h_pad, &trailer_sig);

    let overlays: Vec<(u64, Vec<u8>)> = vec![
        (chunk_offset(header_len_val, 0), hdr_0.to_vec()),
        (chunk_offset(header_len_val, 64), hdr_64.to_vec()),
        (chunk_offset(header_len_val, 4096), chunk_4096_bytes),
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

    let sender_vk = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed"))
        .unwrap()
        .verifying_key()
        .clone();
    let (rec_id, rec_dk) = v.recipient_secret(0);
    let rec = (rec_id, rec_dk.encapsulation_key().clone());
    let opened = Opened {
        identities: Identities {
            sender: sender_vk,
            recipient: rec,
        },
        cm,
        dem,
        padded_recipient_count: MIN_PADDED_RECIPIENTS,
        header_len: header_len_val,
        ephem_vk: Box::new(ephem.signing_key().verifying_key().clone().prepare()),
        retained: Vec::new(),
    };

    let mut expected_0 = vec![0u8; CHUNK_SIZE];
    Dem::new(&stream_key).apply_chunk(0, &mut expected_0);
    let mut expected_64 = vec![0u8; CHUNK_SIZE];
    Dem::new(&stream_key).apply_chunk(64, &mut expected_64);

    let mut stream = OverlayStream {
        len: total_frame,
        pos: 0,
        overlays,
    };
    let (_, mut state) = chunks::SeekableState::open(opened, 0, total_frame, &mut stream).unwrap();
    let mut out = chunks::ChunkBuf::sensitive(Vec::new());

    state.read_chunk(&mut stream, 0, &mut out).unwrap();
    assert!(*out == expected_0);
    state.read_chunk(&mut stream, 64, &mut out).unwrap();
    assert!(*out == expected_64);
    state.read_chunk(&mut stream, 4096, &mut out).unwrap();
    assert_eq!(&*out, plain_4096);
    state.read_chunk(&mut stream, 64, &mut out).unwrap();
    assert!(*out == expected_64);

    // Corrupt chunk 64's header and verify reloading rejects it.
    stream.overlays[1].1[0] ^= 1;
    assert!(matches!(
        state.read_chunk(&mut stream, 64, &mut out),
        Err(Error::InvalidMessage)
    ));
}
