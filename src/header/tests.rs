use std::io::{self, Cursor, Read};

mod properties;

use verified_garbage::hashes::sha3::Shake256;

use super::*;
use crate::{
    CHUNK_SIZE, chunks,
    dem::TreeCipher,
    digest::{self, Hash, NODE_SIZE, TreeDomain},
    keys::sign_bytes,
    layout::{
        CHUNK_HEADER_SIZE, MIN_PADDED_RECIPIENTS, TRAILER_SIZE, body_len, chunk_count,
        chunk_offset, node_location, padding_len, padme,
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
    let s_u16 = v.padded_recipient_count() as u16;
    let padding = v.u64("padding_length");

    assert_eq!(
        *seal_manifest(&keys, sender.verifying_key(), s_u16, &region_digest),
        v.bytes_at::<MANIFEST_SIZE>("header", 64)
    );

    let header_len_val = header.len() as u64;
    assert_eq!(header_len_val, v.u64("body_offset"));
    let mut body = Vec::new();
    let mut tree = digest::Tree::new(TreeDomain::BODY, &keys.cm);
    let mut tree_cipher = TreeCipher::default();
    let mut node_idx = 0u64;

    let mut emit_node = |body: &mut Vec<u8>, pair: &[Hash; 2]| {
        assert_eq!(
            header_len_val + body.len() as u64,
            v.u64(&format!("node_offset_{node_idx}"))
        );
        let mut ct_pair = *pair;
        tree_cipher.apply_node(&dem, node_idx, &mut ct_pair);
        assert_eq!(
            ct_pair.as_flattened(),
            &v.bytes::<{ NODE_SIZE as usize }>(&format!("node_ct_{node_idx}"))
        );
        body.extend_from_slice(ct_pair.as_flattened());
        node_idx += 1;
    };

    for i in 0..chunk_n {
        let (hdr_key, body_key) = dem.chunk_keys(i);
        assert_eq!(*hdr_key, v.bytes(&format!("chunk_hdr_key_{i}")));
        assert_eq!(*body_key, v.bytes(&format!("chunk_body_key_{i}")));
        assert_eq!(
            header_len_val + body.len() as u64,
            v.u64(&format!("chunk_offset_{i}"))
        );
        assert_eq!(
            chunk_offset(header_len_val, i),
            v.u64(&format!("chunk_offset_{i}"))
        );

        let start = (i as usize) * CHUNK_SIZE;
        let end = (start + CHUNK_SIZE).min(file.len());
        let mut ct_i = file[start..end].to_vec();
        dem.apply_chunk(i, &mut ct_i);
        let is_final = i == chunk_n - 1;
        let meta_i = chunks::chunk_meta(ct_i.len() as u32, is_final);
        assert_eq!(meta_i, v.bytes(&format!("chunk_meta_{i}")));
        let hdr_i = chunks::seal_chunk_header(&dem, &keys.cm, i, &meta_i);
        assert_eq!(hdr_i, v.bytes(&format!("chunk_hdr_{i}")));
        body.extend_from_slice(&hdr_i);
        body.extend_from_slice(&ct_i);

        if length > 0 {
            let d_i = TreeDomain::BODY.leaf(&keys.cm, i, &ct_i);
            assert_eq!(d_i, v.bytes(&format!("chunk_d_{i}")));
            tree.push(d_i, |pair| {
                emit_node(&mut body, pair);
                Ok(())
            })
            .unwrap();
        }
    }
    let body_root = tree
        .root(|pair| {
            emit_node(&mut body, pair);
            Ok(())
        })
        .unwrap();
    assert_eq!(node_idx, v.u64("nodes"));
    assert_eq!(body_root, v.bytes("body_root"));
    assert_eq!(body.len() as u64, v.u64("body_length"));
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

    let msg_transcript = chunks::message_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        s_u16,
        &region_digest,
        length,
        &body_root,
        &h_pad,
    );
    assert_eq!(msg_transcript, v.bytes("msg_transcript"));
    assert_eq!(*dem.trailer_key(), v.bytes("trailer_key"));

    let mut frame = Vec::with_capacity(v.message_len() as usize);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);
    frame.extend_from_slice(&pad_bytes);

    let sig_end = v.bytes("trailer_sig");
    let trailer = chunks::seal_trailer(&dem, &keys.cm, length, &body_root, &h_pad, &sig_end);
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
fn reject_context_exchange_and_inline_tree_vectors() {
    use std::io::{BufRead, Seek, SeekFrom};

    let v0 = &ENCRYPTION[0];
    let sender = SigningKey87::from_seed(&v0.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let (rec_id, rec_dk) = v0.recipient_secret(0);
    let senders = [sender_id];
    let receivers = [(rec_id, &rec_dk)];
    let (_, frame0) = reconstruct_reference_frame(v0);

    // Trailer signed under sig:detached or with a non-BodyEmpty root for L = 0 must reject.
    for field in ["trailer_detached_ctx", "trailer_wrong_empty_root"] {
        let mut bad = frame0.clone();
        let trailer_off = bad.len() - TRAILER_SIZE;
        bad[trailer_off..].copy_from_slice(&REJECT.bytes::<TRAILER_SIZE>(field));
        assert!(matches!(
            crate::authenticate(&receivers, &senders, bad.as_slice()),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            crate::decrypt_reader(&receivers, &senders, Cursor::new(bad.as_slice())),
            Err(Error::InvalidMessage)
        ));
        let mut out = Vec::new();
        assert!(matches!(
            crate::decrypt(&receivers, &senders, bad.as_slice(), &mut out),
            Err(Error::InvalidMessage)
        ));
    }

    // Identity misbinding: valid frame addressed to (id_B, ek_A) must fail for (id_A, dk_A).
    let misbound = REJECT.bytes_vec("misbound_frame");
    assert!(matches!(
        crate::authenticate(&receivers, &senders, misbound.as_slice()),
        Err(Error::InvalidMessage)
    ));

    // Message 1048577 (2 chunks, 1 power-of-two inline node): corrupting node 0 rejects.
    let v1 = &ENCRYPTION[6];
    let (_, frame1) = reconstruct_reference_frame(v1);
    let node0_off = v1.u64("node_offset_0") as usize;
    let mut bad_node = frame1.clone();
    bad_node[node0_off] ^= 1;
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad_node.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad_node.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    let (_, mut reader) =
        crate::decrypt_reader(&receivers, &senders, Cursor::new(bad_node.as_slice())).unwrap();
    assert_eq!(
        reader.fill_buf().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );

    // Message 2097153 (3 chunks, node 0 covers [0..2), right-spine node 1 is root [0..3)):
    // corrupting node 0 rejects chunks 0 and 1 while chunk 2 still decrypts cleanly;
    // corrupting right-spine node 1 rejects every chunk.
    let v2 = &ENCRYPTION[8];
    let (file2, frame2) = reconstruct_reference_frame(v2);
    let (r2_id, r2_dk) = v2.recipient_secret(0);
    let rec2 = [(r2_id, &r2_dk)];
    let n0_off = v2.u64("node_offset_0") as usize;
    let n1_off = v2.u64("node_offset_1") as usize;

    let mut bad_n0 = frame2.clone();
    bad_n0[n0_off] ^= 1;
    assert!(matches!(
        crate::authenticate(&rec2, &senders, bad_n0.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let (_, mut reader) =
        crate::decrypt_reader(&rec2, &senders, Cursor::new(bad_n0.as_slice())).unwrap();
    for chunk in [0u64, 1] {
        reader
            .seek(SeekFrom::Start(chunk * CHUNK_SIZE as u64))
            .unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
    reader.seek(SeekFrom::Start(2 * CHUNK_SIZE as u64)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), &file2[2 * CHUNK_SIZE..]);

    let mut bad_n1 = frame2.clone();
    bad_n1[n1_off] ^= 1;
    assert!(matches!(
        crate::authenticate(&rec2, &senders, bad_n1.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let (_, mut reader) =
        crate::decrypt_reader(&rec2, &senders, Cursor::new(bad_n1.as_slice())).unwrap();
    for chunk in [0u64, 1, 2] {
        reader
            .seek(SeekFrom::Start(chunk * CHUNK_SIZE as u64))
            .unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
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
        assert_eq!(opened.padded_recipient_count, MIN_PADDED_RECIPIENTS as u16);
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
    let header_len = PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let body = &frame[header_len..];
    // The second batch has room for seven header entries and one entry of body bytes.
    for available in [0, 1, RECIPIENT_ENTRY_SIZE - 1, body.len()] {
        let mut input = &frame[..header_len + available];
        let opened = read(&mut input, second, &senders).unwrap();
        let retained = available.min(RECIPIENT_ENTRY_SIZE);
        assert_eq!(opened.retained, &body[..retained]);
        assert_eq!(input, &body[retained..available]);
    }
}

#[test]
fn wire_order_precedes_identity_order() {
    // ENCRYPTION[4] = 1048575 with 8 entries [B, -, A, -, -, -, -, -].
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
    let empty_root = TreeDomain::BODY.empty(&keys.cm);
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
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(&keys, sender.verifying_key(), s_u16, &h_r));
    frame.extend_from_slice(empty_body);
    let h_pad = chunks::write_padding(&mut frame, &keys.cm, pad).unwrap();
    let trailer_msg = chunks::message_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        s_u16,
        &h_r,
        0,
        &empty_root,
        &h_pad,
    );
    let sig_end = sign_bytes(&sender, &trailer_msg, chunks::MESSAGE_SIG_CTX).unwrap();
    let trailer = chunks::seal_trailer(&dem, &keys.cm, 0, &empty_root, &h_pad, &sig_end);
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

    // Seal malformed manifest_meta layouts so that only metadata checks reject.
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let region = v.bytes("recipient_digest");
    for s in [
        0u16,
        1,
        7,
        9,
        MAX_RECIPIENTS as u16 - 1,
        MAX_RECIPIENTS as u16 + 1,
    ] {
        frame[64..PREFIX].copy_from_slice(&*seal_manifest(
            &keys,
            sender.verifying_key(),
            s,
            &region,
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
    // Place the matching entry at index `s` (just outside the manifest's `s`-entry region).
    let mut frame = vec![0; h + RECIPIENT_ENTRY_SIZE];
    frame[..64].copy_from_slice(&keys.cm);
    frame[h..h + RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..h]);
    let h_r = reg.finalize();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        s as u16,
        &h_r,
    ));

    assert!(matches!(
        crate::authenticate(&[(rec_id, &rec_dk)], &[sender_id], frame.as_slice()),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn a_recipient_cannot_reseal_changed_metadata_without_the_senders_signature() {
    let v = &ENCRYPTION[2]; // 17-byte message, real recipient at slot 7
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from(sender.verifying_key());
    let idx = v.recipient_indices().next().unwrap();
    let (rec_id, rec_dk) = v.recipient_secret(idx);
    let receiver = [(rec_id, &rec_dk)];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), &sender_id);
    let dem = Dem::new(&keys.stream);
    let (file, mut frame) = reconstruct_reference_frame(v);
    let senders = [sender_id];

    // A recipient knows `k_manifest`, so they can mutate a dummy recipient slot
    // and re-seal `manifest_meta` with the new `H_R`. Without the sender's `σ_end`
    // signature over `H_R`, authentication and decryption must reject at EOF.
    frame[PREFIX] ^= 1;
    let header_end = PREFIX + MIN_PADDED_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..header_end]);
    let new_h_r = reg.finalize();
    frame[64..PREFIX].copy_from_slice(&*seal_manifest(
        &keys,
        sender.verifying_key(),
        MIN_PADDED_RECIPIENTS as u16,
        &new_h_r,
    ));

    // Header opening alone cannot tell yet (no header signature), but EOF σ_end rejects.
    let opened = read(&mut frame.as_slice(), &receiver, &senders).unwrap();
    assert_eq!(opened.region_digest, new_h_r);
    assert!(matches!(
        crate::authenticate(&receiver, &senders, frame.as_slice()),
        Err(Error::InvalidMessage)
    ));
    assert!(matches!(
        crate::decrypt_reader(&receiver, &senders, Cursor::new(frame.as_slice())),
        Err(Error::InvalidMessage)
    ));
    let mut output = Vec::new();
    assert!(matches!(
        crate::decrypt(&receiver, &senders, frame.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    ));

    // Re-signing `σ_end` with the real sender key over `new_h_r` makes the frame valid.
    let body_root = v.bytes("body_root");
    let h_pad = v.bytes("padding_digest");
    let msg = chunks::message_sign_message(
        &keys.cm,
        sender_id.as_bytes(),
        MIN_PADDED_RECIPIENTS as u16,
        &new_h_r,
        file.len() as u64,
        &body_root,
        &h_pad,
    );
    let sig_end = sign_bytes(&sender, &msg, chunks::MESSAGE_SIG_CTX).unwrap();
    let trailer = chunks::seal_trailer(
        &dem,
        &keys.cm,
        file.len() as u64,
        &body_root,
        &h_pad,
        &sig_end,
    );
    let trailer_off = frame.len() - TRAILER_SIZE;
    frame[trailer_off..].copy_from_slice(&*trailer);
    output.clear();
    crate::decrypt(&receiver, &senders, frame.as_slice(), &mut output).unwrap();
    assert_eq!(output, file);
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
    // Exercise O(log n) inline-tree seekable reads across distant chunk indices
    // (0, 64, 4096) on a virtual sparse stream without allocating 4 GiB.
    let v = &ENCRYPTION[6];
    let sender = SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
    let sender_id = Identity::from_verifying_key(sender.verifying_key());
    let cm = v.bytes("cm");
    let stream_key = v.bytes("k");
    let region_digest = v.bytes("recipient_digest");
    let dem = Dem::new(&stream_key);
    let header_len_val = header_len(MIN_PADDED_RECIPIENTS).unwrap();
    let payload_len = 4096 * CHUNK_SIZE as u64 + 17;
    let total_frame = padme(header_len_val + body_len(payload_len).unwrap() + TRAILER_SIZE as u64);

    let seal_chunk = |chunk_idx: u64, is_final: bool, ct: &[u8]| {
        let meta = chunks::chunk_meta(ct.len() as u32, is_final);
        chunks::seal_chunk_header(&dem, &cm, chunk_idx, &meta)
    };

    let zero_ct = vec![0u8; CHUNK_SIZE];
    let hdr_0 = seal_chunk(0, false, &zero_ct);
    let hdr_64 = seal_chunk(64, false, &zero_ct);
    let leaf_0 = TreeDomain::BODY.leaf(&cm, 0, &zero_ct);
    let leaf_64 = TreeDomain::BODY.leaf(&cm, 64, &zero_ct);

    let plain_4096 = b"chunk 4096 seeks!";
    let mut ct_4096 = plain_4096.to_vec();
    dem.apply_chunk(4096, &mut ct_4096);
    let hdr_4096 = seal_chunk(4096, true, &ct_4096);
    let leaf_4096 = TreeDomain::BODY.leaf(&cm, 4096, &ct_4096);
    let mut chunk_4096_bytes = Vec::with_capacity(CHUNK_HEADER_SIZE + ct_4096.len());
    chunk_4096_bytes.extend_from_slice(&hdr_4096);
    chunk_4096_bytes.extend_from_slice(&ct_4096);

    // Build only the inline Merkle tree nodes along paths to leaves 0, 64, and 4096.
    let mut overlays: Vec<(u64, Vec<u8>)> = vec![
        (chunk_offset(header_len_val, 0), hdr_0.to_vec()),
        (chunk_offset(header_len_val, 64), hdr_64.to_vec()),
        (chunk_offset(header_len_val, 4096), chunk_4096_bytes),
    ];
    let targets = [0u64, 64, 4096];
    let mut tree_cipher = TreeCipher::default();
    #[allow(clippy::too_many_arguments)]
    fn build_sparse_subtree(
        cm: &[u8; 64],
        dem: &Dem,
        cipher: &mut TreeCipher,
        header_len: u64,
        payload_len: u64,
        base: u64,
        leaves: u64,
        targets: &[u64],
        known: &[(u64, Hash)],
        overlays: &mut Vec<(u64, Vec<u8>)>,
    ) -> Hash {
        if !targets.iter().any(|&t| t >= base && t < base + leaves) {
            return [0xee; 64];
        }
        if leaves == 1 {
            return known.iter().find(|&&(i, _)| i == base).unwrap().1;
        }
        let left_n = digest::left_count(leaves);
        let left = build_sparse_subtree(
            cm,
            dem,
            cipher,
            header_len,
            payload_len,
            base,
            left_n,
            targets,
            known,
            overlays,
        );
        let right = build_sparse_subtree(
            cm,
            dem,
            cipher,
            header_len,
            payload_len,
            base + left_n,
            leaves - left_n,
            targets,
            known,
            overlays,
        );
        let (off, idx) = node_location(header_len, payload_len, base, leaves);
        let mut pair = [left, right];
        cipher.apply_node(dem, idx, &mut pair);
        overlays.push((off, pair.as_flattened().to_vec()));
        TreeDomain::BODY.node(cm, &[left, right])
    }
    let body_root = build_sparse_subtree(
        &cm,
        &dem,
        &mut tree_cipher,
        header_len_val,
        payload_len,
        0,
        4097,
        &targets,
        &[(0, leaf_0), (64, leaf_64), (4096, leaf_4096)],
        &mut overlays,
    );

    let h_pad = [0u8; 64];
    let trailer_msg = chunks::message_sign_message(
        &cm,
        sender_id.as_bytes(),
        MIN_PADDED_RECIPIENTS as u16,
        &region_digest,
        payload_len,
        &body_root,
        &h_pad,
    );
    let trailer_sig = sign_bytes(&sender, &trailer_msg, chunks::MESSAGE_SIG_CTX).unwrap();
    let trailer = chunks::seal_trailer(&dem, &cm, payload_len, &body_root, &h_pad, &trailer_sig);
    overlays.push((total_frame - TRAILER_SIZE as u64, trailer.to_vec()));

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

    let (rec_id, rec_dk) = v.recipient_secret(0);
    let rec = (rec_id, rec_dk.encapsulation_key().clone());
    let opened = Opened {
        identities: Identities {
            sender: sender.verifying_key().clone(),
            recipient: rec,
        },
        cm,
        dem,
        padded_recipient_count: MIN_PADDED_RECIPIENTS as u16,
        region_digest,
        header_len: header_len_val,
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
    stream.overlays[1].1[0] ^= 1;
    state.read_chunk(&mut stream, 64, &mut out).unwrap();

    // Reading chunk 0 evicts the parent of chunk 64. Its replacement must
    // authenticate under the cached ancestor before it can be used.
    state.read_chunk(&mut stream, 0, &mut out).unwrap();
    let (n64_off, _) = node_location(header_len_val, payload_len, 64, 2);
    let n64_idx = stream
        .overlays
        .iter()
        .position(|(off, _)| *off == n64_off)
        .unwrap();
    stream.overlays[n64_idx].1[0] ^= 1;
    assert!(matches!(
        state.read_chunk(&mut stream, 64, &mut out),
        Err(Error::InvalidMessage)
    ));
    state.read_chunk(&mut stream, 0, &mut out).unwrap();
    state.read_chunk(&mut stream, 4096, &mut out).unwrap();
}
