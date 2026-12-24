use std::io::{self, Cursor, Read};

mod properties;

use super::*;
use crate::{
    chunks,
    layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE, chunk_count},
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
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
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

    let padding = v.u64("padding_length");
    let metadata_0 = build_metadata_0(
        sender.as_ref().hash(),
        v.padded_recipient_count(),
        ct_0.len() as u32,
        !multi,
        if multi { 0 } else { padding },
        &h_0,
    );
    assert_eq!(metadata_0, v.bytes("metadata_0"));
    assert_eq!(
        header_digest(&keys.cm, &region_digest, &metadata_0),
        v.bytes("d_0")
    );
    assert_eq!(
        seal_manifest(&keys, &metadata_0, &v.bytes("signature_0")),
        v.bytes_at("header", 64)
    );

    let mut body = ct_0;
    if multi {
        for i in 1..chunk_n {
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
            let d_i = chunks::chunk_digest(&keys.cm, i, &meta_i, &ct_i);
            assert_eq!(d_i, v.bytes(&format!("chunk_d_{i}")));
            let sig_i = v.bytes(&format!("chunk_sig_{i}"));
            let hdr_i = chunks::seal_chunk_header(&dem, &keys.cm, i, &meta_i, &sig_i);
            assert_eq!(hdr_i, v.bytes(&format!("chunk_hdr_{i}")));
            body.extend_from_slice(&hdr_i);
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
        let sig_end = v.bytes("trailer_sig");
        let trailer = chunks::seal_trailer(&dem, &keys.cm, total, length, &sig_end);
        assert_eq!(trailer, v.bytes("trailer"));
        frame.extend_from_slice(&trailer);
    }

    assert_eq!(frame.len() as u64, v.message_len());
    assert_eq!(Sha512::digest(&frame), v.bytes("message_sha512"));
    (file, frame)
}

#[test]
fn reference_messages() {
    for v in ENCRYPTION {
        let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
        let (file, frame) = reconstruct_reference_frame(&v);
        let senders = [sender.public_key()];
        for i in v.recipient_indices() {
            let receiver = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
            let receivers = std::slice::from_ref(&receiver);
            let verified = crate::authenticate(receivers, &senders, frame.as_slice()).unwrap();
            assert_eq!(verified.identities.sender, senders[0]);
            assert_eq!(verified.identities.recipient, receiver.public_key());
            assert_eq!(verified.payload_len, file.len() as u64);

            let mut output = Vec::new();
            let matched =
                crate::decrypt(receivers, &senders, frame.as_slice(), &mut output).unwrap();
            assert_eq!(matched, verified.identities);
            assert_eq!(output, file);

            let (matched, mut reader) =
                crate::decrypt_reader(receivers, &senders, Cursor::new(frame.as_slice())).unwrap();
            assert_eq!(matched, verified.identities);
            assert_eq!(reader.payload_len(), file.len() as u64);
            output.clear();
            reader.read_to_end(&mut output).unwrap();
            assert_eq!(output, file);
        }
    }
}

#[test]
fn reject_context_exchange_vectors() {
    // Message 0: manifest signed with detached or chunk context.
    let v0 = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v0.bytes("sender")).unwrap();
    let receiver = SecretKey::from_seed(&v0.bytes("recipient_0")).unwrap();
    let senders = [sender.public_key()];
    let receivers = [receiver];
    let (_, frame0) = reconstruct_reference_frame(v0);
    for field in ["manifest", "manifest_chunk"] {
        let mut bad = frame0.clone();
        bad[64..PREFIX].copy_from_slice(&REJECT.bytes::<MANIFEST_SIZE>(field));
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
    }

    // Message 16777217: chunk_hdr signed with header context, trailer signed with chunk context.
    let v1 = &ENCRYPTION[6];
    let (file1, frame1) = reconstruct_reference_frame(v1);
    let chunk1_off = v1.u64("chunk_offset_1") as usize;
    let mut bad_chunk = frame1.clone();
    bad_chunk[chunk1_off..chunk1_off + CHUNK_HEADER_SIZE]
        .copy_from_slice(&REJECT.bytes::<CHUNK_HEADER_SIZE>("chunk_hdr"));
    assert!(matches!(
        crate::authenticate(&receivers, &senders, bad_chunk.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        crate::decrypt(&receivers, &senders, bad_chunk.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(out, file1[..CHUNK_SIZE]);

    let mut bad_trailer = frame1;
    let trailer_off = bad_trailer.len() - TRAILER_SIZE;
    bad_trailer[trailer_off..].copy_from_slice(&REJECT.bytes::<TRAILER_SIZE>("trailer"));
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
    let sender = SecretKey::generate().unwrap();
    let receivers = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let recipients = receivers.each_ref().map(SecretKey::public_key);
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

    for receiver in &receivers {
        // Split a recipient entry across reads, as with a pipe.
        let (first, rest) = message.split_at(PREFIX + 17);
        let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
        let opened = read(
            &mut reader,
            std::slice::from_ref(receiver),
            &[recipients[0].clone(), sender.public_key()],
            MAX_RECIPIENTS,
        )
        .unwrap();
        assert_eq!(opened.identities.recipient, receiver.public_key());
        assert_eq!(opened.identities.sender, sender.public_key());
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
    let keys: Vec<_> = (0..33).map(|_| SecretKey::generate().unwrap()).collect();
    let public: Vec<_> = keys.iter().map(SecretKey::public_key).collect();
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut frame = Vec::new();
        writer.install(|| {
            crate::encrypt(
                &keys[0],
                &public,
                Padding {
                    recipients: crate::PaddingPolicy::Extra((2 * BATCH + 3 - public.len()) as u64),
                    message: crate::PaddingPolicy::Extra(19),
                },
                b"body".as_slice(),
                &mut frame,
            )
            .unwrap();
        });
        reader.install(|| {
            for key in &keys {
                let mut out = Vec::new();
                let matched = crate::decrypt(
                    std::slice::from_ref(key),
                    &public[..1],
                    frame.as_slice(),
                    &mut out,
                )
                .unwrap();
                assert_eq!(matched.recipient, key.public_key());
                assert_eq!(out, b"body");
            }
        });
    }
}

#[test]
fn discovery_excludes_body_bytes_from_the_region_hash() {
    let sender = SecretKey::generate().unwrap();
    let keys = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let public = keys.each_ref().map(SecretKey::public_key);
    let senders = [sender.public_key()];
    let mut frame = Vec::new();
    crate::encrypt(
        &sender,
        &public,
        Padding::none(),
        io::repeat(42).take((8 * RECIPIENT_ENTRY_SIZE) as u64),
        &mut frame,
    )
    .unwrap();

    let mut r1 = FrameReader::new(frame.as_slice(), MAX_MESSAGE_LEN);
    let first = read(&mut r1, &keys, &senders, MAX_RECIPIENTS).unwrap();
    let second = if first.identities.recipient == public[0] {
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
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let b = SecretKey::from_seed(&v.bytes("recipient_0")).unwrap();
    let a = SecretKey::from_seed(&v.bytes("recipient_2")).unwrap();
    let receivers = [a, b]; // A listed first, B is at index 0 in wire order.
    let senders = [sender.public_key(), sender.public_key()];
    let mut header = reference_header(v);
    let body_offset = PREFIX + 3 * RECIPIENT_ENTRY_SIZE;
    assert_eq!(header.len(), body_offset);

    // Split after first match, inside next entry, or at the end of header.
    for split in [
        PREFIX + RECIPIENT_ENTRY_SIZE,
        PREFIX + RECIPIENT_ENTRY_SIZE + 7,
        header.len(),
    ] {
        let (first, rest) = header.split_at(split);
        let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
        let opened = read(&mut reader, &receivers, &senders, MAX_RECIPIENTS).unwrap();
        assert_eq!(opened.identities.recipient, receivers[1].public_key());
        assert!(opened.retained.is_empty());
    }

    // Without B's key, A's partial entry must carry over across fragmented reads.
    let (first, rest) = header.split_at(PREFIX + 2 * RECIPIENT_ENTRY_SIZE + 7);
    let mut reader = FrameReader::new(first.chain(rest), MAX_MESSAGE_LEN);
    let opened = read(&mut reader, &receivers[..1], &senders, MAX_RECIPIENTS).unwrap();
    assert_eq!(opened.identities.recipient, receivers[0].public_key());

    // A pipe may pause immediately after the signed opening msg[0..h].
    struct Paused;
    impl Read for Paused {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read past the opening")
        }
    }
    let mut reader = FrameReader::new(header.as_slice().chain(Paused), MAX_MESSAGE_LEN);
    read(&mut reader, &receivers, &senders, MAX_RECIPIENTS).unwrap();

    // Mutating the dummy entry in R must fail signature verification.
    header[PREFIX + RECIPIENT_ENTRY_SIZE] ^= 1;
    let mut input = header.as_slice();
    assert!(matches!(
        crate::authenticate(&receivers, &senders, &mut input),
        Err(Error::InvalidMessage)
    ));
    assert!(input.is_empty());
}

#[test]
fn discovery_matches_the_last_entry_and_stops_at_the_limit() {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let senders = [sender.public_key()];
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let entry = v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX);
    let h_0 = chunks::empty_chunk_hash();

    // Match the last entry at a receiver-configured max_recipients limit, then
    // verify discovery stops at the limit when the match moves one slot past it.
    let limit = 1024;
    let total = PREFIX + limit * RECIPIENT_ENTRY_SIZE;
    let mut frame = vec![0; total];
    frame[..64].copy_from_slice(&keys.cm);
    frame[total - RECIPIENT_ENTRY_SIZE..].copy_from_slice(&entry);
    let fields = build_metadata_0(sender.as_ref().hash(), limit, 0, true, 0, &h_0);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..]);
    let d_0 = header_digest(&keys.cm, &reg.finalize(), &fields);
    let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
    frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &fields, &sig));
    let opts = crate::DecryptOptions::new()
        .with_max_recipients(limit)
        .unwrap();
    let opened =
        crate::authenticate_with_options(&receivers, &senders, opts, frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, receivers[0].public_key());

    // Put the only match one entry beyond `limit`. Observe discovery before draining.
    frame.extend_from_within(total - RECIPIENT_ENTRY_SIZE..);
    frame[total - RECIPIENT_ENTRY_SIZE..total].fill(0);
    let mut input = frame.as_slice();
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    assert!(matches!(
        read(&mut reader, &receivers, &senders, limit),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input, &frame[total..]);

    // A full MAX_RECIPIENTS (u16::MAX) header succeeds by default and rejects
    // immediately after opening metadata_0 when s > max_recipients.
    let max_total = PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let mut max_frame = vec![0; max_total];
    max_frame[..64].copy_from_slice(&keys.cm);
    max_frame[PREFIX..PREFIX + RECIPIENT_ENTRY_SIZE].copy_from_slice(&entry);
    let max_fields = build_metadata_0(sender.as_ref().hash(), MAX_RECIPIENTS, 0, true, 0, &h_0);
    let mut reg = region_hasher();
    reg.update(&max_frame[PREFIX..]);
    let d_0 = header_digest(&keys.cm, &reg.finalize(), &max_fields);
    let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
    max_frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &max_fields, &sig));

    let opened = crate::authenticate(&receivers, &senders, max_frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, receivers[0].public_key());

    // Even though the matching entry is at index 0, s > max_recipients must reject
    // before reading the rest of R.
    let mut input = max_frame.as_slice();
    let mut reader = FrameReader::new(&mut input, MAX_MESSAGE_LEN);
    assert!(matches!(
        read(&mut reader, &receivers, &senders, MAX_RECIPIENTS - 1),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input, &max_frame[PREFIX + RECIPIENT_ENTRY_SIZE..]);

    // And the public API drains the full frame before returning the opaque error.
    let mut input = max_frame.as_slice();
    let tighter = crate::DecryptOptions::new()
        .with_max_recipients(MAX_RECIPIENTS - 1)
        .unwrap();
    assert!(matches!(
        crate::authenticate_with_options(&receivers, &senders, tighter, &mut input),
        Err(Error::InvalidMessage)
    ));
    assert!(input.is_empty());
}

#[test]
fn rejected_openings_consume_the_supplied_frame() {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let senders = [sender.public_key()];
    let header = reference_header(v);
    let reject = |bytes: &[u8]| {
        let mut input = bytes;
        assert!(matches!(
            crate::authenticate(&receivers, &senders, &mut input),
            Err(Error::InvalidMessage)
        ));
        assert!(input.is_empty());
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
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let region = v.bytes("recipient_digest");
    let h_0 = chunks::empty_chunk_hash();
    let mut bad_h_0 = h_0;
    bad_h_0[0] ^= 1;
    let h1 = header_len(1).unwrap();
    for (s, len_0, is_final_0, p_0, digest_0) in [
        (0, 0, true, 0, h_0),
        (1, CHUNK_SIZE as u32 + 1, true, 0, h_0),
        (1, 0, true, MAX_MESSAGE_LEN - h1 + 1, h_0),
        (1, 0, true, 0, bad_h_0),
        (1, 0, false, 0, h_0),
        (1, CHUNK_SIZE as u32, false, 1, h_0),
    ] {
        let fields = build_metadata_0(sender.as_ref().hash(), s, len_0, is_final_0, p_0, &digest_0);
        let d_0 = header_digest(&keys.cm, &region, &fields);
        let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
        frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &fields, &sig));
        reject(&frame);
    }
}

#[test]
fn signed_padded_recipient_count_must_include_the_selected_recipient() {
    let v = &ENCRYPTION[4]; // [B, -, A] -> A is at index 2
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receiver = SecretKey::from_seed(&v.bytes("recipient_2")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let mut frame = reference_header(v);
    let s = 2;
    let h = PREFIX + s * RECIPIENT_ENTRY_SIZE;
    let h_0 = chunks::empty_chunk_hash();
    let fields = build_metadata_0(sender.as_ref().hash(), s, 0, true, 0, &h_0);
    let mut reg = region_hasher();
    reg.update(&frame[PREFIX..h]);
    let d_0 = header_digest(&keys.cm, &reg.finalize(), &fields);
    let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
    frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &fields, &sig));

    let mut input = frame.as_slice();
    assert!(matches!(
        crate::authenticate(&[receiver], &[sender.public_key()], &mut input),
        Err(Error::InvalidMessage)
    ));
    assert!(input.is_empty());
}

#[test]
fn a_recipient_cannot_reseal_changed_metadata_without_the_senders_signature() {
    let v = &ENCRYPTION[3]; // 17-byte single-chunk message
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receiver = SecretKey::from_seed(&v.bytes("recipient_0")).unwrap();
    let keys = MessageKeys::derive(&v.bytes::<64>("z"), sender.as_ref());
    let (_, mut frame) = reconstruct_reference_frame(v);
    let region = v.bytes::<64>("recipient_digest");
    let h_0 = v.bytes::<64>("h_0");
    let original_signature = v.bytes("signature_0");
    let senders = [sender.public_key()];

    for fields in [
        build_metadata_0(sender.as_ref().hash(), 1, 17, true, 1, &h_0),
        build_metadata_0(sender.as_ref().hash(), 1, 16, true, 0, &h_0),
    ] {
        frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &fields, &original_signature));
        let mut output = Vec::new();
        assert!(matches!(
            crate::decrypt(
                std::slice::from_ref(&receiver),
                &senders,
                frame.as_slice(),
                &mut output
            ),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());

        // Re-signing the same fields makes header opening succeed.
        let d_0 = header_digest(&keys.cm, &region, &fields);
        let sig = sender.sign_bytes(&d_0, HEADER_SIG_CTX).unwrap();
        frame[64..PREFIX].copy_from_slice(&seal_manifest(&keys, &fields, &sig));
        let mut reader = FrameReader::new(frame.as_slice(), MAX_MESSAGE_LEN);
        let opened = read(
            &mut reader,
            std::slice::from_ref(&receiver),
            &senders,
            MAX_RECIPIENTS,
        )
        .unwrap();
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
    let sender = SecretKey::generate().unwrap();
    let keys = [sender.public_key(), sender.public_key()];
    for (recipients, extra_recipients) in [
        (&keys[..0], crate::PaddingPolicy::None),
        (&keys[..0], crate::PaddingPolicy::Extra(1)),
        (&keys[..], crate::PaddingPolicy::None),
        (&keys[..], crate::PaddingPolicy::Extra(1)),
        (
            &keys[..1],
            crate::PaddingPolicy::Extra(MAX_RECIPIENTS as u64),
        ),
        (&keys[..1], crate::PaddingPolicy::Extra(u64::MAX)),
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
fn recipient_assignment_and_opening_use_both_keys() {
    let a = SecretKey::from_seed(&[1; 64]).unwrap();
    let b = SecretKey::from_seed(&[2; 64]).unwrap();
    let mixed = PublicKey::from_parts(a.as_ref().ek().clone(), b.as_ref().vk().clone());
    assert!(recipients::assign(&[a.public_key(), mixed.clone(), b.public_key()], 3).is_ok());

    let sender = SecretKey::generate().unwrap();
    let senders = &[sender.public_key()];
    let encrypt = |recipients: &[PublicKey]| {
        let mut frame = Vec::new();
        crate::encrypt(
            &sender,
            recipients,
            Padding::none(),
            io::empty(),
            &mut frame,
        )
        .unwrap();
        frame
    };
    let both = encrypt(&[a.public_key(), mixed.clone()]);
    let receiver = std::slice::from_ref(&a);
    let verified = crate::authenticate(receiver, senders, both.as_slice()).unwrap();
    assert_eq!(verified.identities.recipient, a.public_key());

    let cm = both.first_chunk().unwrap();
    let manifest_sealed: &[u8; MANIFEST_SIZE] = both[64..PREFIX].try_into().unwrap();
    let (entries, _) = both[PREFIX..].as_chunks::<RECIPIENT_ENTRY_SIZE>();
    let mut sender_map = HashMap::new();
    sender_map.insert(*senders[0].hash(), &senders[0]);
    let matches = entries
        .iter()
        .filter(|entry| {
            recipients::find(entry, cm, manifest_sealed, receiver, &sender_map)
                .unwrap()
                .is_some()
        })
        .count();
    assert_eq!(matches, 1);

    let mixed_only = encrypt(&[mixed]);
    for key in [a, b] {
        assert!(matches!(
            crate::authenticate(&[key], senders, mixed_only.as_slice()),
            Err(Error::InvalidMessage)
        ));
    }
}
