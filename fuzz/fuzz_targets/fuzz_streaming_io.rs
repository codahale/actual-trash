#![no_main]

use std::{
    assert_matches,
    io::{self, Cursor as IoCursor, Read},
    sync::LazyLock,
};

use actual_trash_fuzz::{
    Cursor,
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{payload, pools, receiver_pairs, recipient_pairs, test_keys},
    layout::{CHUNK, message_len, padded_recipient_count},
    scheduled::Scheduled,
};
use actual_trash_messages::{
    Error, Identity, authenticate, decrypt, decrypt_reader, encrypt, index_signature, sign,
    sign_indexed, strip_index, verify, verify_range, verify_reader, verify_stream,
};
use libfuzzer_sys::fuzz_target;

// Static large payload for occasional multi-chunk boundary streaming checks without allocating.
fn large_payload() -> &'static [u8] {
    static BYTES: LazyLock<Vec<u8>> = LazyLock::new(|| payload(73, CHUNK + 64));
    &BYTES
}

fn read_schedule(input: &mut Cursor<'_>, min_step: usize) -> Vec<usize> {
    let count = 1 + usize::from(input.u8() % 8);
    let mut steps = Vec::with_capacity(count);
    for _ in 0..count {
        let raw = input.u16();
        if raw & 3 == 0 {
            steps.push(0); // io::ErrorKind::Interrupted
        } else {
            let step = usize::from(raw >> 2).max(1);
            steps.push(step.max(min_step));
        }
    }
    if steps.iter().all(|&s| s == 0) {
        steps[0] = min_step.max(1);
    }
    steps
}

fn fuzz_encrypt_streaming(input: &mut Cursor<'_>) {
    let keys = test_keys();
    let sender = &keys.signing[0];
    let senders = [keys.identities[9], keys.identities[0]];
    let parallel = input.bool();
    let rec_mode = input.u8() % 4;
    let use_chunk_boundary = input.u8().is_multiple_of(16);
    let inject_fault = input.u8().is_multiple_of(4);
    let fault_at = usize::from(input.u16());
    let fault_kind = input.u8() % 4;

    let min_step = if use_chunk_boundary { 16_384 } else { 1 };
    let r_sched = read_schedule(input, min_step);
    let w_sched = read_schedule(input, min_step);
    let d_sched = read_schedule(input, min_step);
    let o_sched = read_schedule(input, min_step);

    let body: &[u8] = if use_chunk_boundary {
        let delta = usize::from(input.u8() % 3);
        &large_payload()[..CHUNK - 1 + delta]
    } else {
        input.bytes(2_048)
    };

    let pool = if parallel { &pools().1 } else { &pools().0 };

    pool.install(|| match rec_mode {
        // 1..=10 distinct recipients: covers s=8 and s=10, plus wire-order tie-breaking.
        0 => {
            let count = 1 + usize::from(input.u8() % 9);
            let recs = &recipient_pairs()[1..=count];
            let recvs = &receiver_pairs()[1..=count];
            let mut frame = Vec::new();
            encrypt(
                sender,
                recs,
                Scheduled::new(body, &r_sched),
                Scheduled::new(&mut frame, &w_sched),
            )
            .unwrap();
            assert_eq!(
                frame.len(),
                message_len(padded_recipient_count(count), body.len())
            );

            let auth =
                authenticate(recvs, &senders, Scheduled::new(frame.as_slice(), &d_sched)).unwrap();
            assert_eq!(auth.payload_len, body.len() as u64);
            assert_eq!(auth.identities.sender, keys.verifying[0]);

            // Reversing local receiver order must preserve wire-order recipient selection.
            let mut reversed = recvs.to_vec();
            reversed.reverse();
            let rev_auth = authenticate(&reversed, &senders, frame.as_slice()).unwrap();
            assert_eq!(rev_auth, auth);

            let mut out = Vec::new();
            let ids = decrypt(
                recvs,
                &senders,
                Scheduled::new(frame.as_slice(), &d_sched),
                Scheduled::new(&mut out, &o_sched),
            )
            .unwrap();
            assert_eq!(ids, auth.identities);
            assert_eq!(out, body);

            let (r_ids, mut reader) =
                decrypt_reader(recvs, &senders, IoCursor::new(frame.as_slice())).unwrap();
            assert_eq!(r_ids, auth.identities);
            let mut plain = Vec::new();
            reader.read_to_end(&mut plain).unwrap();
            assert_eq!(plain, body);

            if inject_fault {
                check_encrypt_faults(
                    sender, recs, recvs, &senders, body, &frame, fault_at, fault_kind,
                );
            }
        }
        // Same identity with two distinct encapsulation keys (allowed by §6.1).
        1 => {
            let id = keys.identities[1];
            let recs = [(id, &keys.encapsulation[1]), (id, &keys.encapsulation[2])];
            let recvs = [(id, &keys.decapsulation[1]), (id, &keys.decapsulation[2])];
            let mut frame = Vec::new();
            encrypt(sender, &recs, Scheduled::new(body, &r_sched), &mut frame).unwrap();
            let mut out = Vec::new();
            let ids = decrypt(&recvs[1..2], &senders, frame.as_slice(), &mut out).unwrap();
            assert_eq!(ids.recipient, (id, keys.encapsulation[2].clone()));
            assert_eq!(out, body);
        }
        // Same encapsulation key under two distinct identities (allowed by §6.1).
        2 => {
            let ek = &keys.encapsulation[1];
            let recs = [(keys.identities[1], ek), (keys.identities[2], ek)];
            let recvs = [
                (keys.identities[1], &keys.decapsulation[1]),
                (keys.identities[2], &keys.decapsulation[1]),
            ];
            let mut frame = Vec::new();
            encrypt(sender, &recs, Scheduled::new(body, &r_sched), &mut frame).unwrap();
            let mut out = Vec::new();
            let ids = decrypt(&recvs[1..2], &senders, frame.as_slice(), &mut out).unwrap();
            assert_eq!(ids.recipient, (keys.identities[2], ek.clone()));
            assert_eq!(out, body);
        }
        // Duplicate (id_R, ek_R) or empty recipient list must reject with zero output.
        _ => {
            let empty_or_dup: Vec<(Identity, _)> = if input.bool() {
                Vec::new()
            } else {
                let target = recipient_pairs()[1];
                vec![target, recipient_pairs()[2], target]
            };
            let mut out = Vec::new();
            assert_matches!(
                encrypt(sender, &empty_or_dup, body, &mut out),
                Err(Error::InvalidRecipients)
            );
            assert!(out.is_empty());
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn check_encrypt_faults(
    sender: &actual_trash_messages::SigningKey87,
    recs: &[(Identity, &actual_trash_messages::EncapsulationKey1024)],
    recvs: &[(Identity, &actual_trash_messages::DecapsulationKey1024)],
    senders: &[Identity],
    body: &[u8],
    frame: &[u8],
    fault_at: usize,
    fault_kind: u8,
) {
    match fault_kind {
        0 => {
            let cut = fault_at % (body.len() + 1);
            let res = encrypt(sender, recs, FailReadAfter::new(body, cut), io::sink());
            assert_matches!(res, Err(Error::Io(_)));
        }
        1 => {
            let cut = fault_at % frame.len();
            let res = encrypt(sender, recs, body, Fail::new(Vec::new(), Fault::Write(cut)));
            assert_matches!(res, Err(Error::Io(_)));
        }
        2 => {
            let cut = fault_at % (frame.len() + 1);
            let res = authenticate(recvs, senders, FailReadAfter::new(frame, cut));
            assert_matches!(res, Err(Error::Io(_)));
            let mut out = Vec::new();
            let res = decrypt(recvs, senders, FailReadAfter::new(frame, cut), &mut out);
            assert_matches!(res, Err(Error::Io(_)));
            assert!(body.starts_with(&out));
        }
        _ => {
            if !body.is_empty() {
                let cut = fault_at % body.len();
                let mut out = Fail::new(Vec::new(), Fault::Write(cut));
                let res = decrypt(recvs, senders, frame, &mut out);
                assert_matches!(res, Err(Error::Io(_)));
                assert_eq!(out.inner, body[..cut]);
            }
        }
    }
}

fn fuzz_signature_streaming(input: &mut Cursor<'_>) {
    let keys = test_keys();
    let sk = &keys.signing[1];
    let senders = [keys.identities[0], keys.identities[1], keys.identities[1]];
    let parallel = input.bool();
    let indexed_mode = input.bool();
    let use_chunk_boundary = input.u8().is_multiple_of(16);
    let inject_fault = input.u8().is_multiple_of(4);
    let fault_at = usize::from(input.u16());

    let min_step = if use_chunk_boundary { 16_384 } else { 1 };
    let s_sched = read_schedule(input, min_step);
    let v_sched = read_schedule(input, min_step);

    let body: &[u8] = if use_chunk_boundary {
        let delta = usize::from(input.u8() % 3);
        &large_payload()[..CHUNK - 1 + delta]
    } else {
        input.bytes(2_048)
    };

    let pool = if parallel { &pools().1 } else { &pools().0 };
    pool.install(|| {
        if !indexed_mode {
            let sig = sign(sk, Scheduled::new(body, &s_sched)).unwrap();
            let verified =
                verify(&senders, Scheduled::new(body, &v_sched), sig.as_slice()).unwrap();
            assert!(std::ptr::eq(verified.signer, &senders[1]));
            assert_eq!(verified.file_len, body.len() as u64);

            let mut staged = Vec::new();
            let vr = verify_reader(
                &senders,
                Scheduled::new(body, &v_sched),
                Scheduled::new(sig.as_slice(), &s_sched),
                Scheduled::new(&mut staged, &v_sched),
            )
            .unwrap();
            assert!(std::ptr::eq(vr.signer, &senders[1]));
            assert_eq!(staged, body);

            if inject_fault {
                let cut = fault_at % (body.len() + 1);
                assert_matches!(
                    verify(&senders, FailReadAfter::new(body, cut), sig.as_slice()),
                    Err(Error::Io(_))
                );
            }
        } else {
            let mut sig = Vec::new();
            sign_indexed(
                sk,
                Scheduled::new(body, &s_sched),
                IoCursor::new(Vec::new()),
                Scheduled::new(&mut sig, &v_sched),
            )
            .unwrap();

            let flat = strip_index(Scheduled::new(sig.as_slice(), &v_sched)).unwrap();
            let mut rebuilt = Vec::new();
            index_signature(
                Scheduled::new(flat.as_slice(), &v_sched),
                Scheduled::new(body, &s_sched),
                IoCursor::new(Vec::new()),
                Scheduled::new(&mut rebuilt, &v_sched),
            )
            .unwrap();
            assert_eq!(rebuilt, sig);

            rebuilt.clear();
            index_signature(
                Scheduled::new(sig.as_slice(), &s_sched),
                Scheduled::new(body, &v_sched),
                IoCursor::new(Vec::new()),
                Scheduled::new(&mut rebuilt, &s_sched),
            )
            .unwrap();
            assert_eq!(rebuilt, sig);

            let mut out = Vec::new();
            let vs = verify_stream(
                &senders,
                Scheduled::new(body, &v_sched),
                Scheduled::new(sig.as_slice(), &s_sched),
                Scheduled::new(&mut out, &v_sched),
            )
            .unwrap();
            assert!(std::ptr::eq(vs.signer, &senders[1]));
            assert_eq!(out, body);

            out.clear();
            let vr = verify_range(
                &senders,
                IoCursor::new(body),
                IoCursor::new(sig.as_slice()),
                0,
                None,
                Scheduled::new(&mut out, &s_sched),
            )
            .unwrap();
            assert!(std::ptr::eq(vr.signer, &senders[1]));
            assert_eq!(out, body);

            if inject_fault {
                let cut = fault_at % (body.len() + 1);
                let mut partial = Vec::new();
                assert_matches!(
                    verify_stream(
                        &senders,
                        FailReadAfter::new(body, cut),
                        sig.as_slice(),
                        &mut partial
                    ),
                    Err(Error::Io(_))
                );
                assert!(body.starts_with(&partial));

                let sig_cut = fault_at % (sig.len() + 1);
                let mut rebuilt_fail = Vec::new();
                assert_matches!(
                    index_signature(
                        FailReadAfter::new(&sig, sig_cut),
                        body,
                        IoCursor::new(Vec::new()),
                        &mut rebuilt_fail
                    ),
                    Err(Error::Io(_))
                );
                assert!(rebuilt_fail.is_empty());
            }
        }
    });
}

fuzz_target!(
    init: {
        let _ = large_payload();
        let _ = test_keys();
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        if data.first() == Some(&0xff) {
            input.u8();
            actual_trash_fuzz::signatures::check_signer(input.u8() % 3, input.u8() % 5, input.bytes(4096));
        } else if input.bool() {
            fuzz_encrypt_streaming(&mut input);
        } else {
            fuzz_signature_streaming(&mut input);
        }
    }
);
