#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use actual_trash::{Error, SecretKey, authenticate, decrypt, decrypt_reader};
use actual_trash_fuzz::run;

const VALID_EMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_empty");
const VALID_PADDED: &[u8] = include_bytes!("../../corpus/message_bytes/valid_padded");
const VALID_NONEMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_nonempty");
const NONEMPTY_PLAINTEXT: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const HEADER: usize = 4725 + 2032; // One slot in each reference frame.
const MAX_INPUT: usize = 256 * 1024;

fn target() -> impl Fn(&[u8]) {
    let sender = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let receiver = SecretKey::from_seed(&[1; 32]).unwrap();
    let senders = [sender.public_key()];
    let receivers = [receiver];

    move |message| {
        if message.len() > MAX_INPUT {
            return;
        }
        let mut plaintext = Vec::new();
        let result = decrypt(&receivers, &senders, Cursor::new(message), &mut plaintext);
        let authentication = authenticate(&receivers, &senders, Cursor::new(message));
        let reader = decrypt_reader(&receivers, &senders, Cursor::new(message));

        if message.len() < HEADER
            || message == include_bytes!("../../corpus/message_bytes/bad_slot")
            || message == include_bytes!("../../corpus/message_bytes/bad_manifest_tag")
        {
            assert!(result.is_err() && reader.is_err() && plaintext.is_empty());
        }

        // The signed opening includes the root node only for nonempty payloads.
        for (frame, opening, body) in [
            (VALID_EMPTY, HEADER, &[][..]),
            (VALID_PADDED, HEADER, &[][..]),
            (VALID_NONEMPTY, HEADER + 128, NONEMPTY_PLAINTEXT),
        ] {
            if !message.starts_with(&frame[..HEADER]) {
                continue;
            }
            assert_eq!(result.is_ok(), message == frame);
            let opens = message.len() == frame.len() && message.starts_with(&frame[..opening]);
            assert_eq!(reader.is_ok(), opens);
            // A trailing byte is detected after the plaintext has been released.
            let expected = if message.starts_with(frame) {
                body
            } else {
                &[]
            };
            assert_eq!(plaintext, expected);
        }

        match result {
            Ok(identities) => {
                assert_eq!(identities.sender, senders[0]);
                assert_eq!(identities.recipient, receivers[0].public_key());
                let authenticated = authentication.unwrap();
                assert_eq!(authenticated.identities, identities);
                assert_eq!(authenticated.payload_len, plaintext.len() as u64);
                let (reader_identities, mut reader) = reader.unwrap();
                assert_eq!(reader_identities, identities);
                let mut read_back = Vec::new();
                reader.read_to_end(&mut read_back).unwrap();
                assert_eq!(read_back, plaintext);
            }
            Err(Error::InvalidMessage) => {
                assert!(matches!(authentication, Err(Error::InvalidMessage)));
                match reader {
                    Err(Error::InvalidMessage) => {}
                    Ok((_, mut reader)) => {
                        // These frames fit in one leaf. Range reads skip padding.
                        let mut bytes = Vec::new();
                        match reader.read_to_end(&mut bytes) {
                            Ok(_) => assert_eq!(bytes.len() as u64, reader.payload_len()),
                            Err(error) => {
                                assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
                                assert!(bytes.is_empty() && reader.payload_len() > 0);
                            }
                        }
                        assert_eq!(bytes, plaintext);
                    }
                    Err(error) => panic!("unexpected opening error: {error}"),
                }
            }
            Err(error) => panic!("unexpected message error: {error}"),
        }
    }
}

fn main() {
    run(target, VALID_NONEMPTY);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
