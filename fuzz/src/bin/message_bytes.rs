#![forbid(unsafe_code)]

use std::io::{Cursor, Read};

use actual_trash::{Error, SecretKey, authenticate, decrypt, decrypt_reader};
use actual_trash_fuzz::run;

const VALID_EMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_empty");
const VALID_NONEMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_nonempty");
const NONEMPTY_PLAINTEXT: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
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

        match result {
            Ok(identities) => {
                let expected = if message == VALID_EMPTY {
                    &[][..]
                } else {
                    assert_eq!(message, VALID_NONEMPTY);
                    NONEMPTY_PLAINTEXT
                };
                assert_eq!(identities.sender, senders[0]);
                assert_eq!(identities.recipient, receivers[0].public_key());
                assert_eq!(plaintext, expected);
                let authenticated = authentication.unwrap();
                assert_eq!(authenticated.identities, identities);
                assert_eq!(authenticated.payload_len, expected.len() as u64);
                let (reader_identities, mut reader) = reader.unwrap();
                assert_eq!(reader_identities, identities);
                let mut read_back = Vec::new();
                reader.read_to_end(&mut read_back).unwrap();
                assert_eq!(read_back, plaintext);
            }
            Err(Error::InvalidMessage) => {
                assert!(message != VALID_EMPTY && message != VALID_NONEMPTY);
                assert!(plaintext.is_empty());
                assert!(matches!(authentication, Err(Error::InvalidMessage)));
                assert!(matches!(reader, Err(Error::InvalidMessage)));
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
