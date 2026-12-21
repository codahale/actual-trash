#![forbid(unsafe_code)]

use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{Error, SecretKey, authenticate, decrypt, decrypt_reader, encrypt_with_padding};
use actual_trash_fuzz::run;

const VALID_EMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_empty");
const VALID_PADDED: &[u8] = include_bytes!("../../corpus/message_bytes/valid_padded");
const VALID_NONEMPTY: &[u8] = include_bytes!("../../corpus/message_bytes/valid_nonempty");
const NONEMPTY_PLAINTEXT: &[u8] = &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const HEADER: usize = 4725 + 2032; // One recipient entry per reference message.
const MAX_INPUT: usize = 256 * 1024;
const SEGMENT: usize = 1 << 20;
const SCRIPT: &[u8] = b"mut";

struct Fixture {
    frame: Vec<u8>,
    body: Vec<u8>,
    header: usize,
    padding: usize,
}

impl Fixture {
    fn new(sender: &SecretKey, recipients: &[actual_trash::PublicKey], body: Vec<u8>) -> Self {
        let header = 4725 + 4 * 2032;
        let padding = 31;
        let mut frame = Vec::new();
        encrypt_with_padding(
            sender,
            recipients,
            4,
            |minimum| minimum + padding as u64,
            body.as_slice(),
            Cursor::new(&mut frame),
        )
        .unwrap();
        assert_eq!(
            frame.len(),
            header + body.len() + if body.is_empty() { 0 } else { 28 * 128 } + padding
        );
        Self {
            frame,
            body,
            header,
            padding,
        }
    }

    fn mutate_and_check(
        &self,
        input: &[u8],
        receivers: &[SecretKey],
        senders: &[actual_trash::PublicKey],
    ) {
        let zone = input[4] % 6;
        let operation = input[5] % 5;
        let index = u32::from_le_bytes(input[6..10].try_into().unwrap()) as usize;
        let first_leaf = self.header + 28 * 128;
        let ranges = [
            0..64,
            64..self.header,
            self.header..first_leaf.min(self.frame.len() - self.padding),
            first_leaf..(first_leaf + SEGMENT).min(self.frame.len() - self.padding),
            first_leaf + SEGMENT..self.frame.len() - self.padding,
            self.frame.len() - self.padding..self.frame.len(),
        ];
        let range = &ranges[zone as usize];
        let position = if range.is_empty() {
            self.frame.len() - 1
        } else {
            range.start + index % range.len()
        };
        let mut message = self.frame.clone();
        match operation {
            0 => message[position] ^= 1,
            1 => message.truncate(position),
            2 => message.push(input[10]),
            _ => {
                let left = index % 4;
                let right = (left + 1 + usize::from(input[10] % 3)) % 4;
                let left = 4725 + left * 2032;
                let right = 4725 + right * 2032;
                let recipient_entry = message[left..left + 2032].to_vec();
                if operation == 3 {
                    message.copy_within(right..right + 2032, left);
                }
                message[right..right + 2032].copy_from_slice(&recipient_entry);
            }
        }

        let mut plaintext = Vec::new();
        assert!(matches!(
            decrypt(receivers, senders, message.as_slice(), &mut plaintext),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            authenticate(receivers, senders, message.as_slice()),
            Err(Error::InvalidMessage)
        ));
        assert!(self.body.starts_with(&plaintext));
        assert!(plaintext.len() == self.body.len() || plaintext.len() % SEGMENT == 0);
        if operation >= 3 {
            assert!(plaintext.is_empty());
        }
        if operation == 0 {
            let released = if position < first_leaf + SEGMENT {
                0
            } else if position < self.frame.len() - self.padding {
                SEGMENT
            } else {
                self.body.len()
            };
            assert_eq!(plaintext.len(), released.min(self.body.len()));
        }

        let reader = decrypt_reader(receivers, senders, Cursor::new(&message));
        let opening = self.header + if self.body.is_empty() { 0 } else { 128 };
        assert_eq!(reader.is_ok(), operation == 0 && position >= opening);
        match reader {
            Err(Error::InvalidMessage) => {}
            Err(error) => panic!("unexpected opening error: {error}"),
            Ok((identities, mut reader)) => {
                assert_eq!(identities.sender, senders[0]);
                assert_eq!(identities.recipient, receivers[0].public_key());
                assert_eq!(reader.payload_len(), self.body.len() as u64);
                for leaf in 0..self.body.len().div_ceil(SEGMENT) {
                    reader
                        .seek(SeekFrom::Start((leaf * SEGMENT) as u64))
                        .unwrap();
                    let valid = position >= self.frame.len() - self.padding
                        || (position >= first_leaf
                            && position < self.frame.len() - self.padding
                            && (position - first_leaf) / SEGMENT != leaf);
                    match reader.fill_buf() {
                        Ok(bytes) => {
                            assert!(valid);
                            let end = ((leaf + 1) * SEGMENT).min(self.body.len());
                            assert_eq!(bytes, &self.body[leaf * SEGMENT..end]);
                        }
                        Err(error) => {
                            assert!(!valid);
                            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                        }
                    }
                }
            }
        }
    }
}

fn target() -> impl Fn(&[u8]) {
    let sender = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let receiver = SecretKey::from_seed(&[1; 32]).unwrap();
    let senders = [sender.public_key()];
    let recipients = [
        receiver.public_key(),
        SecretKey::from_seed(&[2; 32]).unwrap().public_key(),
    ];
    let fixtures = [
        Fixture::new(&sender, &recipients, Vec::new()),
        Fixture::new(
            &sender,
            &recipients,
            (0..=250u8).cycle().take(SEGMENT + 17).collect(),
        ),
    ];
    let receivers = [receiver];

    move |message| {
        if message.len() == 11 && message.starts_with(SCRIPT) {
            fixtures[message[3] as usize % fixtures.len()]
                .mutate_and_check(message, &receivers, &senders);
            return;
        }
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
