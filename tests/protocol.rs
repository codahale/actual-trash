use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use actual_trash::{
    Error, Passphrase, PublicKey, SIGNATURE_SIZE, SecretKey, decrypt, decrypt_seekable, encrypt,
    verify,
};

#[test]
fn generated_key_round_trip() {
    let key = SecretKey::generate().unwrap();
    let pk = key.public_key();
    let encoded = pk.encode();
    assert_eq!(encoded.len(), 5547);
    assert_eq!(
        PublicKey::decode(format!("{encoded}\n").as_bytes()).unwrap(),
        pk
    );

    let passphrase = Passphrase::new("café").unwrap();
    let first = key.encrypt(&passphrase).unwrap();
    let second = key.encrypt(&passphrase).unwrap();
    assert_eq!(first.len(), 86);
    assert_ne!(first, second);
    let equivalent = Passphrase::new("cafe\u{301}").unwrap();
    let restored = SecretKey::decrypt(format!("{first}\n").as_bytes(), &equivalent).unwrap();
    assert_eq!(restored.public_key(), pk);
    let file = b"some contents".as_slice();
    let sig = restored.sign(file).unwrap();
    assert_eq!(sig.len(), 4627);
    assert_ne!(sig, key.sign(file).unwrap());
    verify(&[pk], file, &sig).unwrap();
}

#[test]
fn first_acceptable_signer() {
    let key = SecretKey::generate().unwrap();
    let other = SecretKey::generate().unwrap();
    let signers = [other.public_key(), key.public_key(), key.public_key()];
    let sig = key.sign(io::empty()).unwrap();
    let matched = verify(&signers, io::empty(), &sig).unwrap();
    assert!(std::ptr::eq(matched, &signers[1]));
    assert!(matches!(
        verify(&[], io::empty(), &sig),
        Err(Error::InvalidKey)
    ));
    assert!(verify(&signers[..1], io::empty(), &sig).is_err());
}

#[test]
fn rejects_incorrect_signatures_and_files() {
    let key = SecretKey::generate().unwrap();
    let signers = [key.public_key()];
    let file = b"message".as_slice();
    let mut sig = key.sign(file).unwrap();
    assert!(verify(&signers, &file[..6], &sig).is_err());
    assert!(verify(&signers, b"Message".as_slice(), &sig).is_err());
    assert!(verify(&signers, file, &sig[..SIGNATURE_SIZE - 1]).is_err());
    let mut longer = sig.to_vec();
    longer.push(0);
    assert!(verify(&signers, file, &longer).is_err());
    sig[0] ^= 1;
    assert!(matches!(
        verify(&signers, file, &sig),
        Err(Error::InvalidSignature)
    ));
}

struct Fragmented<'a>(&'a [u8]);

impl Read for Fragmented<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(307);
        self.0.read(&mut buf[..n])
    }
}

#[test]
fn short_reads_preserve_segment_boundaries() {
    let file = vec![23; (1 << 20) + 1];
    let key = SecretKey::generate().unwrap();
    let signers = [key.public_key()];
    let sig = key.sign(Fragmented(&file)).unwrap();
    verify(&signers, &file[..], &sig).unwrap();
    verify(&signers, Fragmented(&file), &sig).unwrap();
}

struct Failed;

impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("read failed"))
    }
}

#[test]
fn io_errors_never_sign_or_verify_a_prefix() {
    let key = SecretKey::generate().unwrap();
    let data = b"prefix".as_slice();
    let sig = key.sign(data).unwrap();
    assert!(matches!(key.sign(data.chain(Failed)), Err(Error::Io(_))));
    assert!(matches!(
        verify(&[key.public_key()], data.chain(Failed), &sig),
        Err(Error::Io(_))
    ));
}

#[test]
fn multiple_recipients_and_batches() {
    let sender = SecretKey::generate().unwrap();
    let receivers = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let recipients = [receivers[0].public_key(), receivers[1].public_key()];
    let senders = [recipients[1].clone(), sender.public_key()];
    let body: Vec<_> = (0..=250u8).cycle().take((9 << 20) + 17).collect();
    let mut msg = Vec::new();
    encrypt(&sender, &recipients, Fragmented(&body), &mut msg).unwrap();
    assert_eq!(msg.len(), 4710 + 1680 * 2 + body.len());
    for (i, receiver) in receivers.iter().enumerate() {
        let mut output = Vec::new();
        let matched = decrypt(
            std::slice::from_ref(receiver),
            &senders,
            Fragmented(&msg),
            &mut output,
        )
        .unwrap();
        assert_eq!(matched.sender, senders[1]);
        assert_eq!(matched.recipient, recipients[i]);
        assert_eq!(output, body);
    }
    let mut output = Vec::new();
    decrypt_seekable(&receivers, &senders, Cursor::new(msg), &mut output).unwrap();
    assert_eq!(output, body);
}

#[test]
fn reject_invalid_recipient_lists_before_output() {
    let key = SecretKey::generate().unwrap();
    let pk = key.public_key();
    for list in [vec![], vec![pk.clone(), pk.clone()], vec![pk; 1025]] {
        let mut output = Vec::new();
        assert!(matches!(
            encrypt(&key, &list, io::empty(), &mut output),
            Err(Error::InvalidRecipients)
        ));
        assert!(output.is_empty());
    }
}

#[test]
fn authentication_failures_are_opaque_and_release_nothing() {
    let sender = SecretKey::generate().unwrap();
    let receivers = [SecretKey::generate().unwrap()];
    let senders = [sender.public_key()];
    let recipients = [receivers[0].public_key(), sender.public_key()];
    let mut msg = Vec::new();
    encrypt(&sender, &recipients, b"payload".as_slice(), &mut msg).unwrap();
    let reject = |keys: &[SecretKey], acceptable: &[PublicKey], data: &[u8]| {
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(keys, acceptable, data, &mut output),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());
    };
    reject(&[], &senders, &msg);
    reject(&receivers, &[], &msg);
    reject(&receivers, &recipients[..1], &msg);
    reject(&[SecretKey::generate().unwrap()], &senders, &msg);
    let body = 67 + 2 * 1680;
    for n in [0, 1, 2, 3, 67, body - 1, body, body + 4642, msg.len() - 1] {
        reject(&receivers, &senders, &msg[..n]);
    }
    // Every part of both blocks matters, including the other recipient's block.
    for i in [
        0,
        1,
        2,
        3,
        67,
        67 + 1568,
        67 + 1632,
        67 + 1664,
        67 + 1680,
        67 + 1680 + 1568,
        67 + 1680 + 1632,
        body - 1,
        body,
        body + 7,
        msg.len() - 1,
    ] {
        msg[i] ^= 1;
        reject(&receivers, &senders, &msg);
        msg[i] ^= 1;
    }
    msg[67..body].rotate_left(1680);
    reject(&receivers, &senders, &msg);
    msg[67..body].rotate_right(1680);
    msg.push(0);
    reject(&receivers, &senders, &msg);
}

struct ChangingFile(Cursor<Vec<u8>>);

impl Read for ChangingFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Seek for ChangingFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.get_mut()[67 + 1680] ^= 1;
        self.0.seek(pos)
    }
}

#[test]
fn changing_ciphertext_between_passes_is_rejected() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, b"payload".as_slice(), &mut msg).unwrap();
    let mut output = Vec::new();
    let result = decrypt_seekable(&keys, &public, ChangingFile(Cursor::new(msg)), &mut output);
    assert!(matches!(result, Err(Error::InvalidMessage)));
    assert!(output.is_empty());
}

impl Write for Failed {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("write failed"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn signcryption_propagates_io_failures() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, b"payload".as_slice(), &mut msg).unwrap();
    assert!(matches!(
        encrypt(&keys[0], &public, io::empty(), Failed),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        encrypt(&keys[0], &public, Failed, io::sink()),
        Err(Error::Io(_))
    ));
    assert!(matches!(
        decrypt(&keys, &public, &msg[..], Failed),
        Err(Error::Io(_))
    ));
    let mut output = Vec::new();
    assert!(matches!(
        decrypt(&keys, &public, msg.as_slice().chain(Failed), &mut output),
        Err(Error::Io(_))
    ));
    assert!(output.is_empty());
}

#[test]
fn maximum_recipient_count_and_empty_body() {
    let key = SecretKey::generate().unwrap();
    let mut recipients = vec![key.public_key()];
    for _ in 1..1024 {
        recipients.push(SecretKey::generate().unwrap().public_key());
    }
    let mut msg = Vec::new();
    encrypt(&key, &recipients, io::empty(), &mut msg).unwrap();
    assert_eq!(&msg[..3], &[1, 4, 0]);
    assert_eq!(msg.len(), 1_725_030);
    let mut output = Vec::new();
    let matched =
        decrypt_seekable(&[key], &recipients[..1], Cursor::new(msg), &mut output).unwrap();
    assert_eq!(matched.sender, recipients[0]);
    assert_eq!(matched.recipient, recipients[0]);
    assert!(output.is_empty());
}
