use std::io::{self, Read};

use actual_trash::{Error, PreparedPassphrase, PublicKey, SIGNATURE_SIZE, SecretKey, verify};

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

    let passphrase = PreparedPassphrase::assume_prepared("café").unwrap();
    let first = key.encrypt(passphrase).unwrap();
    let second = key.encrypt(passphrase).unwrap();
    assert_eq!(first.len(), 86);
    assert_ne!(first, second);
    let restored = SecretKey::decrypt(format!("{first}\n").as_bytes(), passphrase).unwrap();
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
