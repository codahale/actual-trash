use std::io::{self, Cursor};

use actual_trash::{Error, SecretKey, verify, verify_many, verify_readers};

#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;
#[path = "support/fail_read_after.rs"]
mod fail_read_after;
use fail_read_after::FailReadAfter;

const S: usize = 1 << 20;

fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut out)
        .unwrap();
    out
}

#[test]
fn mixed_signatures_share_one_pass_and_preserve_matching_order() {
    let [a, b, c] = [1, 2, 3].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let signers = [a.public_key(), b.public_key(), c.public_key()];
    let file = vec![5; 4 * S + 1];
    let first = indexed(&b, &file);
    let second = a.sign(file.as_slice()).unwrap();
    let mut bad = indexed(&c, &file);
    *bad.last_mut().unwrap() ^= 1;
    let signatures = [bad.as_slice(), &first, &second, &first[..4659]];
    let steps = [0, 311, 19];
    let mut readers = signatures.map(|s| Scheduled::new(s, &steps));
    let mut staged = Vec::new();
    let keys = verify_readers(
        &signers,
        Scheduled::new(file.as_slice(), &steps),
        &mut readers,
        2,
        &mut staged,
    )
    .unwrap();
    assert_eq!(keys, [&signers[1], &signers[0]]);
    assert_eq!(staged, file);
    assert!(matches!(
        verify_many(&signers, file.as_slice(), &signatures, 3),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn an_invalid_index_never_counts_as_its_prefix() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let signers = [key.public_key()];
    for length in [0, 1, 2 * S + 13] {
        let file = vec![42; length];
        let mut sig = indexed(&key, &file);
        let check = |s: &[u8]| verify(&signers, file.as_slice(), s).is_ok();
        for at in [0, 4658, 4659, 4660, 4730, sig.len() - 1] {
            assert_eq!(check(&sig[..at]), at == 4659);
        }
        for at in [0, 32, 4659, 4667, sig.len() - 1] {
            sig[at] ^= 1;
            assert!(!check(&sig));
            sig[at] ^= 1;
        }
        sig.push(0);
        assert!(!check(&sig));
        assert_eq!(
            verify_many(&signers, file.as_slice(), &[&sig[..], &sig[..4659]], 1).unwrap(),
            [&signers[0]]
        );
    }
}

#[test]
fn a_signature_read_error_fails_the_whole_operation() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let file = vec![0; S + 1];
    let sig = indexed(&key, &file);
    for at in [0, 4659, 4731, sig.len()] {
        let mut readers =
            [sig.len() + 1, at].map(|cut| FailReadAfter(Cursor::new(sig.as_slice()), cut));
        assert!(matches!(
            verify_readers(
                &[key.public_key()],
                file.as_slice(),
                &mut readers,
                1,
                io::sink()
            ),
            Err(Error::Io(_))
        ));
    }
}
