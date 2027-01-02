#![no_main]

use actual_trash_fuzz::{Cursor, mutate_template};
use actual_trash_history::{History, Identity, Statement, verify};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use verified_garbage::hashes::sha512::Sha512;

#[allow(dead_code)]
#[path = "../../test-support/vector.rs"]
mod vector;

const VECTORS: vector::Vector = vector::Vector(include_str!("../../vectors/history.txt"));
static UPDATE: LazyLock<Vec<u8>> = LazyLock::new(|| VECTORS.bytes_vec("update"));
static REVOCATION: LazyLock<Vec<u8>> = LazyLock::new(|| VECTORS.bytes_vec("revocation"));
static ID: LazyLock<Identity> = LazyLock::new(|| Identity::from_bytes(VECTORS.bytes("id")));

// Reconstruct the exact signed bytes from the public statement fields and
// independently verify the signature over that encoding.
fn check_encoding(statement: &Statement, bytes: &[u8]) {
    let vk = statement.verifying_key();
    assert_eq!(Identity::from(vk), *ID);
    let mut encoded = Vec::new();
    let context: &[u8] = if let Some((sequence, ek)) = statement.update() {
        encoded.push(0);
        encoded.extend_from_slice(vk.as_bytes());
        encoded.extend_from_slice(&sequence.to_be_bytes());
        encoded.extend_from_slice(ek.as_bytes());
        b"actual-trash sig:history:encryption-key"
    } else {
        encoded.push(1);
        encoded.extend_from_slice(vk.as_bytes());
        b"actual-trash sig:history:revocation"
    };
    let (received, signature) = bytes.split_at(encoded.len());
    assert_eq!(received, encoded);
    let mut hash = Sha512::default();
    hash.update(b"actual-trash hash:history:statement");
    hash.update(received);
    vk.verify(&hash.finalize(), context, signature.try_into().unwrap())
        .unwrap();
}

fn check(bytes: &[u8]) {
    let mut history = History::new(*ID);
    history.verify_and_insert(&UPDATE).unwrap();
    let initial = history.status();
    let result = verify(*ID, bytes);
    let inserted = history.verify_and_insert(bytes);
    match result {
        Ok(statement) => {
            check_encoding(&statement, bytes);
            let mut wrong_id = *ID.as_bytes();
            wrong_id[63] ^= 1;
            assert!(verify(Identity::from_bytes(wrong_id), bytes).is_err());
            assert_eq!(inserted.unwrap(), history.statements().len() == 2);
            assert!(history.statements().contains(&statement));
        }
        Err(_) => {
            assert!(inserted.is_err());
            assert_eq!(history.statements().len(), 1);
            assert_eq!(history.status(), initial);
        }
    }
}

fuzz_target!(
    init: {
        check(&UPDATE);
        check(&REVOCATION);
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let template = match input.u8() % 3 {
            0 => return check(input.rest()),
            1 => &*UPDATE,
            _ => &*REVOCATION,
        };
        let bytes = mutate_template(template, input.u8(), input.u32(), input.u16(), input.rest());
        check(&bytes);
    }
);
