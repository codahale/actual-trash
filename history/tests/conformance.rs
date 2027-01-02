//! HISTORY.md Appendix A, using independently generated Python/OpenSSL vectors.
#[path = "../../test-support/vector.rs"]
mod vector;

use actual_trash_history::{
    DecapsulationKey1024, Event, History, Identity, SignError, Signer, SigningKey87, State, Status,
    VerifyingKey87, verify,
};
use vector::{Vector, mldsa_sign_with_rnd};
use verified_garbage::hashes::sha512::Sha512;

const KEYS: Vector = Vector(include_str!("../../vectors/keys.txt"));
const HISTORY: Vector = Vector(include_str!("../../vectors/history.txt"));
const UPDATE: &[u8] = b"actual-trash sig:history:encryption-key";
const REVOCATION: &[u8] = b"actual-trash sig:history:revocation";
const SEQUENCE: u64 = 0x0102030405060708;

fn signing_key() -> SigningKey87 {
    SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap()
}

fn identity() -> Identity {
    Identity::from_bytes(HISTORY.bytes("id"))
}

// Replay the Appendix A signing randomness only in this test.
struct VectorSigner(SigningKey87);

impl Signer for VectorSigner {
    fn verifying_key(&self) -> &VerifyingKey87 {
        self.0.verifying_key()
    }

    fn try_sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
        let name = match context {
            UPDATE => "update",
            REVOCATION => "revocation",
            _ => panic!("unexpected signing context"),
        };
        assert_eq!(message, HISTORY.bytes::<64>(&format!("{name}_digest")));
        let rnd = HISTORY.bytes(&format!("{name}_rnd"));
        Ok(mldsa_sign_with_rnd(&self.0, context, message, &rnd))
    }
}

#[test]
fn reproduce_wire_encodings() {
    let signer = VectorSigner(signing_key());
    let dk = DecapsulationKey1024::from_seed(&HISTORY.bytes("kem_seed")).unwrap();
    assert_eq!(identity(), Identity::from(signer.verifying_key()));
    assert_eq!(SEQUENCE.to_be_bytes(), HISTORY.bytes("sequence"));

    let update = Event::update(&signer, SEQUENCE, dk.encapsulation_key()).unwrap();
    let revocation = Event::revocation(&signer).unwrap();
    for (name, event, len) in [("update", update, 8796), ("revocation", revocation, 7220)] {
        let bytes = HISTORY.bytes_vec(name);
        assert_eq!(bytes.len(), len);
        assert_eq!(event.as_bytes(), bytes);
        assert_eq!(
            Sha512::digest(&bytes),
            HISTORY.bytes(&format!("{name}_sha512"))
        );
        assert_eq!(&verify(identity(), &bytes).unwrap(), event.statement());
    }
}

#[test]
fn repeated_update_and_revocation_in_both_orders() {
    let update = HISTORY.bytes_vec("update");
    let revocation = HISTORY.bytes_vec("revocation");
    let dk = DecapsulationKey1024::from_seed(&HISTORY.bytes("kem_seed")).unwrap();
    let again = Event::update(&signing_key(), SEQUENCE, dk.encapsulation_key()).unwrap();
    assert_ne!(again.as_bytes(), update);

    let mut history = History::new(identity());
    assert!(history.verify_and_insert(&update).unwrap());
    assert!(!history.verify_and_insert(again.as_bytes()).unwrap());
    assert_eq!(history.statements().len(), 1);
    assert_eq!(history.status().state(), State::Active(SEQUENCE));
    assert_eq!(
        history.status().encryption_key(),
        Some(dk.encapsulation_key())
    );
    assert!(history.verify_and_insert(&revocation).unwrap());
    assert_eq!(history.status().state(), State::Revoked);

    let mut reversed = History::new(identity());
    assert!(reversed.verify_and_insert(&revocation).unwrap());
    assert_eq!(reversed.status().state(), State::Revoked);
    assert!(reversed.verify_and_insert(&update).unwrap());
    assert_eq!(reversed.status().state(), State::Revoked);
    assert_eq!(reversed, history);
}

fn reject(bytes: &[u8]) {
    assert!(verify(identity(), bytes).is_err());
    let mut history = History::new(identity());
    history
        .verify_and_insert(&HISTORY.bytes_vec("update"))
        .unwrap();
    let before = history.status();
    assert!(history.verify_and_insert(bytes).is_err());
    assert_eq!(history.statements().len(), 1);
    assert_eq!(history.status(), before);
}

fn digest(statement: &[u8]) -> [u8; 64] {
    let mut h = Sha512::default();
    h.update(b"actual-trash hash:history:statement");
    h.update(statement);
    h.finalize()
}

#[test]
fn reject_wrong_framing_identity_and_signing_inputs() {
    let sk = signing_key();
    for (name, context, other) in [
        ("update", UPDATE, REVOCATION),
        ("revocation", REVOCATION, UPDATE),
    ] {
        let bytes = HISTORY.bytes_vec(name);
        reject(&bytes[..bytes.len() - 1]);
        reject(&[bytes.as_slice(), &[0]].concat());
        let mut unknown = bytes.clone();
        unknown[0] = 2;
        reject(&unknown);
        let mut wrong = *identity().as_bytes();
        wrong[63] ^= 1;
        assert!(verify(Identity::from_bytes(wrong), &bytes).is_err());

        let m = &bytes[..bytes.len() - VerifyingKey87::SIGNATURE_SIZE];
        for (message, ctx) in [
            (digest(m).as_slice(), other),
            (m, context),
            (&Sha512::digest(m), context),
            (&digest(&m[1..]), context),
        ] {
            let sig = sk.sign_deterministic(message, ctx).unwrap();
            reject(&[m, &sig].concat());
        }
    }
}

#[test]
fn reject_reversed_sequence_and_signed_noncanonical_kem_key() {
    let mut bytes = HISTORY.bytes_vec("update");
    let start = 1 + VerifyingKey87::SIZE;
    bytes[start..start + 8].reverse();
    reject(&bytes);

    bytes[start..start + 8].reverse();
    // Encode exactly q = 3329 in the low 12 bits of the first coefficient.
    bytes[start + 8] = 0x01;
    bytes[start + 9] = (bytes[start + 9] & 0xf0) | 0x0d;
    let (m, sig) = bytes
        .split_last_chunk_mut::<{ VerifyingKey87::SIGNATURE_SIZE }>()
        .unwrap();
    let sk = signing_key();
    let d = digest(m);
    *sig = sk.sign_deterministic(&d, UPDATE).unwrap();
    sk.verifying_key().verify(&d, UPDATE, sig).unwrap();
    reject(&bytes);
}

#[test]
fn every_delivery_order_retains_the_superseded_conflict() {
    let sk = signing_key();
    let [a, b, c] = [1, 2, 3].map(|seed| DecapsulationKey1024::from_seed(&[seed; 64]).unwrap());
    let events = [
        Event::update(&sk, 7, a.encapsulation_key()).unwrap(),
        Event::update(&sk, 7, b.encapsulation_key()).unwrap(),
        Event::update(&sk, 9, c.encapsulation_key()).unwrap(),
    ];
    let mut expected = History::new(identity());
    for event in &events {
        expected.insert(event.statement().clone()).unwrap();
    }
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut history = History::new(identity());
        let mut status = Status::new(identity());
        for index in order {
            status.apply(events[index].statement()).unwrap();
            history.verify_and_insert(events[index].as_bytes()).unwrap();
        }
        let audit = history.audit(&expected).unwrap();
        assert_eq!(status, audit.observed_status);
        assert_eq!(audit.observed_status.state(), State::Active(9));
        assert_eq!(
            audit.observed_status.encryption_key(),
            Some(c.encapsulation_key())
        );
        assert_eq!(audit.conflicts, [7].into());
    }
}
