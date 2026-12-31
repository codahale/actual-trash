//! Independent OpenSSL signatures, wire encodings, state transitions, and log trees.
#[path = "vectors/certificate.rs"]
mod certificate;
#[path = "vectors/checkpoint.rs"]
mod checkpoint;
#[path = "vectors/client.rs"]
mod client;
#[path = "vectors/directory.rs"]
mod directory;
#[path = "vectors/server.rs"]
mod server;
pub mod support;
#[path = "vectors/tlog.rs"]
mod tlog;

use actual_trash_keys::{
    DecapsulationKey1024, Error, Event, Identity, SigningRequest, State, decode_revoke,
    encode_revoke, leaf_hash,
};
use support::{
    EVENTS, KEYS, checkpoints, client as client_support, log,
    vector::{Vector, mldsa_sign_with_rnd},
};
use verified_garbage::mldsa87::SigningKey87;

fn check_request(name: &str, sk: &SigningKey87, request: SigningRequest<'_>) -> Vec<u8> {
    let message = EVENTS.bytes_vec(&format!("{name}_message"));
    assert_eq!(request.message(), message);
    let signature = mldsa_sign_with_rnd(
        sk,
        request.context(),
        request.message(),
        &EVENTS.bytes(&format!("{name}_rnd")),
    );
    let bytes = request.finish(&signature).unwrap();
    assert_eq!(bytes, EVENTS.bytes_vec(name));
    assert_eq!(leaf_hash(&bytes), EVENTS.bytes(&format!("{name}_leaf")));
    let event = Event::parse(&bytes).unwrap();
    assert_eq!(event.identity(), Identity::from(sk.verifying_key()));
    assert_eq!(event.identity().to_string(), KEYS.field("id"));
    assert_eq!(event.identity(), KEYS.field("id").parse().unwrap());
    bytes
}

#[test]
fn published_histories() {
    let sk = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    let dk0 = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
    let dk1 = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_1")).unwrap();

    let publish = |name, previous: Option<&State>, dk: Option<&DecapsulationKey1024>, seq| {
        let request = SigningRequest::publish(sk.verifying_key(), previous, dk).unwrap();
        assert_eq!(request.context(), b"actual-trash-v1 sig:key:publish");
        let bytes = check_request(name, &sk, request);
        assert_eq!(bytes.len(), if dk.is_some() { 8861 } else { 7293 });
        let event = Event::parse(&bytes).unwrap();
        assert!(!event.is_revoke());
        event.precheck(previous).unwrap();
        let state = event.verify().unwrap().transition(previous).unwrap();
        assert_eq!(
            state,
            State::Active {
                seq,
                ek: dk.map(|dk| Box::new(dk.encapsulation_key().clone())),
                leaf_hash: EVENTS.bytes(&format!("{name}_leaf")),
            }
        );
        state
    };
    let registered = publish("register", None, None, 0);
    let initial = publish("initial", None, Some(&dk0), 0);
    publish("enable", Some(&registered), Some(&dk0), 1);
    publish("retire", Some(&initial), None, 1);
    let rotated = publish("rotate", Some(&initial), Some(&dk1), 1);
    publish("retire_after_rotate", Some(&rotated), None, 2);
}

#[test]
fn sidewalk_revoke_from_seed() {
    let sk = SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap();
    let request = SigningRequest::revoke(sk.verifying_key());
    assert_eq!(request.context(), b"actual-trash-v1 sig:key:revoke");
    let bytes = check_request("revoke", &sk, request);
    assert_eq!(bytes.len(), 7220);
    let text = EVENTS.field("revoke_text");
    assert_eq!(text.len(), 9627);
    assert_eq!(encode_revoke(&bytes).unwrap(), text);
    let decoded = decode_revoke(text).unwrap();
    assert_eq!(decoded.as_bytes(), bytes);
    assert_eq!(decoded.identity(), Identity::from(sk.verifying_key()));
    assert_eq!(decoded.encode(), text);
    let event = Event::parse(decoded.as_bytes()).unwrap();
    assert!(event.is_revoke());
    assert_eq!(event.verify().unwrap().transition(None), Ok(State::Revoked));
    assert_eq!(
        event.verify().unwrap().transition(Some(&State::Revoked)),
        Err(Error::Conflict)
    );
}

#[test]
fn standalone_rejections() {
    for (name, error) in [
        ("nonzero_previous", Error::Malformed),
        ("invalid_key", Error::InvalidKey),
        ("wrong_context", Error::InvalidSignature),
    ] {
        let bytes = EVENTS.bytes_vec(name);
        let event = Event::parse(&bytes).unwrap();
        assert_eq!(event.precheck(None), Ok(()));
        assert_eq!(event.verify().err(), Some(error));
    }
    let bytes = EVENTS.bytes_vec("wrong_context");
    assert_eq!(encode_revoke(&bytes), Err(Error::InvalidSignature));
    let vk = actual_trash_keys::VerifyingKey87::from_bytes(&KEYS.bytes("vk"));
    assert_eq!(
        SigningRequest::revoke(&vk).finish_revoke(bytes.last_chunk().unwrap()),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        SigningRequest::publish(&vk, None, None)
            .unwrap()
            .finish_revoke(bytes.last_chunk().unwrap()),
        Err(Error::Malformed)
    );
    assert_eq!(
        SigningRequest::revoke(&vk).finish(bytes.last_chunk().unwrap()),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        encode_revoke(&EVENTS.bytes_vec("initial")),
        Err(Error::Malformed)
    );
}

#[test]
fn exact_framing() {
    for name in ["initial", "register", "revoke"] {
        let mut bytes = EVENTS.bytes_vec(name);
        for end in 0..bytes.len() {
            assert!(Event::parse(&bytes[..end]).is_err());
        }
        bytes.push(0);
        assert!(Event::parse(&bytes).is_err());
        bytes.pop();
        for tag in [0, 3, 255] {
            bytes[0] = tag;
            assert!(Event::parse(&bytes).is_err());
        }
    }
    for (name, bad_flag) in [
        ("initial", 0),
        ("register", 1),
        ("initial", 2),
        ("register", 255),
    ] {
        let mut bytes = EVENTS.bytes_vec(name);
        bytes[2665] = bad_flag;
        assert!(Event::parse(&bytes).is_err());
    }
}

#[test]
fn strict_text_encodings() {
    let id = KEYS.field("id");
    for bad in [
        id[..127].to_owned(),
        id.to_uppercase(),
        format!(" {id}"),
        format!("+{}", &id[1..]),
        format!("{}\n", &id[1..]),
        format!("é{}", &id[2..]),
    ] {
        assert!(bad.parse::<Identity>().is_err());
    }
    let text = EVENTS.field("revoke_text");
    for bad in [
        format!("{text}="),
        text[1..].to_owned(),
        format!("{}=", &text[..9626]),
        format!("+{}", &text[1..]),
        format!("/{}", &text[1..]),
        format!(" {}", &text[1..]),
    ] {
        assert_eq!(decode_revoke(&bad), Err(Error::Malformed));
    }
    // 7220 mod 3 = 2. The last two bits of the final symbol must be zero.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet
        .iter()
        .position(|b| *b == text.as_bytes()[9626])
        .unwrap();
    for extra in 1..=3 {
        let bad = format!("{}{}", &text[..9626], char::from(alphabet[last | extra]));
        assert_eq!(decode_revoke(&bad), Err(Error::Malformed));
    }
    let bad = format!(
        "{}{}",
        if text.starts_with('A') { 'B' } else { 'A' },
        &text[1..]
    );
    assert!(decode_revoke(&bad).is_err());
}

#[test]
fn conflict_rechecked_after_verification() {
    let initial = EVENTS.bytes_vec("initial");
    let state = Event::parse(&initial)
        .unwrap()
        .verify()
        .unwrap()
        .transition(None)
        .unwrap();
    let rotate = EVENTS.bytes_vec("rotate");
    let retire = EVENTS.bytes_vec("retire");
    let a = Event::parse(&rotate).unwrap();
    let b = Event::parse(&retire).unwrap();
    a.precheck(Some(&state)).unwrap();
    b.precheck(Some(&state)).unwrap();
    let verified = b.verify().unwrap();
    let winner = a.verify().unwrap().transition(Some(&state)).unwrap();
    assert_eq!(verified.transition(Some(&winner)), Err(Error::Conflict));
}
