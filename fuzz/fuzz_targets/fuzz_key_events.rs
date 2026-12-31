#![no_main]

use actual_trash_fuzz::{
    Cursor,
    key_events::{EVENTS, HISTORY, KEYS, REVOKE},
    mutate_template,
};
use actual_trash_keys::{Event, Identity, State, decode_revoke, encode_revoke, leaf_hash};
use libfuzzer_sys::fuzz_target;

fn check_binary(bytes: &[u8]) {
    let len = match (bytes.first(), bytes.get(2665)) {
        (Some(2), _) => Some(7220),
        (Some(1), Some(0)) => Some(7293),
        (Some(1), Some(1)) => Some(8861),
        (None, _) | (Some(1), None) => None,
        _ => {
            assert!(Event::decode(bytes).is_err());
            assert!(Event::parse(bytes).is_err());
            return;
        }
    };
    let stream = Event::decode(bytes).unwrap();
    assert_eq!(
        stream.map(|(event, tail)| (event.as_bytes(), tail)),
        len.and_then(|n| bytes.split_at_checked(n))
    );
    let parsed = Event::parse(bytes);
    assert_eq!(parsed.is_ok(), len == Some(bytes.len()));
    let Ok(event) = parsed else { return };
    assert_eq!(event.is_revoke(), bytes[0] == 2);
    let Ok(verified) = event.verify() else { return };
    let result = verified.transition(None);
    if event.is_revoke() {
        assert_eq!(result, Ok(State::Revoked));
        assert_eq!(
            decode_revoke(&encode_revoke(bytes).unwrap())
                .unwrap()
                .as_bytes(),
            bytes
        );
    } else if bytes[2593..2601] == [0; 8] {
        assert_eq!(bytes[2601..2665], [0; 64]);
        let State::Active {
            seq,
            ek,
            leaf_hash: hash,
        } = result.unwrap()
        else {
            panic!("Publish must produce an active state");
        };
        assert_eq!(seq, 0);
        assert_eq!(hash, leaf_hash(bytes));
        assert_eq!(ek.is_some(), bytes[2665] == 1);
        if let Some(ek) = ek {
            assert_eq!(ek.as_bytes(), &bytes[2666..4234]);
        }
    } else {
        assert!(result.is_err());
    }
}

fn check_text(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let id = text.parse::<Identity>();
    let canonical =
        bytes.len() == 128 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    assert_eq!(id.is_ok(), canonical);
    if let Ok(id) = id {
        assert_eq!(id.to_string(), text);
    }
    if let Ok(decoded) = decode_revoke(text) {
        assert_eq!(decoded.encode(), text);
        assert_eq!(encode_revoke(decoded.as_bytes()).unwrap(), text);
    }
}

fuzz_target!(|data: &[u8]| {
    check_binary(data);
    check_text(data);

    // Short inputs exercise interior fields without rediscovering a long signature.
    let mut input = Cursor::new(data);
    let mode = input.u8();
    let template = &HISTORY[usize::from(input.u8()) % (REVOKE + 1)];
    let op = input.u8();
    let pos = input.u32();
    let aux = input.u16();
    let mutate = |bytes: &[u8]| mutate_template(bytes, op, pos, aux, input.rest());
    match mode % 4 {
        0 => check_binary(&mutate(template)),
        1 => check_text(&mutate(EVENTS.field("revoke_text").as_bytes())),
        2 => check_text(&mutate(KEYS.field("id").as_bytes())),
        _ => {
            let mut damaged = template.clone();
            damaged[pos as usize % template.len()] ^= 1 << (aux % 8);
            assert!(Event::parse(&damaged).and_then(Event::verify).is_err());
        }
    }
});
