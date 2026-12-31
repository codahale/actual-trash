#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::{
    Cursor,
    key_events::certificates::{DATA, KEYS, pins},
    mutate_template,
};
use actual_trash_keys::{
    Identity,
    certificate::{Body, CosignResponse, Signature},
};
use libfuzzer_sys::fuzz_target;

static CHECKPOINT: LazyLock<Vec<u8>> = LazyLock::new(|| DATA.bytes_vec("all_12"));

// Build exact frames for every signer subset, including short quorums.
fn subset(mask: u8) -> Vec<u8> {
    let bitmap = Body::PREFIX + size_of::<Signature>();
    let mut bytes = CHECKPOINT[..bitmap].to_vec();
    bytes.push(mask);
    let (replies, tail) = CHECKPOINT[bitmap + 1..].as_chunks::<{ CosignResponse::SIZE }>();
    assert!(tail.is_empty());
    for (i, reply) in replies.iter().enumerate() {
        if mask & (0x80 >> i) != 0 {
            bytes.extend_from_slice(reply);
        }
    }
    bytes
}

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    let selector = input.u8();
    let mode = selector % 4;
    let selected = (mode == 2).then(|| subset(selector & 0xf0));
    let bytes = if mode == 0 {
        input.rest().to_vec()
    } else {
        let template = match mode {
            1 => &CHECKPOINT[..Body::PREFIX],
            2 => selected.as_deref().unwrap(),
            _ => &CHECKPOINT,
        };
        mutate_template(template, input.u8(), input.u32(), input.u16(), input.rest())
    };
    if let Ok(body) = Body::parse(&bytes) {
        assert_eq!(body.encode(), bytes);
        assert_eq!(Body::framed_len(&bytes).unwrap(), bytes.len());
    }
    let pins = pins();
    let own = &KEYS[usize::from(selector >> 2) % KEYS.len()];
    let complete = pins.verify(&bytes);
    if selected.as_ref() == Some(&bytes) {
        assert_eq!(complete.is_ok(), (selector >> 4).count_ones() >= 3);
    }
    let deferred = pins.check_catchup(&bytes, Identity::from(own), 12, None);
    assert_eq!(
        deferred.is_ok_and(|checked| {
            checked
                .own()
                .is_none_or(|reply| checked.body().verify_reply(own, reply).is_ok())
        }),
        complete
            .as_ref()
            .is_ok_and(|cert| cert.body().tree_size() == 12)
    );
    if let Ok(cert) = complete {
        let bitmap = cert.body().encoded_len() + size_of::<Signature>();
        assert_eq!(bytes[bitmap] & 15, 0);
        let count = bytes[bitmap].count_ones() as usize;
        assert!(count >= 3);
        assert_eq!(cert.replies().len(), count);
        assert_eq!(bytes.len(), bitmap + 1 + count * CosignResponse::SIZE);
        assert_eq!(
            pins.assemble(cert.body(), cert.signature(), cert.replies())
                .unwrap(),
            bytes
        );
    }
});
