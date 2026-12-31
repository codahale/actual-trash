#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::{
    Cursor,
    key_events::certificates::{DATA, pins},
    mutate_template,
};
use actual_trash_keys::certificate::{Body, CosignResponse, Signature};
use libfuzzer_sys::fuzz_target;

static CHECKPOINT: LazyLock<Vec<u8>> = LazyLock::new(|| DATA.bytes_vec("all_12"));

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    let mode = input.u8() % 4;
    let template = if mode == 1 {
        &CHECKPOINT[..Body::PREFIX]
    } else {
        &CHECKPOINT
    };
    let bytes = if mode == 0 {
        input.rest().to_vec()
    } else {
        mutate_template(template, input.u8(), input.u32(), input.u16(), input.rest())
    };
    if let Ok(body) = Body::parse(&bytes) {
        assert_eq!(body.encode(), bytes);
        assert_eq!(Body::framed_len(&bytes).unwrap(), bytes.len());
    }
    let pins = pins();
    if let Ok(cert) = pins.verify(&bytes) {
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
