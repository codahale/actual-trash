#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::{
    Cursor,
    key_events::checkpoints::{DATA, check_entries},
    mutate_template,
};
use actual_trash_keys::checkpoint::{CheckpointBuilder, CosignResponse, WitnessedCheckpoint};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        LazyLock::force(&DATA);
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 5;
        if mode == 0 {
            let policy = input.u8();
            let ops = input.rest();
            check_entries(policy, &ops[..ops.len().min(8)]);
            return;
        }
        let reply = mode >= 3;
        let template = if reply { &DATA.replies[3] } else { &DATA.checkpoint };
        let bytes = if mode == 1 || mode == 3 {
            input.rest().to_vec()
        } else {
            mutate_template(template, input.u8(), input.u32(), input.u16(), input.rest())
        };
        if reply {
            let key = &DATA.keys[0];
            if let Ok(response) = CosignResponse::parse(&bytes)
                && response.verify(key, &DATA.bodies[3]).is_ok() {
                let signed = DATA.bodies[3].signing_request(&DATA.log).unwrap()
                    .finish(DATA.checkpoint[136..4763].try_into().unwrap()).unwrap();
                let mut builder = CheckpointBuilder::new(signed);
                builder.add(key, &bytes).unwrap();
                assert_eq!(DATA.verify(builder.as_bytes(), 1, 1).unwrap(), DATA.bodies[3]);
            }
        } else if let Ok(parsed) = WitnessedCheckpoint::parse(&bytes) {
            assert_eq!(parsed.as_bytes(), bytes);
            let count = usize::from(u16::from_be_bytes([bytes[4763], bytes[4764]]));
            assert!(count <= 256);
            assert_eq!(bytes.len(), 4765 + count * 4699);
            if let Ok(body) = DATA.verify(&bytes, 3, 2) {
                assert_eq!(DATA.verify(&bytes, 0, 0).unwrap(), body);
                assert!(count >= 2);
            }
        }
    }
);
