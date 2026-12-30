#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::{
    Cursor,
    key_events::checkpoints::{DATA, check_history},
    mutate_template,
};
use actual_trash_keys::witness::{CosignRequest, Decision, Signing, WitnessState};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        LazyLock::force(&DATA);
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 3;
        if mode == 0 {
            let ops = input.rest();
            check_history(&ops[..ops.len().min(12)]);
            return;
        }
        let old = usize::from(input.u8() % 4);
        let bytes = if mode == 1 {
            input.rest().to_vec()
        } else {
            let template = DATA.request(old, 3);
            mutate_template(template, input.u8(), input.u32(), input.u16(), input.rest())
        };
        let Ok(parsed) = CosignRequest::parse(&bytes) else { return };
        assert_eq!(parsed.encode(), bytes);
        assert_eq!(bytes.len(), 4772 + usize::from(bytes[8]) * 64);
        assert!(bytes[8] <= 65);
        let Ok(request) = parsed.verify(&DATA.log) else { return };
        let mut state = WitnessState::restore(&DATA.log, &DATA.keys[0], DATA.bodies[old], None).unwrap();
        match state.plan(request) {
            Ok(Decision::Advance(proposal)) => {
                let sign = proposal.commit(|expected, new| {
                    assert_eq!(expected, &DATA.bodies[old]);
                    assert!(new.tree_size() > old as u64);
                    true
                }).unwrap();
                let Signing::Request(sign) = sign.at(Some(100)).unwrap() else {panic!()};
                assert_eq!(&sign.message()[8..], &bytes[bytes.len() - 4763..bytes.len() - 4627]);
            }
            Ok(Decision::Current(current)) => {
                let Signing::Request(sign) = current.at(Some(100)).unwrap() else {panic!()};
                assert_eq!(&sign.message()[8..], DATA.bodies[old].as_bytes());
            }
            Err(_) => assert_eq!(state.last_body(), DATA.bodies[old]),
        }
        assert!(state.last_signed().is_none());
    }
);
