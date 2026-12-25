#![no_main]

use actual_trash_fuzz::{
    Cursor,
    layout::{FLAT, INDEX_ROOT, OUTBOARD, SALT, TAG, VK, indexed_len},
    signatures::{SIG_LENGTHS, SigMutation, check_sig_mutation, sig_fixtures},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        let _ = sig_fixtures();
    },
    |data: &[u8]| {
    let mut input = Cursor::new(data);
    let case = usize::from(input.u8()) % SIG_LENGTHS.len();
    let mutation = match input.u8() % 6 {
        0 => SigMutation::Intact,
        1 => SigMutation::SigTruncate,
        2 => SigMutation::SigFlip,
        3 => SigMutation::FileFlip,
        4 => SigMutation::FileTruncate,
        _ => SigMutation::FileAppend,
    };
    let region = input.u8();
    let pos = input.u32() as usize;

    let len = SIG_LENGTHS[case];
    let size = indexed_len(len);
    let at = match mutation {
        SigMutation::Intact | SigMutation::FileAppend => 0,
        SigMutation::SigTruncate | SigMutation::SigFlip => {
            let fields = [
                0,
                TAG,
                TAG + VK,
                TAG + VK + SALT,
                FLAT,
                INDEX_ROOT,
                OUTBOARD,
                size,
                size + 1,
            ];
            let r = usize::from(region) % 8;
            let start = fields[r];
            let span = fields[r + 1] - start;
            if span == 0 { start } else { start + pos % span }
        }
        SigMutation::FileFlip => {
            if len == 0 {
                0
            } else {
                pos % len
            }
        }
        SigMutation::FileTruncate => pos % (len + 1),
    };
    check_sig_mutation(case, mutation, at);
});
