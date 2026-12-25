use super::{
    signatures_support::{SIG_LENGTHS, SigMutation, check_sig_mutation},
    *,
};

#[test]
fn damaged_signatures_boundaries() {
    for case in 0..SIG_LENGTHS.len() {
        check_sig_mutation(case, SigMutation::Intact, 0);
    }
    let case = 15; // 8 * SEGMENT + 1
    let len = SIG_LENGTHS[case];
    let size = indexed_len(len);
    for at in [
        0,
        TAG,
        TAG + VK,
        TAG + VK + SALT,
        FLAT - 1,
        FLAT,
        INDEX_ROOT,
        OUTBOARD - 1,
        OUTBOARD,
        size - 1,
        size,
    ] {
        check_sig_mutation(case, SigMutation::SigTruncate, at);
        check_sig_mutation(case, SigMutation::SigFlip, at);
    }
    for at in [0, SEGMENT - 1, SEGMENT, 4 * SEGMENT, len - 1] {
        check_sig_mutation(case, SigMutation::FileFlip, at);
        check_sig_mutation(case, SigMutation::FileTruncate, at);
    }
    check_sig_mutation(case, SigMutation::FileAppend, 0);
    check_sig_mutation(0, SigMutation::SigTruncate, FLAT);
    check_sig_mutation(0, SigMutation::SigFlip, OUTBOARD);
    check_sig_mutation(0, SigMutation::FileAppend, 0);
}
