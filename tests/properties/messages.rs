use super::{
    messages_support::{check_damaged_message, message_fixtures},
    *,
};

#[test]
fn damaged_messages_boundaries() {
    for (case, fixture) in message_fixtures().iter().enumerate() {
        let end = fixture.frame.len();
        let small = fixture.body.len() < CHUNK;
        for (idx, region) in fixture.boundaries.windows(2).enumerate() {
            let check_reader = small || idx == 0 || region[1] == end;
            let boundary = |at| {
                check_damaged_message(case, &[], 1, at, false, check_reader);
                check_damaged_message(case, &[at], 1, end, false, check_reader);
            };
            boundary(region[0]);
            // On smaller fixtures (< 1 chunk), also test the last byte of every region;
            // on 16-32 MiB fixtures, test the final byte of the last region (trailer/EOF) here
            // and let the cargo-fuzz target explore interior region offsets.
            if region[1] - region[0] > 1 && (small || region[1] == end) {
                boundary(region[1] - 1);
            }
        }
        check_damaged_message(case, &[], 1, end + 1, false, true);
    }
    let case = 9; // Two full chunks, a partial chunk, padding, and trailer.
    let end = message_fixtures()[case].frame.len();
    for parallel in [false, true] {
        check_damaged_message(case, &[], 1, end, parallel, true);
        check_damaged_message(case, &[], 1, end + 17, parallel, true);
        check_damaged_message(case, &[COMMITMENT, PREFIX], 1, end, parallel, true);
        check_damaged_message(
            case,
            &[end - 1, header_len(2) + CHUNK],
            1,
            end,
            parallel,
            true,
        );
        check_damaged_message(case, &[body_end(2, 2 * CHUNK)], 1, end - 1, parallel, true);
    }
}
