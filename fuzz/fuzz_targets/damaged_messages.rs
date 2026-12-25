#![no_main]

use actual_trash_fuzz::{
    Cursor,
    messages::{FIXTURES, check_damaged_message, message_fixtures},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        let _ = message_fixtures();
    },
    |data: &[u8]| {
    let mut input = Cursor::new(data);
    let case = usize::from(input.u8()) % FIXTURES.len();
    let change = input.u8() % 6;
    let parallel = input.bool();
    let region = input.u8();
    let other = input.u8();
    let mask = input.u8().max(1);
    let first_pos = input.u32() as usize;
    let second_pos = input.u32() as usize;

    let fixtures = message_fixtures();
    let fixture = &fixtures[case];
    let end = fixture.frame.len();
    let boundaries = &fixture.boundaries;
    let regions = boundaries.len() - 1;
    let i = usize::from(region) % regions;
    let j = (i + 1 + usize::from(other) % (regions - 1)) % regions;
    let a = boundaries[i] + first_pos % (boundaries[i + 1] - boundaries[i]);
    let b = boundaries[j] + second_pos % (boundaries[j + 1] - boundaries[j]);

    match change {
        0 => check_damaged_message(case, &[], mask, end, parallel, true),
        1 => check_damaged_message(case, &[a], mask, end, parallel, true),
        2 => check_damaged_message(case, &[], mask, a, parallel, true),
        3 => check_damaged_message(case, &[a, b], mask, end, parallel, true),
        4 => check_damaged_message(case, &[a.min(b)], mask, a.max(b), parallel, true),
        _ => check_damaged_message(
            case,
            &[],
            mask,
            end + 1 + usize::from(mask % 64),
            parallel,
            true,
        ),
    }
});
