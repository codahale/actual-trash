#![no_main]

use actual_trash_fuzz::{
    Cursor,
    layout::{CHUNK, MIN_PADDED_RECIPIENTS, header_len},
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
    // Keep truncations across all regions, but start bit-flips after the header
    // on multi-chunk fixtures so corrupted headers don't trigger three 4,096-entry
    // fallback scans per fuzz input; the four 24 KiB fixtures cover all header bytes.
    let first_region = if fixture.body.len() >= CHUNK && change != 2 {
        boundaries
            .iter()
            .position(|&b| b == header_len(MIN_PADDED_RECIPIENTS))
            .unwrap()
    } else {
        0
    };
    let regions = boundaries.len() - 1 - first_region;
    let i = first_region + usize::from(region) % regions;
    let j = first_region + (i - first_region + 1 + usize::from(other) % (regions - 1)) % regions;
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
