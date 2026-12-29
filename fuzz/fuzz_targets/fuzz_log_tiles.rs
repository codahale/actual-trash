#![no_main]

use actual_trash_fuzz::{Cursor, mutate_template};
use actual_trash_keys::tlog::{EventTile, Frontier, HashTile, MAX_TILE_ENTRY_SIZE, leaf_hash};
use libfuzzer_sys::fuzz_target;

// Independent, non-streaming framing oracle.
fn frames(mut bytes: &[u8], width: usize) -> Option<Vec<&[u8]>> {
    let mut entries = Vec::new();
    for _ in 0..width {
        let (header, rest) = bytes.split_first_chunk::<4>()?;
        let len = u32::from_be_bytes(*header) as usize;
        if len > MAX_TILE_ENTRY_SIZE {
            return None;
        }
        let (raw, rest) = rest.split_at_checked(len)?;
        entries.push(raw);
        bytes = rest;
    }
    bytes.is_empty().then_some(entries)
}

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    let mode = input.u8() % 5;
    let width = usize::from(input.u8()) + 1;
    let skip = usize::from(input.u8()) % (width + 1);
    let chunk = usize::from(input.u8()) + 1;
    let op = input.u8();
    let pos = input.u16();
    let raw = input.rest();

    if mode >= 3 {
        let tile = HashTile::for_size(width as u64, 0, 0).unwrap();
        let bytes = if mode == 3 {
            raw.to_vec()
        } else {
            mutate_template(&vec![0; width * 64], op, pos.into(), pos, raw)
        };
        let result = tile.decode(&bytes);
        assert_eq!(result.is_ok(), bytes.len() == width * 64);
        if let Ok(hashes) = result {
            assert_eq!(tile.encode(hashes).unwrap(), bytes);
            let prefix = skip.max(1);
            assert_eq!(tile.prefix(&bytes, prefix).unwrap(), &bytes[..prefix * 64]);
        }
        return;
    }

    let tile = EventTile::for_size(width as u64, 0).unwrap();
    let entries: Vec<_> = (0..width as u64).map(u64::to_be_bytes).collect();
    let mut saved = Frontier::default();
    for entry in &entries[..skip] {
        saved.append(leaf_hash(entry)).unwrap();
    }
    let bytes = match mode {
        0 => raw.to_vec(),
        1 => {
            let mut events: Vec<_> = entries.iter().map(|v| v.as_slice()).collect();
            events[width - 1] = &raw[..raw.len().min(MAX_TILE_ENTRY_SIZE)];
            tile.encode(events).unwrap()
        }
        _ => {
            let template = tile.encode(entries.iter().map(|v| v.as_slice())).unwrap();
            mutate_template(&template, op, pos.into(), pos, raw)
        }
    };
    let expected = frames(&bytes, width);
    let prefix = tile.prefix(&bytes, skip.max(1));
    assert_eq!(prefix.is_ok(), expected.is_some());
    let mut decoder = tile.resume(&saved).unwrap();
    let mut decoded = Vec::new();
    let result = bytes
        .chunks(chunk)
        .try_for_each(|part| decoder.feed(part, |event| decoded.push(event.to_vec())))
        .and_then(|_| decoder.finish());
    if let Some(events) = expected {
        let count = skip.max(1);
        assert_eq!(frames(prefix.unwrap(), count).unwrap(), events[..count]);
        let matches = events[..skip] == entries[..skip];
        assert_eq!(result.is_ok(), matches);
        if matches {
            assert_eq!(decoded, events[skip..]);
        } else {
            assert!(decoded.is_empty());
        }
    } else {
        assert!(result.is_err());
    }
});
