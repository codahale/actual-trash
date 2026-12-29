//! Valid committed prefixes with independently selected publication state,
//! retained evidence and a single damaged or missing storage record.
use crate::{
    key_events::{checkpoints::DATA, client::HISTORY, server::policy},
    storage::ROUNDS,
};
use actual_trash_server::{LogStore, audit_log};
use rusqlite::{Connection, params};

pub fn check_snapshot([prefix, round, evidence, fault, hi, lo]: [u8; 6]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut log = LogStore::create(&path, &DATA.log, policy()).unwrap();
    let n = 2 + usize::from(prefix % 4);
    for &event in &[0, 1, 5, 8, 7][..n] {
        log.submit(&HISTORY.entries[event]).unwrap();
    }
    let frontier = log.frontier().unwrap();
    drop(log);

    // At size five a newer round can be partial or fully published.
    let (published, pending) = match round % 5 {
        0 => (None, None),
        1 => (None, Some(2)),
        2 if n == 5 => (Some(2), Some(5)),
        3 if n == 5 => (Some(5), None),
        _ => (Some(2), None),
    };
    let checkpoint = |n| &ROUNDS[usize::from(n == 5)];
    let mut saved = published.map(checkpoint).cloned();
    let mut partial = pending.map(|n| {
        let cp = checkpoint(n);
        [&cp[..4763], &[0, 1], &cp[4765..9456]].concat()
    });
    let db = Connection::open(&path).unwrap();
    let offset = usize::from(u16::from_be_bytes([hi, lo]));
    let flip = |blob: &mut Vec<u8>| {
        let at = offset % blob.len();
        blob[at] ^= 1 << (hi & 7);
    };
    let slot = 1 + i64::from(lo) % n as i64;
    let damage = fault % 12;
    match damage {
        0..=2 => {}
        3 | 4 => {
            let level = i64::from(damage) - 4;
            let mut data: Vec<u8> = db
                .query_row(
                    "SELECT data FROM tiles WHERE level=? AND slot=?",
                    params![level, slot],
                    |r| r.get(0),
                )
                .unwrap();
            flip(&mut data);
            db.execute(
                "UPDATE tiles SET data=? WHERE level=? AND slot=?",
                params![data, level, slot],
            )
            .unwrap();
        }
        5 | 6 => {
            db.execute(
                "DELETE FROM tiles WHERE level=? AND slot=?",
                params![i64::from(damage) - 6, slot],
            )
            .unwrap();
        }
        7 => {
            let id = if lo & 1 == 0 {
                HISTORY.owner
            } else {
                HISTORY.peer
            };
            db.execute("DELETE FROM identities WHERE id=?", [id.as_bytes()])
                .unwrap();
        }
        8 => db
            .execute_batch("INSERT INTO identities VALUES(zeroblob(64),NULL,NULL,NULL)")
            .unwrap(),
        9 => db
            .execute_batch("INSERT INTO tiles VALUES(1,zeroblob(8),1,zeroblob(64))")
            .unwrap(),
        10 => db
            .execute_batch("UPDATE head SET root=zeroblob(64)")
            .unwrap(),
        _ => match partial.as_mut().or(saved.as_mut()) {
            Some(cp) => flip(cp),
            None => saved = Some(vec![0]),
        },
    }
    db.execute(
        "UPDATE head SET published=?, pending=?",
        params![saved, partial],
    )
    .unwrap();
    drop(db);
    let (retained, valid) = match if damage <= 2 { evidence % 7 } else { 0 } {
        0 => (None, true),
        i @ 1..=3 => (
            Some(HISTORY.checkpoints[usize::from(i - 1)].as_slice()),
            published.is_some(),
        ),
        4 => (Some(ROUNDS[1].as_slice()), published == Some(5)),
        5 => (Some(HISTORY.fork.as_slice()), false),
        _ => (Some(&ROUNDS[0][..offset % ROUNDS[0].len()]), false),
    };
    let result = audit_log(&path, &DATA.log, policy(), retained);
    if damage > 2 || !valid {
        assert!(
            result.is_err(),
            "accepted damaged snapshot {damage} or invalid evidence {evidence}"
        );
    } else {
        let report = result.unwrap();
        assert_eq!(report.size, n as u64);
        assert_eq!(report.root, frontier.root());
        assert_eq!(report.published, published);
        assert_eq!(report.pending, pending);
        assert_eq!(report.revoked, n.saturating_sub(3));
        assert_eq!(report.active, 2 - report.revoked);
    }
}
