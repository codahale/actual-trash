use super::*;
use crate::storage::sql::Database;
use std::{fs, io, sync::LazyLock};
use verified_garbage::mldsa87::SigningKey87;

static LOG: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static KEY: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());

fn pins() -> Pins<'static> {
    Pins::new(LOG.verifying_key(), [KEY.verifying_key()], 1, 0).unwrap()
}

fn create(dir: &Path) -> Result<(Database, Anchor)> {
    let path = dir.join("log");
    fs::File::create_new(&path)?;
    let db = Database::open(&path)?;
    let tx = db.begin_write()?;
    init(&tx)?;
    let anchor = Anchor::create(&dir.join("record"), &pins(), tx, [0; 64])?;
    Ok((db, anchor))
}

#[test]
fn independent_file_is_required_exclusive_and_bound() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("record");
    let (db, mut anchor) = create(dir.path())?;
    let initial = db.begin_read()?;
    assert!(Anchor::open(&path, &pins(), &initial, [0; 64]).is_err());
    let image = fs::read(&path)?;
    let mut altered = image.clone();
    altered[33] ^= 1;
    fs::write(&path, altered)?;
    assert!(matches!(anchor.check(), Err(Error::Stale)));
    fs::write(&path, &image)?;
    assert!(anchor.check().is_err());
    assert!(anchor.commit(db.begin_write()?, [1; 64]).is_err());
    drop(anchor);
    let other = SigningKey87::from_seed(&[3; 32]).unwrap();
    let changed = Pins::new(LOG.verifying_key(), [other.verifying_key()], 1, 0)?;
    assert!(matches!(
        Anchor::open(&path, &changed, &initial, [0; 64]),
        Err(Error::Configuration)
    ));
    Anchor::open(&path, &pins(), &initial, [0; 64])?;
    fs::remove_file(&path)?;
    assert!(Anchor::open(&path, &pins(), &initial, [0; 64]).is_err());
    assert!(Anchor::create(&path, &pins(), db.begin_write()?, [0; 64]).is_err());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn repair_only_the_exact_interrupted_transition() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("record");
    let (db, mut anchor) = create(dir.path())?;
    let genesis = fs::read(&path)?;
    let initial = db.begin_read()?;
    anchor.commit(db.begin_write()?, [1; 64])?;
    let before = fs::read(&path)?;
    let old = db.begin_read()?;
    anchor.commit(db.begin_write()?, [2; 64])?;
    drop(anchor);
    let end = fs::read(&path)?;
    let current = db.begin_read()?;
    assert!(Anchor::open(&path, &pins(), &old, [1; 64]).is_err());
    let first = SlotRole::Record.size();
    let mut erased = before.clone();
    erased[..first].fill(0);
    fs::write(&path, erased)?;
    assert!(Anchor::open(&path, &pins(), &initial, [0; 64]).is_err());
    Anchor::open(&path, &pins(), &old, [1; 64])?;
    assert_eq!(fs::read(&path)?, before);
    fs::write(&path, genesis)?;
    assert!(Anchor::open(&path, &pins(), &current, [2; 64]).is_err());

    // Failure before the independent write and at several cuts through it.
    for cut in [0, 16, 207, first - size_of::<Hash>()] {
        let mut interrupted = before.clone();
        interrupted[first..first + cut].copy_from_slice(&end[first..first + cut]);
        fs::write(&path, &interrupted)?;
        if cut != 0 {
            assert!(Anchor::open(&path, &pins(), &old, [1; 64]).is_err());
        }
        assert!(Anchor::audit(&path, &pins(), &current, [2; 64]).is_err());
        assert!(Anchor::open(&path, &pins(), &current, [7; 64]).is_err());
        assert_eq!(fs::read(&path)?, interrupted);
        Anchor::open(&path, &pins(), &current, [2; 64])?;
        Anchor::audit(&path, &pins(), &current, [2; 64])?;
        assert_eq!(fs::read(&path)?, end);
    }
    Ok(())
}

#[test]
fn histories_with_the_same_generation_cannot_be_spliced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("record");
    let (db, mut anchor) = create(dir.path())?;
    anchor.commit(db.begin_write()?, [1; 64])?;
    anchor.commit(db.begin_write()?, [2; 64])?;
    drop(anchor);
    let other = tempfile::tempdir()?;
    let (alt, mut fork) = create(other.path())?;
    fork.commit(alt.begin_write()?, [9; 64])?;
    drop(fork);
    let alternate = fs::read(other.path().join("record"))?;
    let original = fs::read(&path)?;
    let mut spliced = alternate.clone();
    let first = SlotRole::Record.size();
    spliced[first..].copy_from_slice(&original[first..]);
    for image in [alternate, spliced] {
        fs::write(&path, &image)?;
        assert!(matches!(
            Anchor::open(&path, &pins(), &*db.begin_read()?, [2; 64]),
            Err(Error::Rollback)
        ));
        assert_eq!(fs::read(&path)?, image);
    }
    Ok(())
}

#[test]
fn lost_sync_result_latches_until_checked_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("record");
    let (db, mut anchor) = create(dir.path())?;
    anchor.slots.sync = |file, _| {
        file.sync_all()?;
        Err(io::Error::other("lost completion"))
    };
    assert!(anchor.commit(db.begin_write()?, [1; 64]).is_err());
    assert!(anchor.check().is_err());
    assert!(anchor.commit(db.begin_write()?, [2; 64]).is_err());
    drop(anchor);
    let mut anchor = Anchor::open(&path, &pins(), &*db.begin_read()?, [1; 64])?;
    anchor.commit(db.begin_write()?, [2; 64])?;
    drop(anchor);
    Anchor::open(&path, &pins(), &*db.begin_read()?, [2; 64])?;
    Ok(())
}

#[test]
fn stale_anchor_cannot_commit() -> Result<()> {
    for update in [
        "UPDATE log_anchor SET generation = generation + 1",
        "UPDATE log_anchor SET parent = zeroblob(64)",
        "UPDATE log_anchor SET state = parent",
    ] {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("record");
        let (db, mut anchor) = create(dir.path())?;
        let before = fs::read(&path)?;
        let tx = db.begin_write()?;
        tx.execute(update, [])?;
        assert!(matches!(anchor.commit(tx, [1; 64]), Err(Error::Rollback)));
        assert_eq!(fs::read(&path)?, before);
        drop(anchor);
        Anchor::audit(&path, &pins(), &*db.begin_read()?, [0; 64])?;
    }
    Ok(())
}
