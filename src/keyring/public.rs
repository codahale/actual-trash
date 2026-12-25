//! Plaintext SQLite public keyring (`public.db`).
use std::collections::HashSet;

use rusqlite::{Connection, OptionalExtension, params};

use super::{Error, KeyringDir, Result};
use crate::{Identity, PublicKeySet, Recipient, SecretKey};

const PUBLIC_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS identities (
    vk         BLOB PRIMARY KEY CHECK (length(vk) = 64),
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kem_keys (
    vk         BLOB    NOT NULL REFERENCES identities(vk) ON DELETE CASCADE,
    ek         BLOB    NOT NULL CHECK (length(ek) = 1568),
    pkh_kem    BLOB    NOT NULL CHECK (length(pkh_kem) = 64),
    not_before INTEGER NOT NULL,
    not_after  INTEGER NOT NULL,
    PRIMARY KEY (vk, ek),
    CHECK (not_before < not_after)
);

CREATE INDEX IF NOT EXISTS idx_kem_keys_vk_window
    ON kem_keys (vk, not_before, not_after);
";

/// Summary of importing a signed [`PublicKeySet`] into `public.db`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportStats {
    /// The imported participant's 64-byte identity.
    pub identity: Identity,
    /// `true` if the identity was newly added to the public keyring.
    pub is_new_identity: bool,
    /// Number of newly inserted `ML-KEM-1024` encapsulation keys.
    pub kem_keys_added: usize,
    /// Number of existing encapsulation keys whose validity window changed.
    pub kem_keys_updated: usize,
    /// Total number of stored encapsulation keys for this identity after import.
    pub total_kem_keys: usize,
}

/// Handle to the plaintext SQLite public keyring (`public.db`).
pub(crate) struct PublicKeyring {
    conn: Connection,
}

impl PublicKeyring {
    /// Open `public.db`, creating the keyring directory and schema if needed.
    pub(super) fn open_or_create(dir: &KeyringDir) -> Result<Self> {
        dir.ensure_exists()?;
        let conn = Connection::open(dir.public_db_path())?;
        configure_connection(&conn)?;
        conn.execute_batch(PUBLIC_SCHEMA)?;
        Ok(Self { conn })
    }

    /// Open `public.db` if it already exists, returning `Ok(None)` if missing.
    pub(super) fn open_existing(dir: &KeyringDir) -> Result<Option<Self>> {
        let path = dir.public_db_path();
        if !path.exists() {
            return Ok(None);
        }
        let conn = Connection::open(path)?;
        configure_connection(&conn)?;
        conn.execute_batch(PUBLIC_SCHEMA)?;
        Ok(Some(Self { conn }))
    }

    /// Import a verified [`PublicKeySet`], inserting the identity if new and
    /// adding any additional KEM keys (updating validity windows if an existing
    /// `(vk, ek)` reappears).
    pub(super) fn import_public_key_set(
        &mut self,
        set: &PublicKeySet,
        now: u64,
    ) -> Result<ImportStats> {
        self.import_public_key_set_then(set, now, |_| Ok::<_, Error>(()))
    }

    /// Like [`Self::import_public_key_set`], but invokes `before_commit` inside
    /// the SQLite transaction before committing. If `before_commit` returns an
    /// error, all changes to `public.db` are rolled back.
    pub(super) fn import_public_key_set_then<E>(
        &mut self,
        set: &PublicKeySet,
        now: u64,
        before_commit: impl FnOnce(&ImportStats) -> std::result::Result<(), E>,
    ) -> std::result::Result<ImportStats, E>
    where
        E: From<Error>,
    {
        let id = set.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;
        let tx = self.conn.transaction().map_err(Error::from)?;

        let existed: bool = tx
            .query_row("SELECT 1 FROM identities WHERE vk = ?1", [vk], |_| Ok(()))
            .optional()
            .map_err(Error::from)?
            .is_some();
        if !existed {
            tx.execute(
                "INSERT INTO identities (vk, created_at) VALUES (?1, ?2)",
                params![vk, now_i64],
            )
            .map_err(Error::from)?;
        }

        let mut kem_keys_added = 0usize;
        let mut kem_keys_updated = 0usize;
        for kem in set.kem_keys() {
            let ek = kem.encapsulation_key_bytes().as_slice();
            let pkh = kem.kem_key_hash().as_slice();
            let not_before = timestamp_to_i64(kem.not_before())?;
            let not_after = timestamp_to_i64(kem.not_after())?;

            let prev: Option<(i64, i64)> = tx
                .query_row(
                    "SELECT not_before, not_after FROM kem_keys WHERE vk = ?1 AND ek = ?2",
                    params![vk, ek],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(Error::from)?;

            match prev {
                None => {
                    tx.execute(
                        "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![vk, ek, pkh, not_before, not_after],
                    )
                    .map_err(Error::from)?;
                    kem_keys_added += 1;
                }
                Some((old_nb, old_na)) => {
                    if old_nb != not_before || old_na != not_after {
                        tx.execute(
                            "UPDATE kem_keys SET not_before = ?3, not_after = ?4 \
                             WHERE vk = ?1 AND ek = ?2",
                            params![vk, ek, not_before, not_after],
                        )
                        .map_err(Error::from)?;
                        kem_keys_updated += 1;
                    }
                }
            }
        }

        let total_kem_keys: usize = tx
            .query_row("SELECT COUNT(*) FROM kem_keys WHERE vk = ?1", [vk], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(Error::from)? as usize;

        let stats = ImportStats {
            identity: id,
            is_new_identity: !existed,
            kem_keys_added,
            kem_keys_updated,
            total_kem_keys,
        };
        before_commit(&stats)?;
        tx.commit().map_err(Error::from)?;
        Ok(stats)
    }

    /// Mirror a local [`SecretKey`]'s identity and all of its timed KEM keys
    /// into `public.db`.
    #[cfg(test)]
    pub(super) fn upsert_local_key(&mut self, sk: &SecretKey, now: u64) -> Result<()> {
        self.upsert_local_key_then(sk, now, || Ok::<_, Error>(()))
    }

    /// Like [`Self::upsert_local_key`], but invokes `before_commit` inside the
    /// SQLite transaction before committing. If `before_commit` returns an
    /// error, all changes to `public.db` are rolled back.
    pub(super) fn upsert_local_key_then<E>(
        &mut self,
        sk: &SecretKey,
        now: u64,
        before_commit: impl FnOnce() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E>
    where
        E: From<Error>,
    {
        let id = sk.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;
        let kem_keys = sk.kem_public_keys().map_err(Error::from)?;
        let mut prepared = Vec::with_capacity(kem_keys.len());
        for kem in &kem_keys {
            prepared.push((
                kem,
                timestamp_to_i64(kem.not_before())?,
                timestamp_to_i64(kem.not_after())?,
            ));
        }
        let tx = self.conn.transaction().map_err(Error::from)?;
        tx.execute(
            "INSERT OR IGNORE INTO identities (vk, created_at) VALUES (?1, ?2)",
            params![vk, now_i64],
        )
        .map_err(Error::from)?;
        for (kem, nb_i64, na_i64) in prepared {
            tx.execute(
                "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT (vk, ek) DO UPDATE SET \
                   not_before = excluded.not_before, \
                   not_after = excluded.not_after",
                params![
                    vk,
                    kem.encapsulation_key_bytes().as_slice(),
                    kem.kem_key_hash().as_slice(),
                    nb_i64,
                    na_i64,
                ],
            )
            .map_err(Error::from)?;
        }
        before_commit()?;
        tx.commit().map_err(Error::from)?;
        Ok(())
    }

    /// Return `true` if `public.db` contains at least one identity.
    pub(super) fn has_identities(&self) -> Result<bool> {
        let exists = self
            .conn
            .query_row("SELECT 1 FROM identities LIMIT 1", [], |_| Ok(()))
            .optional()?
            .is_some();
        Ok(exists)
    }

    /// Return `true` if `id` is stored in `public.db`.
    pub(super) fn contains_identity(&self, id: Identity) -> Result<bool> {
        let exists = self
            .conn
            .query_row(
                "SELECT 1 FROM identities WHERE vk = ?1",
                [id.as_bytes().as_slice()],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        Ok(exists)
    }

    /// Return all identities in `public.db` in deterministic order.
    pub(super) fn all_identities(&self) -> Result<Vec<Identity>> {
        let mut stmt = self
            .conn
            .prepare("SELECT vk FROM identities ORDER BY created_at ASC, vk ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| Error::Corrupt("invalid identity length"))?;
            out.push(Identity::from_bytes(arr));
        }
        Ok(out)
    }

    /// Return all active [`Recipient`] targets for `id` at Unix timestamp `now`.
    pub(super) fn active_recipients(&self, id: Identity, now: u64) -> Result<Vec<Recipient>> {
        if !self.contains_identity(id)? {
            return Err(Error::UnknownIdentity(id));
        }
        let now_i64 = timestamp_to_i64(now)?;
        let mut stmt = self.conn.prepare(
            "SELECT ek FROM kem_keys \
             WHERE vk = ?1 AND not_before <= ?2 AND ?2 < not_after \
             ORDER BY ek ASC",
        )?;
        let rows = stmt.query_map(params![id.as_bytes().as_slice(), now_i64], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for row in rows {
            let bytes = row?;
            let ek: [u8; Recipient::ENCAPSULATION_KEY_SIZE] = bytes
                .try_into()
                .map_err(|_| Error::Corrupt("invalid encapsulation key length"))?;
            let recipient = Recipient::from_bytes(id, &ek)
                .map_err(|_| Error::Corrupt("invalid encapsulation key"))?;
            if seen.insert(*recipient.kem_key_hash()) {
                out.push(recipient);
            }
        }
        Ok(out)
    }
}

fn configure_connection(conn: &Connection) -> Result<()> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5_000i64)?;
    let _ = conn.pragma_update(None, "journal_mode", "WAL");
    Ok(())
}

pub(super) fn timestamp_to_i64(ts: u64) -> Result<i64> {
    i64::try_from(ts).map_err(|_| Error::TimestampOutOfRange)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_merges_additional_kem_keys_and_updates_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyringDir::new(tmp.path()).unwrap();
        let mut ring = PublicKeyring::open_or_create(&dir).unwrap();

        let mut sk = SecretKey::from_slh_seed(&[7u8; 96]);
        let kem1 = sk.add_kem_seed(&[1u8; 64], 100, 200).unwrap();
        let pub1 = sk.public_key_set().unwrap();

        let stats1 = ring.import_public_key_set(&pub1, 150).unwrap();
        assert!(stats1.is_new_identity);
        assert_eq!(stats1.kem_keys_added, 1);
        assert_eq!(stats1.kem_keys_updated, 0);
        assert_eq!(stats1.total_kem_keys, 1);

        // Rotate: publish a second .pub containing ONLY a new KEM key (dropping kem1)
        // and verify importing it preserves kem1 while adding kem2.
        let mut sk2 = SecretKey::from_slh_seed(&[7u8; 96]);
        let kem2 = sk2.add_kem_seed(&[2u8; 64], 150, 300).unwrap();
        let pub2 = sk2.public_key_set().unwrap();

        let stats2 = ring.import_public_key_set(&pub2, 160).unwrap();
        assert!(!stats2.is_new_identity);
        assert_eq!(stats2.kem_keys_added, 1);
        assert_eq!(stats2.kem_keys_updated, 0);
        assert_eq!(stats2.total_kem_keys, 2);

        let active_160 = ring.active_recipients(sk.identity(), 160).unwrap();
        assert_eq!(active_160.len(), 2);
        assert!(active_160.contains(&kem1.recipient()));
        assert!(active_160.contains(&kem2.recipient()));

        // At t=250 only kem2 is active.
        let active_250 = ring.active_recipients(sk.identity(), 250).unwrap();
        assert_eq!(active_250, vec![kem2.recipient()]);

        // Re-importing kem1 with an extended window updates its window.
        let mut sk3 = SecretKey::from_slh_seed(&[7u8; 96]);
        sk3.add_kem_seed(&[1u8; 64], 100, 400).unwrap();
        let pub3 = sk3.public_key_set().unwrap();
        let stats3 = ring.import_public_key_set(&pub3, 260).unwrap();
        assert_eq!(stats3.kem_keys_added, 0);
        assert_eq!(stats3.kem_keys_updated, 1);
        assert_eq!(stats3.total_kem_keys, 2);

        let active_260 = ring.active_recipients(sk.identity(), 260).unwrap();
        assert_eq!(active_260.len(), 2);
    }

    #[test]
    fn open_existing_timestamp_bounds_and_deterministic_ordering() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyringDir::new(tmp.path()).unwrap();
        assert!(PublicKeyring::open_existing(&dir).unwrap().is_none());

        assert_eq!(timestamp_to_i64(0).unwrap(), 0);
        assert_eq!(timestamp_to_i64(i64::MAX as u64).unwrap(), i64::MAX);
        assert!(matches!(
            timestamp_to_i64(i64::MAX as u64 + 1),
            Err(Error::TimestampOutOfRange)
        ));
        assert!(matches!(
            timestamp_to_i64(u64::MAX),
            Err(Error::TimestampOutOfRange)
        ));

        let mut ring = PublicKeyring::open_or_create(&dir).unwrap();
        assert!(PublicKeyring::open_existing(&dir).unwrap().is_some());

        let sk_a = SecretKey::from_slh_seed(&[1u8; 96]);
        let sk_b = SecretKey::from_slh_seed(&[2u8; 96]);
        let sk_c = SecretKey::from_slh_seed(&[3u8; 96]);

        // Overflowing timestamps fail before mutating the keyring.
        assert!(matches!(
            ring.upsert_local_key(&sk_a, u64::MAX),
            Err(Error::TimestampOutOfRange)
        ));
        assert!(!ring.contains_identity(sk_a.identity()).unwrap());

        // Tie-break equal created_at by vk ASC, then order by created_at ASC.
        ring.upsert_local_key(&sk_b, 200).unwrap();
        ring.upsert_local_key(&sk_a, 200).unwrap();
        ring.upsert_local_key(&sk_c, 100).unwrap();

        let mut tied = [sk_a.identity(), sk_b.identity()];
        tied.sort_by(|x, y| x.as_bytes().cmp(y.as_bytes()));
        assert_eq!(
            ring.all_identities().unwrap(),
            vec![sk_c.identity(), tied[0], tied[1]]
        );

        // Signing-only identity has zero active recipients; unknown identity errors.
        assert!(
            ring.active_recipients(sk_c.identity(), 100)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            ring.active_recipients(sk_c.identity(), u64::MAX),
            Err(Error::TimestampOutOfRange)
        ));
        let unknown = SecretKey::from_slh_seed(&[9u8; 96]).identity();
        let err = ring
            .active_recipients(unknown, 100)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not in the keyring"), "{err}");
    }

    #[test]
    fn active_recipients_respects_half_open_windows_and_rejects_corrupt_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyringDir::new(tmp.path()).unwrap();
        let mut ring = PublicKeyring::open_or_create(&dir).unwrap();

        let mut sk = SecretKey::from_slh_seed(&[4u8; 96]);
        let kem = sk.add_kem_seed(&[5u8; 64], 100, 200).unwrap();
        ring.upsert_local_key(&sk, 100).unwrap();

        assert!(
            ring.active_recipients(sk.identity(), 99)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ring.active_recipients(sk.identity(), 100).unwrap(),
            vec![kem.recipient()]
        );
        assert_eq!(
            ring.active_recipients(sk.identity(), 199).unwrap(),
            vec![kem.recipient()]
        );
        assert!(
            ring.active_recipients(sk.identity(), 200)
                .unwrap()
                .is_empty()
        );

        // A 1568-byte all-0xff key passes SQLite's length CHECK but fails ML-KEM validation.
        let invalid_ek = [0xffu8; Recipient::ENCAPSULATION_KEY_SIZE];
        let bogus_pkh = [0x11u8; 64];
        ring.conn
            .execute(
                "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    sk.identity().as_bytes().as_slice(),
                    invalid_ek.as_slice(),
                    bogus_pkh.as_slice(),
                    150i64,
                    250i64,
                ],
            )
            .unwrap();
        let err = ring
            .active_recipients(sk.identity(), 200)
            .unwrap_err()
            .to_string();
        assert!(err.contains("invalid encapsulation key"), "{err}");

        // Corrupt schema without length CHECK constraints must still fail cleanly on read.
        let tmp2 = tempfile::tempdir().unwrap();
        let dir2 = KeyringDir::new(tmp2.path()).unwrap();
        let raw = Connection::open(dir2.public_db_path()).unwrap();
        raw.execute_batch(
            "CREATE TABLE identities (vk BLOB PRIMARY KEY, created_at INTEGER NOT NULL);
             CREATE TABLE kem_keys (
                 vk BLOB NOT NULL,
                 ek BLOB NOT NULL,
                 pkh_kem BLOB NOT NULL,
                 not_before INTEGER NOT NULL,
                 not_after INTEGER NOT NULL
             );",
        )
        .unwrap();
        raw.execute(
            "INSERT INTO identities (vk, created_at) VALUES (?1, 1)",
            [&[0x42u8; 32][..]],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO identities (vk, created_at) VALUES (?1, 2)",
            [sk.identity().as_bytes().as_slice()],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
             VALUES (?1, ?2, ?3, 0, 1000)",
            params![
                sk.identity().as_bytes().as_slice(),
                &[0x01u8; 10][..],
                &[0x02u8; 64][..],
            ],
        )
        .unwrap();
        drop(raw);

        let corrupt_ring = PublicKeyring::open_existing(&dir2).unwrap().unwrap();
        let id_err = corrupt_ring.all_identities().unwrap_err().to_string();
        assert!(id_err.contains("invalid identity length"), "{id_err}");
        let ek_err = corrupt_ring
            .active_recipients(sk.identity(), 500)
            .unwrap_err()
            .to_string();
        assert!(
            ek_err.contains("invalid encapsulation key length"),
            "{ek_err}"
        );
    }

    #[test]
    fn transactional_hooks_roll_back_on_callback_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = KeyringDir::new(tmp.path()).unwrap();
        let mut ring = PublicKeyring::open_or_create(&dir).unwrap();

        let mut sk1 = SecretKey::from_slh_seed(&[10u8; 96]);
        sk1.add_kem_seed(&[11u8; 64], 100, 200).unwrap();
        let pub1 = sk1.public_key_set().unwrap();

        let err = ring
            .import_public_key_set_then(&pub1, 150, |_| Err::<(), Error>(Error::ReadOnly))
            .unwrap_err();
        assert!(matches!(err, Error::ReadOnly));
        assert!(!ring.contains_identity(sk1.identity()).unwrap());

        let mut sk2 = SecretKey::from_slh_seed(&[12u8; 96]);
        sk2.add_kem_seed(&[13u8; 64], 100, 200).unwrap();
        let err = ring
            .upsert_local_key_then(&sk2, 150, || Err::<(), Error>(Error::ReadOnly))
            .unwrap_err();
        assert!(matches!(err, Error::ReadOnly));
        assert!(!ring.contains_identity(sk2.identity()).unwrap());
    }
}
