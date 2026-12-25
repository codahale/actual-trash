//! Plaintext SQLite public keyring (`public.db`).
use std::collections::HashSet;

use actual_trash::{Identity, PublicKeySet, Recipient, SecretKey};
use rusqlite::{Connection, OptionalExtension, params};

use super::{DataDir, encode_identity_hex};
use crate::Result;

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
pub(crate) struct ImportStats {
    pub(crate) identity: Identity,
    pub(crate) is_new_identity: bool,
    pub(crate) kem_keys_added: usize,
    pub(crate) kem_keys_updated: usize,
    pub(crate) total_kem_keys: usize,
}

/// Handle to the plaintext SQLite public keyring (`public.db`).
pub(crate) struct PublicKeyring {
    conn: Connection,
}

impl PublicKeyring {
    /// Open `public.db`, creating the data directory and schema if needed.
    pub(crate) fn open_or_create(dir: &DataDir) -> Result<Self> {
        dir.ensure_exists()?;
        let conn = Connection::open(dir.public_db_path())?;
        configure_connection(&conn)?;
        conn.execute_batch(PUBLIC_SCHEMA)?;
        Ok(Self { conn })
    }

    /// Open `public.db` if it already exists, returning `Ok(None)` if missing.
    pub(crate) fn open_existing(dir: &DataDir) -> Result<Option<Self>> {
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
    pub(crate) fn import_public_key_set(
        &mut self,
        set: &PublicKeySet,
        now: u64,
    ) -> Result<ImportStats> {
        let id = set.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;
        let tx = self.conn.transaction()?;

        let existed: bool = tx
            .query_row("SELECT 1 FROM identities WHERE vk = ?1", [vk], |_| Ok(()))
            .optional()?
            .is_some();
        if !existed {
            tx.execute(
                "INSERT INTO identities (vk, created_at) VALUES (?1, ?2)",
                params![vk, now_i64],
            )?;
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
                .optional()?;

            match prev {
                None => {
                    tx.execute(
                        "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![vk, ek, pkh, not_before, not_after],
                    )?;
                    kem_keys_added += 1;
                }
                Some((old_nb, old_na)) => {
                    if old_nb != not_before || old_na != not_after {
                        tx.execute(
                            "UPDATE kem_keys SET not_before = ?3, not_after = ?4 \
                             WHERE vk = ?1 AND ek = ?2",
                            params![vk, ek, not_before, not_after],
                        )?;
                        kem_keys_updated += 1;
                    }
                }
            }
        }

        let total_kem_keys: usize =
            tx.query_row("SELECT COUNT(*) FROM kem_keys WHERE vk = ?1", [vk], |row| {
                row.get::<_, i64>(0)
            })? as usize;

        tx.commit()?;
        Ok(ImportStats {
            identity: id,
            is_new_identity: !existed,
            kem_keys_added,
            kem_keys_updated,
            total_kem_keys,
        })
    }

    /// Mirror a locally generated [`SecretKey`]'s identity and initial KEM key
    /// into `public.db`.
    pub(crate) fn upsert_local_key(
        &mut self,
        sk: &SecretKey,
        now: u64,
        kem_window: Option<(u64, u64)>,
    ) -> Result<()> {
        let id = sk.identity();
        let vk = id.as_bytes().as_slice();
        let now_i64 = timestamp_to_i64(now)?;
        let recipients = match kem_window {
            Some((nb, _)) => sk.active_recipients(nb)?,
            None => Vec::new(),
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO identities (vk, created_at) VALUES (?1, ?2)",
            params![vk, now_i64],
        )?;
        if let Some((nb, na)) = kem_window {
            let nb_i64 = timestamp_to_i64(nb)?;
            let na_i64 = timestamp_to_i64(na)?;
            for recipient in recipients {
                tx.execute(
                    "INSERT INTO kem_keys (vk, ek, pkh_kem, not_before, not_after) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT (vk, ek) DO UPDATE SET \
                       not_before = excluded.not_before, \
                       not_after = excluded.not_after",
                    params![
                        vk,
                        recipient.encapsulation_key_bytes().as_slice(),
                        recipient.kem_key_hash().as_slice(),
                        nb_i64,
                        na_i64,
                    ],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Return `true` if `id` is stored in `public.db`.
    pub(crate) fn contains_identity(&self, id: Identity) -> Result<bool> {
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
    pub(crate) fn all_identities(&self) -> Result<Vec<Identity>> {
        let mut stmt = self
            .conn
            .prepare("SELECT vk FROM identities ORDER BY created_at ASC, vk ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            let arr: [u8; Identity::SIZE] = bytes
                .try_into()
                .map_err(|_| "corrupt public keyring: invalid identity length")?;
            out.push(Identity::from_bytes(arr));
        }
        Ok(out)
    }

    /// Return all active [`Recipient`] targets for `id` at Unix timestamp `now`.
    pub(crate) fn active_recipients(&self, id: Identity, now: u64) -> Result<Vec<Recipient>> {
        if !self.contains_identity(id)? {
            return Err(format!(
                "identity {} is not in the public keyring",
                encode_identity_hex(&id)
            )
            .into());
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
                .map_err(|_| "corrupt public keyring: invalid encapsulation key length")?;
            let recipient = Recipient::from_bytes(id, &ek)
                .map_err(|_| "corrupt public keyring: invalid encapsulation key")?;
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

pub(crate) fn timestamp_to_i64(ts: u64) -> Result<i64> {
    i64::try_from(ts).map_err(|_| "timestamp exceeds SQLite signed 64-bit integer range".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_merges_additional_kem_keys_and_updates_windows() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir::from_path(tmp.path().to_path_buf());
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
}
