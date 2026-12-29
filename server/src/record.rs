//! Independent record of the latest checkpoint released to the signer.
//! Keep this database outside the witness database's restore domain.
use crate::{Error, Result, db};
use actual_trash_keys::{
    Identity, VerifyingKey87, checkpoint::CheckpointBody, witness::WitnessState,
};
use rusqlite::{Connection, params};
use std::path::Path;

pub(crate) struct Record(Connection);

impl Record {
    pub fn create(dir: &Path, log: &VerifyingKey87, key: &VerifyingKey87) -> Result<()> {
        let id = Identity::from(log);
        let binding = [*id.as_bytes(), *Identity::from(key).as_bytes()];
        db::create(
            &dir.join(id.to_string()),
            "checkpoint",
            binding.as_flattened(),
            |tx| {
                tx.execute_batch(
                    "CREATE TABLE checkpoint (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                body BLOB NOT NULL CHECK(length(body) = 136)
            ) STRICT;",
                )?;
                let genesis = WitnessState::genesis(log, key).last_body();
                tx.execute("INSERT INTO checkpoint VALUES(1, ?)", [genesis.as_bytes()])?;
                Ok(())
            },
        )?;
        Ok(())
    }

    pub fn open(dir: &Path, id: Identity, key: &VerifyingKey87) -> Result<Self> {
        let binding = [*id.as_bytes(), *Identity::from(key).as_bytes()];
        Ok(Self(db::open(
            &dir.join(id.to_string()),
            "checkpoint",
            binding.as_flattened(),
        )?))
    }

    pub fn body(&self) -> Result<CheckpointBody> {
        let bytes: Vec<u8> =
            self.0
                .query_row("SELECT body FROM checkpoint WHERE singleton = 1", [], |r| {
                    r.get(0)
                })?;
        CheckpointBody::parse(&bytes).map_err(|_| Error::Corrupt)
    }

    pub fn check(record: CheckpointBody, current: CheckpointBody) -> Result<()> {
        if record.log_id() != current.log_id()
            || record.tree_size() > current.tree_size()
            || (record.tree_size() == current.tree_size() && record != current)
        {
            return Err(Error::Rollback);
        }
        Ok(())
    }

    // A crash after the main advance and before this write may leave the
    // record behind. No signature was issued for that unfinished advance.
    pub fn reserve(&self, previous: CheckpointBody, next: CheckpointBody) -> Result<()> {
        let tx = db::write(&self.0)?;
        let record = self.body()?;
        Self::check(record, previous)?;
        if record != next {
            db::changed(tx.execute(
                "UPDATE checkpoint SET body = ? WHERE singleton = 1 AND body = ?",
                params![next.as_bytes(), record.as_bytes()],
            )?)?;
        }
        db::commit(tx)
    }
}
