use crate::{Error, Result, db, record::Record};
use actual_trash_keys::{
    Identity, VerifyingKey87,
    checkpoint::{CheckpointBody, Signature},
    witness::{CosignRequest, Decision, WitnessState},
};
use rusqlite::{Connection, params};
use std::{
    fs::OpenOptions,
    path::{Path, PathBuf},
};

/// One witness's state for one pinned log. Use one file per configured
/// log. The adjacent .lock file serializes writers across both commits.
pub struct WitnessStore<'a> {
    db: Connection,
    lock: PathBuf,
    log: &'a VerifyingKey87,
    key: &'a VerifyingKey87,
    record: Option<Record>,
}

impl<'a> WitnessStore<'a> {
    pub fn create(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        key: &'a VerifyingKey87,
    ) -> Result<Self> {
        let store = Self::connect(path.as_ref(), log, key, true)?;
        store.state()?;
        Ok(store)
    }

    pub fn open(
        path: impl AsRef<Path>,
        log: &'a VerifyingKey87,
        key: &'a VerifyingKey87,
    ) -> Result<Self> {
        let store = Self::connect(path.as_ref(), log, key, false)?;
        store.state()?;
        Ok(store)
    }

    // The service validates on its first state read, under the lock for POST.
    pub(crate) fn connect_recorded(
        path: &Path,
        log: &'a VerifyingKey87,
        key: &'a VerifyingKey87,
        record: Record,
    ) -> Result<Self> {
        let mut store = Self::connect(path, log, key, false)?;
        store.record = Some(record);
        Ok(store)
    }

    fn connect(
        path: &Path,
        log: &'a VerifyingKey87,
        key: &'a VerifyingKey87,
        create: bool,
    ) -> Result<Self> {
        if log.as_bytes() == key.as_bytes() {
            return Err(Error::Configuration);
        }
        let binding = [
            *Identity::from(log).as_bytes(),
            *Identity::from(key).as_bytes(),
        ];
        let db = if create {
            db::create(path, "witness", binding.as_flattened(), |tx| {
                tx.execute_batch(
                    "CREATE TABLE witness (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    body BLOB NOT NULL CHECK(length(body) = 136),
                    log_sig BLOB CHECK(length(log_sig) = 4627),
                    last_signed BLOB CHECK(length(last_signed) = 9390)
                ) STRICT;",
                )?;
                let state = WitnessState::genesis(log, key);
                tx.execute(
                    "INSERT INTO witness VALUES(1, ?, NULL, NULL)",
                    [state.last_body().as_bytes()],
                )?;
                Ok(())
            })?
        } else {
            db::open(path, "witness", binding.as_flattened())?
        };
        let mut lock = path.canonicalize()?.into_os_string();
        lock.push(".lock");
        Ok(Self {
            db,
            lock: lock.into(),
            log,
            key,
            record: None,
        })
    }

    /// Load both records in one snapshot, including the authenticated but
    /// possibly still unsigned advance left by an interrupted request.
    pub fn state(&self) -> Result<WitnessState<'a>> {
        // The main advance precedes the independent record. Read in reverse
        // order so a concurrent advance cannot look like a rollback.
        let expected = self.record.as_ref().map(Record::body).transpose()?;
        // A fresh transaction also rules out reading from an earlier write
        // transaction whose commit and rollback both failed.
        let _snapshot = self.db.unchecked_transaction()?;
        let (bytes, signature, last) = self.db.query_row(
            "SELECT body, log_sig, last_signed FROM witness WHERE singleton = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Option<Signature>>(1)?,
                    r.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )?;
        let body = CheckpointBody::parse(&bytes).map_err(|_| Error::Corrupt)?;
        match signature {
            Some(sig) => {
                body.signing_request(self.log)
                    .and_then(|request| request.finish(&sig))
                    .map_err(|_| Error::Corrupt)?;
            }
            None if body.tree_size() != 0 => return Err(Error::Corrupt),
            None => {}
        }
        let state = WitnessState::restore(self.log, self.key, body, last.as_deref())
            .map_err(|_| Error::Corrupt)?;
        if let Some(expected) = expected {
            Record::check(expected, state.last_body())?;
        }
        Ok(state)
    }

    /// Read-only GET. An unfinished advance never displaces the prior response.
    pub fn last_signed(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.state()?.last_signed().map(|bytes| bytes.to_vec()))
    }

    /// Verify before locking. Hold the per-log lock from the first durable
    /// read through signing and response commit. The signer must not reenter
    /// this store. Duplicate requests return the exact saved signature.
    pub fn cosign(
        &mut self,
        raw: &[u8],
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<Signature> {
        self.cosign_request(CosignRequest::parse(raw)?, sign)
    }

    pub(crate) fn cosign_request(
        &mut self,
        request: CosignRequest<'_>,
        sign: impl FnOnce(&[u8], &[u8]) -> Option<Signature>,
    ) -> Result<Signature> {
        let request = request.verify(self.log)?;
        let next = request.signed().body();
        let log_sig = request.signed().signature();
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock)?;
        guard.lock()?;
        let mut state = self.state()?;
        let previous = state.last_body();
        let last = state.last_signed().map(|bytes| bytes.to_vec());
        let signing = match state.plan(request)? {
            Decision::Cached(signature) => return Ok(*signature),
            Decision::Sign(signing) => signing,
            Decision::Advance(advance) => crate::persist(|saved| {
                advance.commit(|old, new| saved(self.advance(old, new, log_sig)))
            })?,
        };
        if let Some(record) = &self.record {
            record.reserve(previous, next)?;
        }
        let sig = sign(signing.message(), signing.context()).ok_or(Error::Signing)?;
        crate::persist(|saved| {
            signing.finish(&sig, |body, bytes| {
                saved(self.save(body, last.as_deref(), bytes))
            })
        })?;
        Ok(sig)
    }

    fn advance(
        &self,
        old: &CheckpointBody,
        new: &CheckpointBody,
        signature: &Signature,
    ) -> Result<()> {
        let tx = db::write(&self.db)?;
        db::changed(tx.execute(
            "UPDATE witness SET body = ?, log_sig = ? WHERE singleton = 1 AND body = ?",
            params![new.as_bytes(), signature, old.as_bytes()],
        )?)?;
        db::commit(tx)
    }

    fn save(&self, expected: &CheckpointBody, previous: Option<&[u8]>, bytes: &[u8]) -> Result<()> {
        let tx = db::write(&self.db)?;
        db::changed(tx.execute(
            "UPDATE witness SET last_signed = ? WHERE singleton = 1 AND body = ? AND last_signed IS ?",
            params![bytes, expected.as_bytes(), previous])?)?;
        db::commit(tx)
    }
}
