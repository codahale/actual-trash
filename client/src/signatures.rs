use super::{Messages, Outcome, Report, Result, stage};
use actual_trash_messages::{
    FLAT_SIGNATURE_SIZE, Identity, OpenedSignature, PinnedSigner, Signer, VerifiedReader,
};
use std::io::{self, Read, Seek, Write};

/// Verify against pinned contacts and own identities, or a single explicit
/// identity. Both selections include revoked signers for local diagnosis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signers {
    Known,
    Only(Identity),
}

impl Messages<'_> {
    fn signing<'a>(
        &self,
        key: &'a dyn Signer,
        now: Option<u64>,
    ) -> Result<(PinnedSigner<'a>, Report)> {
        let key = PinnedSigner::new(key);
        let id = Identity::from(key.verifying_key());
        self.client.signing_owner(id, false)?;
        Ok((key, self.report(id, now)))
    }

    /// Create a flat signature. A local signing-only identity may sign before sync.
    pub fn sign(
        &self,
        key: &dyn Signer,
        file: impl Read,
    ) -> Result<Outcome<Box<[u8; FLAT_SIGNATURE_SIZE]>>> {
        self.run(|now| {
            let (key, report) = self.signing(key, now)?;
            Ok(Outcome {
                report,
                value: actual_trash_messages::sign(&key, file)?,
            })
        })
    }

    /// Sign with an index using an anonymous temporary file for scratch space.
    pub fn sign_indexed(
        &self,
        key: &dyn Signer,
        file: impl Read,
        output: impl Write,
    ) -> Result<Outcome<()>> {
        self.run(|now| {
            let (key, report) = self.signing(key, now)?;
            actual_trash_messages::sign_indexed(&key, file, tempfile::tempfile()?, output)?;
            Ok(Outcome { report, value: () })
        })
    }

    fn signers<'s>(&'s self, selection: &'s Signers) -> &'s [Identity] {
        match selection {
            Signers::Known => &self.known,
            Signers::Only(id) => std::slice::from_ref(id),
        }
    }

    fn accept_indexed(
        &self,
        opened: &OpenedSignature<'_, Identity, impl Read>,
        now: Option<u64>,
    ) -> Result<Report> {
        let id = opened
            .authenticated_signer()
            .ok_or(actual_trash_messages::Error::InvalidSignature)?;
        self.accept(*id, now)
    }

    fn whole(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        staging: impl Write,
        now: Option<u64>,
    ) -> Result<Outcome<u64>> {
        let opened = OpenedSignature::open(self.signers(&selection), signature)?;
        let report = opened
            .authenticated_signer()
            .map(|&id| self.accept(id, now))
            .transpose()?;
        let verified = opened.verify_reader(file, staging)?;
        let report = match report {
            Some(report) => report,
            None => self.accept(*verified.signer, now)?,
        };
        Ok(Outcome {
            report,
            value: verified.file_len,
        })
    }

    /// Verify a whole file without copying it. Return the authenticated length.
    pub fn verify(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
    ) -> Result<Outcome<u64>> {
        self.run(|now| self.whole(selection, file, signature, io::sink(), now))
    }

    /// Verify either encoding and stage all bytes privately until both signer
    /// policy and whole-file verification succeed. Then call `output` once
    /// with the report to obtain the writer or abort before releasing bytes.
    pub fn verify_reader<W: Write>(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        output: impl FnOnce(&Report) -> Result<W>,
    ) -> Result<Outcome<u64>> {
        self.run(|now| {
            stage(output, |staging| {
                self.whole(selection, file, signature, staging, now)
            })
        })
    }

    /// Stream verified leaves of an indexed file. After authenticating the
    /// signed root and applying signer policy, call `output` once to get the
    /// writer. Surface the report locally or return an error to abort.
    ///
    /// The report describes the signer. Only a successful return verifies
    /// the entire file. A later error can leave a verified prefix in the writer.
    pub fn verify_stream<W: Write>(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        output: impl FnOnce(&Report) -> Result<W>,
    ) -> Result<Outcome<u64>> {
        self.run(|now| {
            let opened = OpenedSignature::open(self.signers(&selection), signature)?;
            let report = self.accept_indexed(&opened, now)?;
            let verified = opened.verify_stream(file, output(&report)?)?;
            Ok(Outcome {
                report,
                value: verified.file_len,
            })
        })
    }

    /// Check both input lengths and apply signer policy before calling `output`
    /// as in [Self::verify_stream]. Only then check bounds and read file bytes.
    /// Success authenticates the requested range and returns the full file length.
    pub fn verify_range<W: Write>(
        &self,
        selection: Signers,
        file: impl Read + Seek,
        signature: impl Read + Seek,
        offset: u64,
        length: Option<u64>,
        output: impl FnOnce(&Report) -> Result<W>,
    ) -> Result<Outcome<u64>> {
        self.run(|now| {
            let opened = OpenedSignature::open_seekable(self.signers(&selection), signature)?;
            let (verified, report) =
                opened.verify_range_with(file, offset, length, |id| -> Result<_> {
                    let report = self.accept(*id, now)?;
                    let writer = output(&report)?;
                    Ok((report, writer))
                })?;
            Ok(Outcome {
                report,
                value: verified.file_len,
            })
        })
    }

    /// Open an indexed file for repeated verified reads. The file length and
    /// reader become available only after signer approval.
    pub fn verified_reader<F: Read + Seek, I: Read + Seek>(
        &self,
        selection: Signers,
        file: F,
        signature: I,
    ) -> Result<Outcome<(u64, VerifiedReader<F, I>)>> {
        self.run(|now| {
            let (verified, reader) =
                VerifiedReader::open(self.signers(&selection), file, signature)?;
            let report = self.accept(*verified.signer, now)?;
            Ok(Outcome {
                report,
                value: (verified.file_len, reader),
            })
        })
    }
}
