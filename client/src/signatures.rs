use super::{Messages, Outcome, PolicyError, Report, Result, stage};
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
    fn signing<'a>(&self, key: &'a dyn Signer) -> Result<(PinnedSigner<'a>, Report)> {
        let key = PinnedSigner::new(key);
        let id = Identity::from(key.verifying_key());
        if self.client.is_revoked(id) {
            return Err(PolicyError::Revoked.into());
        }
        if !self.client.own_state_matches(id) {
            return Err(PolicyError::OwnStateMismatch.into());
        }
        Ok((key, self.report(id)))
    }

    /// Create a flat signature. A local signing-only identity may sign before sync.
    pub fn sign(
        &self,
        key: &dyn Signer,
        file: impl Read,
    ) -> Result<Outcome<Box<[u8; FLAT_SIGNATURE_SIZE]>>> {
        self.run(|| {
            let (key, report) = self.signing(key)?;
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
        self.run(|| {
            let (key, report) = self.signing(key)?;
            actual_trash_messages::sign_indexed(&key, file, tempfile::tempfile()?, output)?;
            Ok(Outcome { report, value: () })
        })
    }

    fn open<'s, R: Read>(
        &'s self,
        selection: &'s Signers,
        signature: R,
    ) -> Result<(OpenedSignature<'s, Identity, R>, Option<Report>)> {
        let signers = match selection {
            Signers::Known => &self.known[..],
            Signers::Only(id) => std::slice::from_ref(id),
        };
        let opened = OpenedSignature::open(signers, signature)?;
        let report = opened
            .authenticated_signer()
            .map(|&id| self.accept(id))
            .transpose()?;
        Ok((opened, report))
    }

    fn indexed<'s, R: Read>(
        &'s self,
        selection: &'s Signers,
        signature: R,
    ) -> Result<(OpenedSignature<'s, Identity, R>, Report)> {
        let (opened, report) = self.open(selection, signature)?;
        Ok((
            opened,
            report.ok_or(actual_trash_messages::Error::InvalidSignature)?,
        ))
    }

    fn whole(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        staging: impl Write,
    ) -> Result<Outcome<u64>> {
        let (opened, report) = self.open(&selection, signature)?;
        let verified = opened.verify_reader(file, staging)?;
        let report = match report {
            Some(report) => report,
            None => self.accept(*verified.signer)?,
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
        self.run(|| self.whole(selection, file, signature, io::sink()))
    }

    /// Verify either encoding and stage all bytes privately until both signer
    /// policy and whole-file verification succeed.
    pub fn verify_reader(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        output: impl Write,
    ) -> Result<Outcome<u64>> {
        self.run(|| {
            stage(output, |staging| {
                self.whole(selection, file, signature, staging)
            })
        })
    }

    /// Authorize an indexed signer, then stream verified leaves to the writer.
    pub fn verify_stream(
        &self,
        selection: Signers,
        file: impl Read,
        signature: impl Read,
        output: impl Write,
    ) -> Result<Outcome<u64>> {
        self.run(|| {
            let (opened, report) = self.indexed(&selection, signature)?;
            let verified = opened.verify_stream(file, output)?;
            Ok(Outcome {
                report,
                value: verified.file_len,
            })
        })
    }

    /// Authorize an indexed signer before checking bounds or reading the file.
    /// Success authenticates the requested range and returns the full file length.
    pub fn verify_range(
        &self,
        selection: Signers,
        file: impl Read + Seek,
        signature: impl Read + Seek,
        offset: u64,
        length: Option<u64>,
        output: impl Write,
    ) -> Result<Outcome<u64>> {
        self.run(|| {
            let (opened, report) = self.indexed(&selection, signature)?;
            let verified = opened.verify_range(file, offset, length, output)?;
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
        self.run(|| {
            let (opened, report) = self.indexed(&selection, signature)?;
            let (verified, reader) = opened.into_reader(file)?;
            Ok(Outcome {
                report,
                value: (verified.file_len, reader),
            })
        })
    }
}
