//! Subcommand execution (`keygen`, `public-key`, `encrypt`, `decrypt`, `sign`, `verify`).
use std::{
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use actual_trash::{Argon2Params, DecryptOptions, Padding, SecretKey};

use crate::{
    Result,
    args::{
        Command, DecryptArgs, Output, VerifyArgs, check_message_padding, check_recipient_padding,
    },
    io::{check_stdin, diagnostic, is_stdio, open_input, open_input_file},
    keys::{identity_path, read_public_key_sets, read_recipients, unlock_identities},
};

const ONE_YEAR_SECS: u64 = 365 * 24 * 60 * 60;

fn current_unix_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs())
}

impl VerifyArgs {
    fn verify_to<T>(
        output: Option<Output>,
        verify: impl FnOnce(&mut dyn Write) -> std::result::Result<T, actual_trash::Error>,
    ) -> Result<T> {
        match output {
            Some(output) => output.write(verify),
            None => Ok(verify(&mut io::sink())?),
        }
    }

    fn run(self) -> Result<()> {
        check_stdin(self.signer.iter().chain([&self.signature, &self.input]))?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            if is_stdio(&out.output) {
                return Err(
                    "use verify -o FILE to save a copy or omit -o to check without saving".into(),
                );
            }
            out.check()?;
        }
        let signers = read_public_key_sets(&self.signer)?;
        let range = self.offset.is_some() || self.length.is_some();
        let matched = if range {
            let signature = open_input_file(&self.signature, true)?;
            let body = open_input_file(&self.input, true)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_range(
                    &signers,
                    body,
                    signature,
                    self.offset.unwrap_or(0),
                    self.length,
                    out,
                )
            })?
        } else {
            let signature = io::BufReader::new(open_input(&self.signature)?);
            let body = open_input(&self.input)?;
            Self::verify_to(output, |out| {
                actual_trash::verify_reader(&signers, body, signature, out)
            })?
        };
        if self.quiet {
            return Ok(());
        }
        let path = identity_path(
            self.signer.iter().map(PathBuf::as_path),
            &signers,
            matched.identity(),
        );
        if range {
            diagnostic(format_args!("Verified requested range with {path:?}"));
        } else {
            diagnostic(format_args!("Verified signature with {path:?}"));
        }
        Ok(())
    }
}

impl DecryptArgs {
    fn run(self) -> Result<()> {
        check_stdin(
            self.identity
                .iter()
                .chain(&self.sender)
                .chain(&self.password.passphrase_file)
                .chain([&self.input]),
        )?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            out.check()?;
        }
        let options = DecryptOptions::new().with_max_recipients(self.max_recipients)?;
        let range = self.offset.is_some() || self.length.is_some();
        let (matched, original_size, senders, identity_paths, identities) = if range {
            let file = open_input_file(&self.input, true)?;
            let senders = read_public_key_sets(&self.sender)?;
            let (identity_paths, identities) = unlock_identities(&self.identity, &self.password)?;
            let (matched, reader) =
                actual_trash::decrypt_reader_with_options(&identities, &senders, options, file)?;
            Self::copy_range(
                reader,
                self.offset.unwrap_or(0),
                self.length,
                output.unwrap(),
            )?;
            (matched, None, senders, identity_paths, identities)
        } else {
            let file = open_input(&self.input)?;
            let senders = read_public_key_sets(&self.sender)?;
            let (identity_paths, identities) = unlock_identities(&self.identity, &self.password)?;
            match output {
                None => {
                    let result = actual_trash::authenticate_with_options(
                        &identities,
                        &senders,
                        options,
                        file,
                    )?;
                    (
                        result.identities,
                        Some(result.payload_len),
                        senders,
                        identity_paths,
                        identities,
                    )
                }
                Some(output) => {
                    let matched = output.write(|out| {
                        actual_trash::decrypt_with_options(
                            &identities,
                            &senders,
                            options,
                            file,
                            out,
                        )
                    })?;
                    (matched, None, senders, identity_paths, identities)
                }
            }
        };
        if self.quiet {
            return Ok(());
        }
        let from = identity_path(
            self.sender.iter().map(PathBuf::as_path),
            &senders,
            matched.sender,
        );
        let to = identity_path(identity_paths, &identities, matched.recipient.identity());
        let verified = if range { "requested range" } else { "message" };
        diagnostic(format_args!("Verified {verified} from {from:?} for {to:?}"));
        if let Some(size) = original_size {
            let unit = if size == 1 { "byte" } else { "bytes" };
            diagnostic(format_args!("Original file size: {size} {unit}"));
        }
        Ok(())
    }

    pub(crate) fn validate_range_bounds(
        file_size: u64,
        offset: u64,
        length: Option<u64>,
    ) -> std::result::Result<u64, actual_trash::Error> {
        let remaining = file_size
            .checked_sub(offset)
            .ok_or(actual_trash::Error::InvalidLength)?;
        let length = length.unwrap_or(remaining);
        if length > remaining {
            return Err(actual_trash::Error::InvalidLength);
        }
        Ok(length)
    }

    fn copy_range(
        mut reader: actual_trash::DecryptReader<impl Read + Seek>,
        offset: u64,
        length: Option<u64>,
        output: Output,
    ) -> Result<()> {
        let length = Self::validate_range_bounds(reader.payload_len(), offset, length)?;
        reader.seek(SeekFrom::Start(offset))?;
        output.write(|out| {
            let mut range = reader.take(length);
            loop {
                let bytes = match range.fill_buf() {
                    Ok([]) => break,
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                let n = bytes.len();
                out.write_all(bytes)?;
                range.consume(n);
            }
            Ok(())
        })
    }
}

pub(crate) fn run(command: Command) -> Result<()> {
    match command {
        Command::Keygen {
            memory_kib,
            iterations,
            lanes,
            password,
            output,
        } => {
            let params = Argon2Params::new(memory_kib, iterations, lanes)?;
            output.check()?;
            let pw = password.read_new()?;
            let now = current_unix_secs()?;
            let key = SecretKey::generate(now, now.saturating_add(ONE_YEAR_SECS))?
                .encrypt_with_params(&pw, params)?;
            output.write_private(|out| writeln!(out, "{key}"))
        }
        Command::PublicKey { signer, output } => {
            check_stdin(signer.inputs())?;
            output.check()?;
            let pk = signer.unlock()?.public_key_set()?;
            output.write(|out| writeln!(out, "{pk}"))
        }
        Command::Encrypt {
            signer,
            recipient,
            to_self,
            pad,
            pad_recipients,
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain(&recipient).chain([&input]))?;
            check_message_padding(&pad)?;
            check_recipient_padding(recipient.len() + usize::from(to_self), &pad_recipients)?;
            let output = Output { output };
            output.check()?;
            let now = current_unix_secs()?;
            let (mut recipients, seen) = read_recipients(&recipient, now)?;
            check_recipient_padding(recipients.len() + usize::from(to_self), &pad_recipients)?;
            let body = open_input(&input)?;
            let sk = signer.unlock()?;
            if to_self {
                let self_targets = sk.active_recipients(now)?;
                if self_targets.is_empty() {
                    return Err("secret key has no active encryption keys for --to-self".into());
                }
                for target in self_targets {
                    if let Some(first) = seen.get(target.kem_key_hash()) {
                        return Err(format!(
                            "--to-self already includes the recipient key in {first:?}"
                        )
                        .into());
                    }
                    recipients.push(target);
                }
            }
            check_recipient_padding(recipients.len(), &pad_recipients)?;
            let padding = Padding {
                recipients: pad_recipients,
                message: pad,
            };
            output.write(|out| actual_trash::encrypt(&sk, &recipients, padding, body, out))
        }
        Command::Decrypt(args) => args.run(),
        Command::Sign {
            signer,
            indexed,
            output,
            input,
        } => {
            check_stdin(signer.inputs().chain([&input]))?;
            output.check()?;
            let body = open_input(&input)?;
            let key = signer.unlock()?;
            if indexed {
                let scratch = tempfile::spooled_tempfile(128 * 1024);
                output.write(|out| key.sign_indexed(body, scratch, io::BufWriter::new(out)))
            } else {
                let sig = key.sign(body)?;
                output.write(|out| out.write_all(sig.as_slice()))
            }
        }
        Command::Verify(args) => args.run(),
    }
}
