use crate::{
    Error, Result,
    args::{Command, Range, Senders},
    files::{input, output, pipe, seekable},
    hardware::{self, prompt},
};
use actual_trash_client::{
    KeyUse, Messages, Mode, Report, Sender, Signers,
    thin::{ClientStore, Status},
};
use actual_trash_keys::Identity;
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

impl Senders {
    fn selection(&self) -> Option<&[Identity]> {
        (self.no_senders || !self.sender.is_empty()).then_some(&self.sender)
    }
}

pub(crate) fn freshness(value: Option<Status>) -> &'static str {
    match value {
        None => "unsynced",
        Some(Status::Verified) => "verified",
        Some(Status::StaleCheckpoint) => "stale-checkpoint",
        Some(Status::ClockError) => "clock-error",
    }
}

fn report(local: &ClientStore<'_>, info: &Report) {
    eprintln!("signer={} status={:?}", info.signer, info.status);
    if info.status == Sender::Unchecked {
        eprintln!("warning: unchecked sender status, no verified log sync");
    }
    if info.freshness != Some(Status::Verified) {
        eprintln!("warning: freshness={}", freshness(info.freshness));
    }
    if info.stale {
        eprintln!("warning: stale witness observation or unreliable local clock");
    }
    let mut warn = info.stale || info.freshness.is_some_and(|s| s != Status::Verified);
    for other in &info.participants {
        if other.stale || other.status != Some(Status::Verified) {
            warn = true;
            eprintln!(
                "warning: {} freshness={} stale={}",
                other.id,
                freshness(other.status),
                other.stale
            );
        }
    }
    if warn {
        eprintln!("warning: a key may have rotated or an identity may have been revoked");
    }
    for id in std::iter::once(info.signer).chain(info.participants.iter().map(|o| o.id)) {
        if let Some(owner) = local.owners().get(&id) {
            if owner.recovery {
                eprintln!("warning: owner recovery pending for {id}");
            }
            if owner.pending > 0 {
                eprintln!("warning: incomplete owner audit for {id}");
            }
            if !owner.unresolved.is_empty() {
                eprintln!("warning: unresolved publications for {id}, inspect alerts immediately");
            }
        }
    }
    if let Some((receiver, usage)) = info.receiver {
        eprintln!("receiver={receiver} key={usage:?}");
        match usage {
            KeyUse::Current => (),
            KeyUse::Retired => eprintln!("warning: message encrypted to a retired key"),
            KeyUse::Pending => {
                eprintln!("warning: receiver key differs from the last audited binding")
            }
        }
    }
}

pub(crate) fn execute(
    local: &ClientStore<'_>,
    command: Command,
    mode: Mode,
    threshold: u64,
) -> Result<()> {
    let messages = Messages::new(local, mode, crate::now, threshold);
    let info = match command {
        Command::Encrypt {
            from,
            to,
            include_self,
            io,
        } => {
            let mut ids = to
                .iter()
                .map(|name| {
                    local
                        .contacts()
                        .get(name)
                        .copied()
                        .ok_or_else(|| Error::reject(format!("unknown contact {name:?}")))
                })
                .collect::<Result<Vec<_>>>()?;
            if include_self {
                ids.push(from);
            }
            let stored = local.signer(from)?;
            let key = hardware::resolve(&stored, mode, || prompt::encryption(from, &ids, &to))?;
            // The device signs at EOF, after the encrypted body has been written.
            output(&io.output, hardware::requires_approval(&stored), |out| {
                Ok(messages.encrypt(&key, &ids, input(&io.input)?, out)?.report)
            })?
        }
        Command::Decrypt {
            range: None,
            io,
            senders,
        } => {
            return output(&io.output, false, |out| {
                let _ = messages.decrypt(senders.selection(), input(&io.input)?, |info| {
                    report(local, info);
                    Ok(out)
                })?;
                Ok(())
            });
        }
        Command::Decrypt {
            range: Some(range),
            senders,
            io,
        } => {
            let opened = messages.decrypt_reader(senders.selection(), seekable(&io.input)?)?;
            return output(&io.output, true, |out| {
                copy_range(opened.value, range, out).map_err(|e| {
                    if mode == Mode::Automated {
                        Error::reject("operation rejected")
                    } else {
                        e
                    }
                })?;
                report(local, &opened.report);
                Ok(())
            });
        }
        Command::Authenticate {
            input: path,
            senders,
        } => {
            let result = messages.authenticate(senders.selection(), input(&path)?)?;
            writeln!(io::stdout().lock(), "{}", result.value)?;
            result.report
        }
        Command::Sign { from, indexed, io } => {
            let stored = local.signer(from)?;
            let key = hardware::resolve(&stored, mode, || prompt::signature(&io.input, indexed))?;
            output(&io.output, false, |out| {
                let source = input(&io.input)?;
                if indexed {
                    Ok(messages.sign_indexed(&key, source, out)?.report)
                } else {
                    let result = messages.sign(&key, source)?;
                    out.write_all(result.value.as_slice())?;
                    Ok(result.report)
                }
            })?
        }
        Command::Verify {
            signature,
            signer,
            range,
            input: path,
            output: dest,
        } => {
            let selection = signer.map_or(Signers::Known, Signers::Only);
            if pipe(&signature) && pipe(&path) {
                return Err(Error::usage("only one input can use stdin"));
            }
            if let Some(range) = range {
                let file = seekable(&path)?;
                let sig = seekable(&signature)?;
                return output(dest.as_deref().unwrap_or(Path::new("-")), true, |out| {
                    // The writer is private. Report only after successful
                    // verification, before releasing the staged range.
                    let verified = messages.verify_range(
                        selection,
                        file,
                        sig,
                        range.offset,
                        range.length,
                        |_| Ok(out),
                    )?;
                    report(local, &verified.report);
                    Ok(())
                });
            } else if let Some(dest) = dest {
                return output(&dest, false, |out| {
                    let _ = messages.verify_reader(
                        selection,
                        input(&path)?,
                        input(&signature)?,
                        |info| {
                            report(local, info);
                            Ok(out)
                        },
                    )?;
                    Ok(())
                });
            } else {
                let result = messages.verify(selection, input(&path)?, input(&signature)?)?;
                writeln!(io::stdout().lock(), "{}", result.value)?;
                result.report
            }
        }
        _ => unreachable!("non-message command"),
    };
    report(local, &info);
    Ok(())
}

fn copy_range(
    mut reader: actual_trash_messages::DecryptReader<std::fs::File>,
    range: Range,
    out: &mut dyn Write,
) -> Result<()> {
    // Check the requested bounds only after authenticating the sender.
    let available = reader
        .payload_len()
        .checked_sub(range.offset)
        .ok_or_else(|| Error::reject("range out of bounds"))?;
    let len = range.length.unwrap_or(available);
    if len > available {
        return Err(Error::reject("range out of bounds"));
    }
    reader.seek(SeekFrom::Start(range.offset))?;
    let n = io::copy(&mut reader.take(len), out).map_err(|e| match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            Error::reject("message rejected")
        }
        _ => e.into(),
    })?;
    if n != len {
        return Err(Error::reject("incomplete authenticated range"));
    }
    Ok(())
}
