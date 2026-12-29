use crate::{
    Error, Result,
    args::{Command, Range},
    files::{input, output, pipe, seekable},
    hardware::{self, prompt},
};
use actual_trash_client::{KeyUse, Mode, Report, Signers, store::Local};
use actual_trash_keys::client::{Freshness, Sender};
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

pub(crate) fn freshness(value: Option<Freshness>) -> &'static str {
    use actual_trash_keys::client::Reason::*;
    match value {
        None => "unsynced",
        Some(Freshness::Verified) => "verified",
        Some(Freshness::NotFresh(reason)) => match reason {
            WitnessShortfall => "witness-shortfall",
            WitnessLag => "witness-lag",
            BudgetDeferred => "budget-deferred",
            WitnessLagDeferred => "witness-lag,budget-deferred",
            NoWitnesses => "no-witnesses",
        },
    }
}

fn report(info: Report) {
    eprintln!("signer={} status={:?}", info.signer, info.status);
    if info.status == Sender::Unchecked {
        eprintln!("warning: unchecked sender status, no verified log sync");
    }
    if info.freshness != Some(Freshness::Verified) {
        eprintln!("warning: freshness={}", freshness(info.freshness));
    }
    if info.stale {
        eprintln!("warning: last verified sync is stale");
    }
    if let Some((receiver, usage)) = info.receiver {
        eprintln!("receiver={receiver} key={usage:?}");
        if usage == KeyUse::Retired {
            eprintln!("warning: message encrypted to a retired key");
        }
    }
}

pub(crate) fn execute(
    local: &Local<'_>,
    command: Command,
    mode: Mode,
    threshold: u64,
) -> Result<()> {
    let messages = local.messages(mode, crate::now(), threshold);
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
            let key = hardware::resolve(stored, mode, || prompt::encryption(from, &ids, &to))?;
            // The device signs at EOF, after the encrypted body has been written.
            output(&io.output, hardware::requires_approval(stored), |out| {
                Ok(messages.encrypt(&key, &ids, input(&io.input)?, out)?.report)
            })?
        }
        Command::Decrypt { range: None, io } => output(&io.output, false, |out| {
            Ok(messages.decrypt(input(&io.input)?, out)?.report)
        })?,
        Command::Decrypt {
            range: Some(range),
            io,
        } => {
            let opened = messages.decrypt_reader(seekable(&io.input)?)?;
            output(&io.output, true, |out| {
                copy_range(opened.value, range, out).map_err(|e| {
                    if mode == Mode::Automated {
                        Error::reject("operation rejected")
                    } else {
                        e
                    }
                })
            })?;
            opened.report
        }
        Command::Authenticate { input: path } => {
            let result = messages.authenticate(input(&path)?)?;
            writeln!(io::stdout().lock(), "{}", result.value)?;
            result.report
        }
        Command::Sign { from, indexed, io } => {
            let key = hardware::resolve(local.signer(from)?, mode, || {
                prompt::signature(&io.input, indexed)
            })?;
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
                output(dest.as_deref().unwrap_or(Path::new("-")), true, |out| {
                    Ok(messages
                        .verify_range(selection, file, sig, range.offset, range.length, out)?
                        .report)
                })?
            } else if let Some(dest) = dest {
                output(&dest, false, |out| {
                    Ok(messages
                        .verify_reader(selection, input(&path)?, input(&signature)?, out)?
                        .report)
                })?
            } else {
                let result = messages.verify(selection, input(&path)?, input(&signature)?)?;
                writeln!(io::stdout().lock(), "{}", result.value)?;
                result.report
            }
        }
        _ => unreachable!("non-message command"),
    };
    report(info);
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
