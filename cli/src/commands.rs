//! Subcommand execution (`keygen`, `export`, `import`, `nickname`, `default`,
//! `encrypt`, `decrypt`, `sign`, `verify`).
use std::{
    collections::{HashMap, HashSet},
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use actual_trash::{
    DecryptOptions, Identity, Padding, PublicKeySet, Recipient, SecretKey,
    keyring::{
        self, Argon2Params, IdentityRef, KeyringDir, Nickname, PublicKeyring, SecretKeyring,
        format_identity,
    },
};

use crate::{
    Result,
    args::{
        Command, DecryptArgs, NicknameCommand, Output, Password, VerifyArgs, check_message_padding,
        check_recipient_padding, parse_custom_argon2,
    },
    io::{check_stdin, diagnostic, is_stdio, open_input, open_input_file},
    keys::read_public_key_set,
};

const ONE_YEAR_SECS: u64 = 365 * 24 * 60 * 60;

fn current_unix_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs())
}

fn map_secret_open_err(err: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    match err.downcast_ref::<keyring::Error>() {
        Some(keyring::Error::NotFound) => {
            "secret keyring does not exist; run `actual-trash keygen` first".into()
        }
        Some(keyring::Error::UnlockFailed) => {
            "could not unlock secret keyring; check the keyring file and passphrase".into()
        }
        _ => err,
    }
}

fn format_dir_err(err: keyring::Error, using_default: bool) -> Box<dyn std::error::Error> {
    match err {
        keyring::Error::InvalidDirectory(msg) if using_default => {
            format!("{msg} (use --data-dir)").into()
        }
        other => other.into(),
    }
}

fn resolve_data_dir(override_dir: Option<PathBuf>) -> Result<KeyringDir> {
    let using_default = override_dir.is_none();
    KeyringDir::resolve(override_dir).map_err(|err| format_dir_err(err, using_default))
}

fn open_secret_ro(data_dir: &KeyringDir, password: &Password) -> Result<SecretKeyring> {
    SecretKeyring::open_read_only_with(data_dir, |_| password.read()).map_err(map_secret_open_err)
}

fn open_secret_rw(data_dir: &KeyringDir, password: &Password) -> Result<SecretKeyring> {
    SecretKeyring::open_read_write_with(data_dir, |_| password.read()).map_err(map_secret_open_err)
}

fn open_or_create_secret_rw(
    data_dir: &KeyringDir,
    password: &Password,
    custom_params: Option<Argon2Params>,
) -> Result<(SecretKeyring, bool)> {
    SecretKeyring::open_or_create_with(
        data_dir,
        custom_params,
        |_| password.read(),
        |_| password.read_new(),
    )
    .map_err(map_secret_open_err)
}

fn resolve_acting_secret_key(
    secret: &SecretKeyring,
    explicit: Option<&IdentityRef>,
) -> Result<SecretKey> {
    let id = match explicit {
        Some(reference) => secret.resolve_identity_ref(reference)?,
        None => secret
            .default_identity()?
            .ok_or("no default secret identity; run `actual-trash keygen` or pass -i")?,
    };
    Ok(secret.load_secret_key(id)?)
}

fn format_with_secret(secret: &SecretKeyring, id: Identity) -> Result<String> {
    let nicks = secret.nicknames_for(id)?;
    Ok(format_identity(id, &nicks))
}

fn load_public_or_err(data_dir: &KeyringDir) -> Result<PublicKeyring> {
    PublicKeyring::open_existing(data_dir)?.ok_or_else(|| {
        "public keyring is empty; run `actual-trash keygen` or `import` first".into()
    })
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

    fn run(self, data_dir: &KeyringDir) -> Result<()> {
        let parsed: Vec<IdentityRef> = self
            .signer
            .iter()
            .map(|s| IdentityRef::parse(s).map_err(Into::into))
            .collect::<Result<_>>()?;
        let needs_secret = parsed.iter().any(|r| matches!(r, IdentityRef::Nickname(_)));
        if !needs_secret && self.password.passphrase_file.is_some() {
            return Err(
                "--passphrase-file is only used when verifying a signer by nickname".into(),
            );
        }

        check_stdin(
            [&self.signature, &self.input]
                .into_iter()
                .chain(&self.password.passphrase_file),
        )?;

        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            if is_stdio(&out.output) {
                return Err(
                    "use verify -o FILE to save a copy or omit -o to check without saving".into(),
                );
            }
            out.check()?;
        }

        let range = self.offset.is_some() || self.length.is_some();
        enum VerifyInputs<'a> {
            Range {
                signature: crate::io::WithPath<'a, std::fs::File>,
                body: crate::io::WithPath<'a, std::fs::File>,
            },
            Stream {
                signature: io::BufReader<Box<dyn Read + 'a>>,
                body: Box<dyn Read + 'a>,
            },
        }
        let inputs = if range {
            VerifyInputs::Range {
                signature: open_input_file(&self.signature, true)?,
                body: open_input_file(&self.input, true)?,
            }
        } else {
            VerifyInputs::Stream {
                signature: io::BufReader::new(open_input(&self.signature)?),
                body: open_input(&self.input)?,
            }
        };

        let public = load_public_or_err(data_dir)?;
        let secret = if needs_secret {
            Some(open_secret_ro(data_dir, &self.password)?)
        } else {
            None
        };

        let signers: Vec<Identity> = if parsed.is_empty() {
            let all = public.all_identities()?;
            if all.is_empty() {
                return Err("public keyring has no trusted identities".into());
            }
            all
        } else {
            let mut out = Vec::with_capacity(parsed.len());
            let mut seen = HashSet::with_capacity(parsed.len());
            for item in &parsed {
                let id = match item {
                    IdentityRef::Hex(id) => *id,
                    IdentityRef::Nickname(nick) => secret
                        .as_ref()
                        .unwrap()
                        .resolve_nickname(nick)?
                        .ok_or_else(|| format!("unknown nickname {:?}", nick.as_str()))?,
                };
                if !public.contains_identity(id)? {
                    return Err(format!("identity {id} is not in the public keyring").into());
                }
                if seen.insert(id) {
                    out.push(id);
                }
            }
            out
        };

        let matched = match inputs {
            VerifyInputs::Range { signature, body } => Self::verify_to(output, |out| {
                actual_trash::verify_range(
                    &signers,
                    body,
                    signature,
                    self.offset.unwrap_or(0),
                    self.length,
                    out,
                )
            })?,
            VerifyInputs::Stream { signature, body } => Self::verify_to(output, |out| {
                actual_trash::verify_reader(&signers, body, signature, out)
            })?,
        };
        if self.quiet {
            return Ok(());
        }
        let label = match &secret {
            Some(sec) => format_with_secret(sec, *matched)?,
            None => matched.to_hex(),
        };
        if range {
            diagnostic(format_args!("Verified requested range with {label}"));
        } else {
            diagnostic(format_args!("Verified signature with {label}"));
        }
        Ok(())
    }
}

impl DecryptArgs {
    fn run(self, data_dir: &KeyringDir) -> Result<()> {
        let parsed_identities: Vec<IdentityRef> = self
            .identity
            .iter()
            .map(|s| IdentityRef::parse(s).map_err(Into::into))
            .collect::<Result<_>>()?;
        let parsed_senders: Vec<IdentityRef> = self
            .sender
            .iter()
            .map(|s| IdentityRef::parse(s).map_err(Into::into))
            .collect::<Result<_>>()?;
        check_stdin(self.password.passphrase_file.iter().chain([&self.input]))?;
        let output = self.output.map(|output| Output { output });
        if let Some(out) = &output {
            out.check()?;
        }
        let options = DecryptOptions::new().with_max_recipients(self.max_recipients)?;
        let range = self.offset.is_some() || self.length.is_some();

        let (matched, original_size, secret) = if range {
            let file = open_input_file(&self.input, true)?;
            let secret = open_secret_ro(data_dir, &self.password)?;
            let identities = Self::load_identities(&secret, &parsed_identities)?;
            let senders = Self::load_senders(data_dir, &secret, &parsed_senders)?;
            let (matched, reader) =
                actual_trash::decrypt_reader_with_options(&identities, &senders, options, file)?;
            Self::copy_range(
                reader,
                self.offset.unwrap_or(0),
                self.length,
                output.unwrap(),
            )?;
            (matched, None, secret)
        } else {
            let file = open_input(&self.input)?;
            let secret = open_secret_ro(data_dir, &self.password)?;
            let identities = Self::load_identities(&secret, &parsed_identities)?;
            let senders = Self::load_senders(data_dir, &secret, &parsed_senders)?;
            match output {
                None => {
                    let result = actual_trash::authenticate_with_options(
                        &identities,
                        &senders,
                        options,
                        file,
                    )?;
                    (result.identities, Some(result.payload_len), secret)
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
                    (matched, None, secret)
                }
            }
        };
        if self.quiet {
            return Ok(());
        }
        let from = format_with_secret(&secret, matched.sender)?;
        let to = format_with_secret(&secret, matched.recipient.identity())?;
        let verified = if range { "requested range" } else { "message" };
        diagnostic(format_args!("Verified {verified} from {from} for {to}"));
        if let Some(size) = original_size {
            let unit = if size == 1 { "byte" } else { "bytes" };
            diagnostic(format_args!("Original file size: {size} {unit}"));
        }
        Ok(())
    }

    fn load_identities(secret: &SecretKeyring, explicit: &[IdentityRef]) -> Result<Vec<SecretKey>> {
        if explicit.is_empty() {
            let keys = secret.load_all_secret_keys_default_first()?;
            if keys.is_empty() {
                return Err(
                    "secret keyring has no identities; run `actual-trash keygen` first".into(),
                );
            }
            return Ok(keys);
        }
        let mut keys = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = secret.resolve_identity_ref(reference)?;
            if seen.insert(id) {
                keys.push(secret.load_secret_key(id)?);
            }
        }
        Ok(keys)
    }

    fn load_senders(
        data_dir: &KeyringDir,
        secret: &SecretKeyring,
        explicit: &[IdentityRef],
    ) -> Result<Vec<Identity>> {
        let public = PublicKeyring::open_existing(data_dir)?;
        if explicit.is_empty() {
            let mut out = match &public {
                Some(ring) => ring.all_identities()?,
                None => Vec::new(),
            };
            let mut seen: HashSet<Identity> = out.iter().copied().collect();
            for id in secret.secret_identities()? {
                if seen.insert(id) {
                    out.push(id);
                }
            }
            if out.is_empty() {
                return Err("public keyring has no trusted identities".into());
            }
            return Ok(out);
        }
        let mut out = Vec::with_capacity(explicit.len());
        let mut seen = HashSet::with_capacity(explicit.len());
        for reference in explicit {
            let id = secret.resolve_identity_ref(reference)?;
            let known_public = match &public {
                Some(ring) => ring.contains_identity(id)?,
                None => false,
            };
            let known_secret = secret.contains_secret_identity(id)?;
            if !known_public && !known_secret {
                return Err(format!("identity {id} is not in the public keyring").into());
            }
            if seen.insert(id) {
                out.push(id);
            }
        }
        Ok(out)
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

pub(crate) fn run(data_dir: Option<PathBuf>, command: Command) -> Result<()> {
    let data_dir = resolve_data_dir(data_dir)?;
    match command {
        Command::Keygen {
            nicknames,
            default,
            memory_kib,
            iterations,
            lanes,
            password,
        } => {
            let custom_params = parse_custom_argon2(memory_kib, iterations, lanes)?;
            let nicknames = Nickname::parse_unique(&nicknames)?;
            let (mut secret, _) = open_or_create_secret_rw(&data_dir, &password, custom_params)?;
            for nick in &nicknames {
                if secret.resolve_nickname(nick)?.is_some() {
                    return Err(keyring::Error::NicknameInUse(nick.as_str().to_owned()).into());
                }
            }
            let now = current_unix_secs()?;
            let not_after = now.saturating_add(ONE_YEAR_SECS);
            let key = SecretKey::generate(now, not_after)?;
            secret.insert_secret_key(&key, now, default, &nicknames)?;
            let mut public = PublicKeyring::open_or_create(&data_dir)?;
            public.upsert_local_key_then(&key, now, || secret.save())?;

            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{}", key.identity())?;
            Ok(())
        }
        Command::Export {
            identity,
            password,
            output,
        } => {
            let identity = identity.as_deref().map(IdentityRef::parse).transpose()?;
            check_stdin(password.passphrase_file.iter())?;
            output.check()?;
            let secret = open_secret_ro(&data_dir, &password)?;
            let sk = resolve_acting_secret_key(&secret, identity.as_ref())?;
            let pk = sk.public_key_set()?;
            output.write(|out| writeln!(out, "{pk}"))
        }
        Command::Import {
            nicknames,
            password,
            input,
        } => {
            let nicknames = Nickname::parse_unique(&nicknames)?;
            if nicknames.is_empty() && password.passphrase_file.is_some() {
                return Err("--passphrase-file is only used with --nickname".into());
            }
            check_stdin([&input].into_iter().chain(&password.passphrase_file))?;
            let set = read_public_key_set(&input)?;
            let now = current_unix_secs()?;

            let mut secret = if !nicknames.is_empty() {
                let mut sec = open_secret_rw(&data_dir, &password)?;
                sec.add_nicknames(set.identity(), &nicknames)?;
                Some(sec)
            } else {
                None
            };

            let mut public = PublicKeyring::open_or_create(&data_dir)?;
            let stats = public.import_public_key_set_then(&set, now, |_| {
                if let Some(sec) = &mut secret {
                    sec.save()?;
                }
                Ok::<_, keyring::Error>(())
            })?;
            let action = if stats.is_new_identity {
                "Imported"
            } else {
                "Updated"
            };
            diagnostic(format_args!(
                "{action} {} (+{} KEM, ~{} updated, {} total)",
                stats.identity, stats.kem_keys_added, stats.kem_keys_updated, stats.total_kem_keys
            ));
            warn_inactive_imported_kem_keys(&set, &public, now)?;
            Ok(())
        }
        Command::Nickname(sub) => match sub {
            NicknameCommand::Add {
                identity,
                nickname,
                password,
            } => {
                let target = IdentityRef::parse(&identity)?;
                let nickname = Nickname::new(nickname)?;
                let mut secret = open_secret_rw(&data_dir, &password)?;
                let id = secret.resolve_identity_ref(&target)?;
                let known_secret = secret.contains_secret_identity(id)?;
                let known_public = match PublicKeyring::open_existing(&data_dir)? {
                    Some(ring) => ring.contains_identity(id)?,
                    None => false,
                };
                if !known_secret && !known_public {
                    return Err(format!("identity {id} is not in the keyring").into());
                }
                secret.add_nicknames(id, &[nickname])?;
                Ok(secret.save()?)
            }
            NicknameCommand::Remove { nickname, password } => {
                let nickname = Nickname::new(nickname)?;
                let mut secret = open_secret_rw(&data_dir, &password)?;
                secret.remove_nickname(&nickname)?;
                Ok(secret.save()?)
            }
            NicknameCommand::List { identity, password } => {
                let target = identity.as_deref().map(IdentityRef::parse).transpose()?;
                let secret = open_secret_ro(&data_dir, &password)?;
                let mut stdout = io::stdout().lock();
                if let Some(target) = &target {
                    let id = secret.resolve_identity_ref(target)?;
                    for nick in secret.nicknames_for(id)? {
                        writeln!(stdout, "{nick}")?;
                    }
                } else {
                    for (nick, id) in secret.all_nicknames()? {
                        writeln!(stdout, "{nick}\t{id}")?;
                    }
                }
                Ok(())
            }
        },
        Command::Default { identity, password } => match identity {
            None => {
                let secret = open_secret_ro(&data_dir, &password)?;
                let id = secret
                    .default_identity()?
                    .ok_or("no default secret identity set")?;
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "{id}")?;
                Ok(())
            }
            Some(raw) => {
                let target = IdentityRef::parse(&raw)?;
                let mut secret = open_secret_rw(&data_dir, &password)?;
                let id = secret.resolve_identity_ref(&target)?;
                secret.set_default_identity(id)?;
                Ok(secret.save()?)
            }
        },
        Command::Encrypt {
            identity,
            recipient,
            to_self,
            pad,
            pad_recipients,
            password,
            output,
            input,
        } => {
            let identity = identity.as_deref().map(IdentityRef::parse).transpose()?;
            let parsed_recipients: Vec<(String, IdentityRef)> = recipient
                .into_iter()
                .map(|raw| {
                    let parsed = IdentityRef::parse(&raw)?;
                    Ok((raw, parsed))
                })
                .collect::<Result<_>>()?;
            check_stdin(password.passphrase_file.iter().chain([&input]))?;
            check_message_padding(&pad)?;
            check_recipient_padding(
                parsed_recipients.len() + usize::from(to_self),
                &pad_recipients,
            )?;
            let output = Output { output };
            output.check()?;
            let body = open_input(&input)?;

            let now = current_unix_secs()?;
            let public = if !parsed_recipients.is_empty() {
                Some(load_public_or_err(&data_dir)?)
            } else {
                None
            };
            let secret = open_secret_ro(&data_dir, &password)?;
            let sk = resolve_acting_secret_key(&secret, identity.as_ref())?;

            let mut recipients: Vec<Recipient> = Vec::with_capacity(parsed_recipients.len() + 1);
            let mut seen_kem: HashMap<[u8; 64], String> = HashMap::new();
            if let Some(public) = &public {
                for (raw, reference) in &parsed_recipients {
                    let id = secret.resolve_identity_ref(reference)?;
                    let active = public.active_recipients(id, now)?;
                    if active.is_empty() {
                        return Err(
                            format!("recipient {raw:?} has no active encryption keys").into()
                        );
                    }
                    for target in active {
                        if let Some(first) = seen_kem.insert(*target.kem_key_hash(), raw.clone()) {
                            return Err(format!(
                                "{raw:?} and {first:?} contain the same recipient key"
                            )
                            .into());
                        }
                        recipients.push(target);
                    }
                }
            }
            if to_self {
                let self_targets = sk.active_recipients(now)?;
                if self_targets.is_empty() {
                    return Err("secret key has no active encryption keys for --to-self".into());
                }
                for target in self_targets {
                    if let Some(first) = seen_kem.get(target.kem_key_hash()) {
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
        Command::Decrypt(args) => args.run(&data_dir),
        Command::Sign {
            identity,
            indexed,
            password,
            output,
            input,
        } => {
            let identity = identity.as_deref().map(IdentityRef::parse).transpose()?;
            check_stdin(password.passphrase_file.iter().chain([&input]))?;
            let output = Output { output };
            output.check()?;
            let body = open_input(&input)?;
            let secret = open_secret_ro(&data_dir, &password)?;
            let key = resolve_acting_secret_key(&secret, identity.as_ref())?;
            if indexed {
                let scratch = tempfile::spooled_tempfile(128 * 1024);
                output.write(|out| key.sign_indexed(body, scratch, io::BufWriter::new(out)))
            } else {
                let sig = key.sign(body)?;
                output.write(|out| out.write_all(sig.as_slice()))
            }
        }
        Command::Verify(args) => args.run(&data_dir),
    }
}

fn warn_inactive_imported_kem_keys(
    set: &PublicKeySet,
    public: &PublicKeyring,
    now: u64,
) -> Result<()> {
    let mut expired = 0usize;
    let mut not_yet_active = 0usize;
    for kem in set.kem_keys() {
        if now >= kem.not_after() {
            expired += 1;
        } else if now < kem.not_before() {
            not_yet_active += 1;
        }
    }
    let expired_part = match expired {
        0 => None,
        1 => Some("1 imported KEM key is already expired".to_owned()),
        e => Some(format!("{e} imported KEM keys are already expired")),
    };
    let future_part = match not_yet_active {
        0 => None,
        1 if expired == 0 => Some("1 imported KEM key is not yet active".to_owned()),
        1 => Some("1 is not yet active".to_owned()),
        f if expired == 0 => Some(format!("{f} imported KEM keys are not yet active")),
        f => Some(format!("{f} are not yet active")),
    };
    let detail = match (expired_part, future_part) {
        (Some(e), Some(f)) => format!("{e} and {f}"),
        (Some(e), None) => e,
        (None, Some(f)) => f,
        (None, None) => return Ok(()),
    };
    if public.active_recipients(set.identity(), now)?.is_empty() {
        diagnostic(format_args!(
            "Warning: {detail}; identity has no active encryption keys"
        ));
    } else {
        diagnostic(format_args!("Warning: {detail}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_error_messages_keep_hints_in_cli_crate() {
        let lib_not_found = keyring::Error::NotFound.to_string();
        assert!(!lib_not_found.contains("actual-trash"), "{lib_not_found}");
        let cli_not_found = map_secret_open_err(keyring::Error::NotFound.into()).to_string();
        assert!(
            cli_not_found.contains("actual-trash keygen"),
            "{cli_not_found}"
        );

        let lib_unlock = keyring::Error::UnlockFailed.to_string();
        assert!(!lib_unlock.contains("check"), "{lib_unlock}");
        let cli_unlock = map_secret_open_err(keyring::Error::UnlockFailed.into()).to_string();
        assert!(
            cli_unlock.contains("check the keyring file and passphrase"),
            "{cli_unlock}"
        );

        let default_dir_err = format_dir_err(
            keyring::Error::InvalidDirectory("could not determine default keyring directory"),
            true,
        )
        .to_string();
        assert!(
            default_dir_err.contains("(use --data-dir)"),
            "{default_dir_err}"
        );

        let explicit_dir_err = resolve_data_dir(Some(PathBuf::new()))
            .unwrap_err()
            .to_string();
        assert!(
            !explicit_dir_err.contains("--data-dir"),
            "{explicit_dir_err}"
        );
    }
}
