//! Subcommand execution (`keygen`, `export`, `import`, `nickname`, `default`,
//! `encrypt`, `decrypt`, `sign`, `verify`).
use std::{
    collections::{HashMap, HashSet},
    env,
    io::{self, BufRead, Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use actual_trash::{
    DecryptOptions, Identity, Padding, PublicKeySet, Recipient, SecretKey,
    keyring::{self, Argon2Params, IdentityRef, Keyring, Nickname, UnlockedKeyring},
};

use crate::{
    Result,
    args::{
        Command, DecryptArgs, NicknameCommand, Output, Password, VerifyArgs, parse_custom_argon2,
    },
    io::{check_stdin, diagnostic, is_stdio, open_input, open_input_file},
    keys::read_public_key_set,
};

const APP_DIR_NAME: &str = "actual-trash";
const DEFAULT_KEYRING_FILE: &str = "keyring";
const ONE_YEAR_SECS: u64 = 365 * 24 * 60 * 60;

fn current_unix_secs() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before the Unix epoch")?
        .as_secs())
}

fn map_unlock_err(err: Box<dyn std::error::Error>) -> Box<dyn std::error::Error> {
    match err.downcast_ref::<keyring::Error>() {
        Some(keyring::Error::NotFound) => {
            "keyring does not exist; run `actual-trash keygen` first".into()
        }
        Some(keyring::Error::UnlockFailed) => {
            "could not unlock keyring; check the keyring file and passphrase".into()
        }
        _ => err,
    }
}

fn default_keyring_path() -> Result<PathBuf> {
    if let Some(env_path) = env::var_os("ACTUAL_TRASH_KEYRING").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(env_path));
    }
    #[cfg(unix)]
    {
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            let path = PathBuf::from(xdg);
            if path.is_absolute() {
                return Ok(path.join(APP_DIR_NAME).join(DEFAULT_KEYRING_FILE));
            }
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or("could not determine default keyring path: HOME is not set (use --keyring)")?;
        let home = PathBuf::from(home);
        #[cfg(target_os = "macos")]
        {
            Ok(home
                .join("Library")
                .join("Application Support")
                .join(APP_DIR_NAME)
                .join(DEFAULT_KEYRING_FILE))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(home
                .join(".local")
                .join("share")
                .join(APP_DIR_NAME)
                .join(DEFAULT_KEYRING_FILE))
        }
    }
    #[cfg(windows)]
    {
        let base = env::var_os("LOCALAPPDATA")
            .or_else(|| env::var_os("APPDATA"))
            .filter(|v| !v.is_empty())
            .ok_or(
                "could not determine default keyring path: LOCALAPPDATA is not set (use --keyring)",
            )?;
        Ok(PathBuf::from(base)
            .join(APP_DIR_NAME)
            .join(DEFAULT_KEYRING_FILE))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err("could not determine default keyring path on this platform (use --keyring)".into())
    }
}

fn resolve_keyring(override_path: Option<PathBuf>) -> Result<Keyring> {
    let path = match override_path {
        Some(path) => path,
        None => default_keyring_path()?,
    };
    Ok(Keyring::open(path)?)
}

fn unlock_ro(keyring: Keyring, password: &Password) -> Result<UnlockedKeyring> {
    keyring
        .unlock_read_only_with(|_| password.read())
        .map_err(map_unlock_err)
}

fn unlock_rw(keyring: Keyring, password: &Password) -> Result<UnlockedKeyring> {
    keyring
        .unlock_read_write_with(|_| password.read())
        .map_err(map_unlock_err)
}

fn unlock_or_create(
    keyring: Keyring,
    password: &Password,
    custom_params: Option<Argon2Params>,
) -> Result<(UnlockedKeyring, bool)> {
    keyring
        .unlock_or_create_with(custom_params, |_| password.read(), |_| password.read_new())
        .map_err(map_unlock_err)
}

fn acting_secret_key(
    keyring: &UnlockedKeyring,
    explicit: Option<&IdentityRef>,
) -> Result<SecretKey> {
    keyring
        .load_acting_secret_key(explicit)?
        .ok_or_else(|| "no default secret identity; run `actual-trash keygen` or pass -i".into())
}

fn format_with_unlocked(keyring: &UnlockedKeyring, id: Identity) -> String {
    let nicks = keyring.nicknames_for(id);
    if nicks.is_empty() {
        return id.to_hex();
    }
    let mut out = String::new();
    for (i, nick) in nicks.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(nick.as_str());
    }
    out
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

    fn run(self, keyring_override: Option<PathBuf>) -> Result<()> {
        let parsed: Vec<IdentityRef> = self
            .signer
            .iter()
            .map(|s| IdentityRef::parse(s).map_err(Into::into))
            .collect::<Result<_>>()?;
        let direct_hex =
            !parsed.is_empty() && parsed.iter().all(|r| matches!(r, IdentityRef::Hex(_)));
        let direct_keys = !self.key.is_empty();
        let needs_keyring = !direct_keys && !direct_hex;

        if !needs_keyring && self.password.passphrase_file.is_some() {
            return Err(
                "--passphrase-file is not used when verifying directly with --key or hex --signer"
                    .into(),
            );
        }

        check_stdin(
            self.key
                .iter()
                .chain([&self.signature, &self.input])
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

        let (signers, unlocked) = if direct_keys {
            let mut out = Vec::with_capacity(self.key.len());
            let mut seen = HashSet::with_capacity(self.key.len());
            for path in &self.key {
                let id = read_public_key_set(path)?.identity();
                if seen.insert(id) {
                    out.push(id);
                }
            }
            (out, None)
        } else if direct_hex {
            let mut out = Vec::with_capacity(parsed.len());
            let mut seen = HashSet::with_capacity(parsed.len());
            for item in &parsed {
                let IdentityRef::Hex(id) = *item else {
                    unreachable!();
                };
                if seen.insert(id) {
                    out.push(id);
                }
            }
            (out, None)
        } else {
            let keyring = resolve_keyring(keyring_override)?;
            let unlocked = unlock_ro(keyring, &self.password)?;
            let signers = unlocked.trusted_identities(&parsed)?;
            if signers.is_empty() {
                return Err("keyring has no trusted identities".into());
            }
            (signers, Some(unlocked))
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
        let label = match &unlocked {
            Some(ring) => format_with_unlocked(ring, *matched),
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
    fn run(self, keyring: Keyring) -> Result<()> {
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

        let (matched, original_size, unlocked) = if range {
            let file = open_input_file(&self.input, true)?;
            let unlocked = unlock_ro(keyring, &self.password)?;
            let identities = Self::load_identities(&unlocked, &parsed_identities)?;
            let senders = Self::load_senders(&unlocked, &parsed_senders)?;
            let (matched, reader) =
                actual_trash::decrypt_reader_with_options(&identities, &senders, options, file)?;
            Self::copy_range(
                reader,
                self.offset.unwrap_or(0),
                self.length,
                output.unwrap(),
            )?;
            (matched, None, unlocked)
        } else {
            let file = open_input(&self.input)?;
            let unlocked = unlock_ro(keyring, &self.password)?;
            let identities = Self::load_identities(&unlocked, &parsed_identities)?;
            let senders = Self::load_senders(&unlocked, &parsed_senders)?;
            match output {
                None => {
                    let result = actual_trash::authenticate_with_options(
                        &identities,
                        &senders,
                        options,
                        file,
                    )?;
                    (result.identities, Some(result.payload_len), unlocked)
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
                    (matched, None, unlocked)
                }
            }
        };
        if self.quiet {
            return Ok(());
        }
        let from = format_with_unlocked(&unlocked, matched.sender);
        let to = format_with_unlocked(&unlocked, matched.recipient.identity());
        let verified = if range { "requested range" } else { "message" };
        diagnostic(format_args!("Verified {verified} from {from} for {to}"));
        if let Some(size) = original_size {
            let unit = if size == 1 { "byte" } else { "bytes" };
            diagnostic(format_args!("Original file size: {size} {unit}"));
        }
        Ok(())
    }

    fn load_identities(
        keyring: &UnlockedKeyring,
        explicit: &[IdentityRef],
    ) -> Result<Vec<SecretKey>> {
        let keys = keyring.load_secret_keys(explicit)?;
        if keys.is_empty() {
            return Err("keyring has no secret identities; run `actual-trash keygen` first".into());
        }
        Ok(keys)
    }

    fn load_senders(keyring: &UnlockedKeyring, explicit: &[IdentityRef]) -> Result<Vec<Identity>> {
        let senders = keyring.trusted_identities(explicit)?;
        if senders.is_empty() {
            return Err("keyring has no trusted identities".into());
        }
        Ok(senders)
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

pub(crate) fn run(keyring_override: Option<PathBuf>, command: Command) -> Result<()> {
    if let Command::Verify(args) = command {
        return args.run(keyring_override);
    }
    let keyring = resolve_keyring(keyring_override)?;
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
            let (mut unlocked, _) = unlock_or_create(keyring, &password, custom_params)?;
            let now = current_unix_secs()?;
            let not_after = now.saturating_add(ONE_YEAR_SECS);
            let key = unlocked.generate_identity(now, not_after, default, &nicknames)?;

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
            output.check()?;
            let unlocked = unlock_ro(keyring, &password)?;
            let sk = acting_secret_key(&unlocked, identity.as_ref())?;
            let pk = sk.public_key_set()?;
            output.write(|out| writeln!(out, "{pk}"))
        }
        Command::Import {
            nicknames,
            password,
            input,
        } => {
            let nicknames = Nickname::parse_unique(&nicknames)?;
            check_stdin([&input].into_iter().chain(&password.passphrase_file))?;
            let set = read_public_key_set(&input)?;
            let now = current_unix_secs()?;

            let mut unlocked = unlock_rw(keyring, &password)?;
            let stats = unlocked.import_public_key_set(&set, now, &nicknames)?;
            let action = if stats.is_new_identity {
                "Imported"
            } else {
                "Updated"
            };
            diagnostic(format_args!(
                "{action} {} (+{} KEM, ~{} updated, {} total)",
                stats.identity, stats.kem_keys_added, stats.kem_keys_updated, stats.total_kem_keys
            ));
            warn_inactive_imported_kem_keys(&set, &unlocked, now)?;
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
                let mut unlocked = unlock_rw(keyring, &password)?;
                unlocked.add_nicknames(&target, &[nickname])?;
                Ok(())
            }
            NicknameCommand::Remove { nickname, password } => {
                let nickname = Nickname::new(nickname)?;
                let mut unlocked = unlock_rw(keyring, &password)?;
                unlocked.remove_nickname(&nickname)?;
                Ok(())
            }
            NicknameCommand::List { identity, password } => {
                let target = identity.as_deref().map(IdentityRef::parse).transpose()?;
                let unlocked = unlock_ro(keyring, &password)?;
                let mut stdout = io::stdout().lock();
                if let Some(target) = &target {
                    let id = unlocked.resolve_identity_ref(target)?;
                    for nick in unlocked.nicknames_for(id) {
                        writeln!(stdout, "{nick}")?;
                    }
                } else {
                    for (nick, id) in unlocked.all_nicknames() {
                        writeln!(stdout, "{nick}\t{id}")?;
                    }
                }
                Ok(())
            }
        },
        Command::Default { identity, password } => match identity {
            None => {
                let unlocked = unlock_ro(keyring, &password)?;
                let id = unlocked
                    .default_identity()
                    .ok_or("no default secret identity set")?;
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "{id}")?;
                Ok(())
            }
            Some(raw) => {
                let target = IdentityRef::parse(&raw)?;
                let mut unlocked = unlock_rw(keyring, &password)?;
                unlocked.set_default_identity(&target)?;
                Ok(())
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
            let padding = Padding {
                recipients: pad_recipients,
                message: pad,
            };
            padding.validate(parsed_recipients.len() + usize::from(to_self))?;
            let output = Output { output };
            output.check()?;
            let body = open_input(&input)?;

            let now = current_unix_secs()?;
            let unlocked = unlock_ro(keyring, &password)?;
            let sk = acting_secret_key(&unlocked, identity.as_ref())?;

            let mut recipients: Vec<Recipient> = Vec::with_capacity(parsed_recipients.len() + 1);
            let mut seen_kem: HashMap<[u8; 64], String> = HashMap::new();
            for (raw, reference) in &parsed_recipients {
                let active = unlocked.active_recipients(reference, now)?;
                if active.is_empty() {
                    return Err(format!("recipient {raw:?} has no active encryption keys").into());
                }
                for target in active {
                    if let Some(first) = seen_kem.insert(*target.kem_key_hash(), raw.clone()) {
                        if first == *raw {
                            return Err(format!("duplicate recipient {raw:?}").into());
                        }
                        return Err(format!(
                            "{raw:?} and {first:?} contain the same recipient key"
                        )
                        .into());
                    }
                    recipients.push(target);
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

            padding.validate(recipients.len())?;
            output.write(|out| actual_trash::encrypt(&sk, &recipients, padding, body, out))
        }
        Command::Decrypt(args) => args.run(keyring),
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
            let unlocked = unlock_ro(keyring, &password)?;
            let key = acting_secret_key(&unlocked, identity.as_ref())?;
            if indexed {
                let scratch = tempfile::spooled_tempfile(128 * 1024);
                output.write(|out| key.sign_indexed(body, scratch, io::BufWriter::new(out)))
            } else {
                let sig = key.sign(body)?;
                output.write(|out| out.write_all(sig.as_slice()))
            }
        }
        Command::Verify(_) => unreachable!(),
    }
}

fn warn_inactive_imported_kem_keys(
    set: &PublicKeySet,
    keyring: &UnlockedKeyring,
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
    if keyring
        .active_recipients(&IdentityRef::Hex(set.identity()), now)?
        .is_empty()
    {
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
        let cli_not_found = map_unlock_err(keyring::Error::NotFound.into()).to_string();
        assert!(
            cli_not_found.contains("actual-trash keygen"),
            "{cli_not_found}"
        );

        let lib_unlock = keyring::Error::UnlockFailed.to_string();
        assert!(!lib_unlock.contains("check"), "{lib_unlock}");
        let cli_unlock = map_unlock_err(keyring::Error::UnlockFailed.into()).to_string();
        assert!(
            cli_unlock.contains("check the keyring file and passphrase"),
            "{cli_unlock}"
        );

        let explicit_path_err = resolve_keyring(Some(PathBuf::new()))
            .err()
            .expect("empty path must fail")
            .to_string();
        assert!(
            !explicit_path_err.contains("--keyring"),
            "{explicit_path_err}"
        );
    }
}
