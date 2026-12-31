use crate::{
    Error, Result,
    args::{Attachment, Cli, Command, Contacts, Identities, Revocations},
    config::Profile,
    files, hardware, messages, now,
};
use actual_trash_client::{
    KeyUse, Mode, Sender,
    thin::{
        ClientStore, Coverage, Error as StoreError, Network, Owner, Publication, RefreshWarning,
        Selection, Status,
    },
};
use actual_trash_identity::pkh_kem;
use actual_trash_keys::{
    Identity, Revocation, decode_revoke, directory::Value, leaf_hash, tlog::Hash,
};
use std::{
    io::{self, Read, Write},
    path::Path,
};

pub(crate) fn execute(args: Cli) -> Result<()> {
    let profile = Profile::load(&args.config)?;
    let config = &profile.config;
    if matches!(args.command, Command::Init) {
        config.warn_if_plaintext();
        if config.ca.is_some() {
            actual_trash_https::connector(&profile.roots()?)
                .map_err(|_| Error::usage("invalid PEM trust roots"))?;
        }
        ClientStore::create(&config.store, profile.deployment())?;
        eprintln!("warning: store and backups can contain plaintext private keys");
        return Ok(());
    }
    let mode = if args.automated {
        Mode::Automated
    } else {
        Mode::Interactive
    };
    let mut store = ClientStore::open(&config.store, profile.deployment())?;
    let mut stdout = io::stdout().lock();
    match args.command {
        Command::Init => unreachable!(),
        Command::Status => {
            let pins = profile.deployment().pins()?;
            let size = store
                .checkpoint()
                .map(|cert| pins.verify(cert).map(|cp| cp.body().tree_size()))
                .transpose()
                .map_err(|_| StoreError::PinLost)?;
            writeln!(stdout, "size={}", number(size))?;
            owners(&store, false, config.stale_after_seconds, &mut stdout)?;
            for (name, &id) in store.contacts() {
                let record = store.contact(id).ok_or(StoreError::Corrupt)?;
                write!(stdout, "contact {name} {id}")?;
                coverage(record, config.stale_after_seconds, &mut stdout)?;
                writeln!(stdout)?;
            }
            alerts(&store, &mut io::stderr().lock())?;
        }
        Command::ExportPin { output } => {
            let bytes = store
                .checkpoint()
                .ok_or_else(|| Error::reject("no pinned checkpoint"))?;
            files::output(&output, false, |out| Ok(out.write_all(bytes)?))?;
        }
        Command::RestorePin { input } => {
            let max = profile.deployment().pins()?.max_certificate_len();
            let mut bytes = vec![];
            files::input(&input)?
                .take(max as u64 + 1)
                .read_to_end(&mut bytes)?;
            store.restore_pin(&bytes, None)?;
        }
        Command::ResetPin { accept_loss } => {
            eprintln!("warning: {}", ClientStore::PIN_RESET_WARNING);
            if !accept_loss {
                return Err(Error::usage("explicit consent required with --accept-loss"));
            }
            store.authorize_pin_reset()?;
        }
        Command::Identity(op) => match op {
            Identities::Generate { hardware: provider } => {
                let id = match provider {
                    Some(provider) => hardware::generate(&mut store, mode, provider)?,
                    None => store.generate_identity()?,
                };
                writeln!(stdout, "{id}")?;
            }
            Identities::Attach {
                key: Attachment::YubiKey(token),
            } => {
                let id = hardware::attach(&mut store, mode, token)?;
                writeln!(stdout, "{id}")?;
                owner_alerts(&store, id, &mut io::stderr().lock())?;
            }
            Identities::Import { input } => {
                let seed = files::seed(&input)?;
                let id = store.import_identity(&seed)?;
                writeln!(stdout, "{id}")?;
                owner_alerts(&store, id, &mut io::stderr().lock())?;
            }
            Identities::List => owners(&store, true, config.stale_after_seconds, &mut stdout)?,
            Identities::ExportAuthorizations { id, output } => {
                let bytes = store.export_authorizations(id)?;
                files::output(&output, false, |out| Ok(out.write_all(&bytes)?))?;
            }
            Identities::ImportAuthorizations { id, input } => {
                let mut bytes = Vec::new();
                files::input(&input)?.read_to_end(&mut bytes)?;
                let added = store.import_authorizations(id, &bytes)?;
                writeln!(stdout, "added={added}")?;
                owner_alerts(&store, id, &mut io::stderr().lock())?;
            }
            Identities::Recover { id } => {
                store.begin_recovery(id)?;
                owner_alerts(&store, id, &mut io::stderr().lock())?;
            }
        },
        Command::Contact(op) => match op {
            Contacts::Add { name, id } => store.pin_contact(&name, id)?,
            Contacts::Remove { name, id } => store.remove_contact(&name, id)?,
            Contacts::List => {
                for (name, &id) in store.contacts() {
                    let status = contact_status(&store, id);
                    writeln!(stdout, "{name}\t{id}\t{status}")?;
                }
            }
        },
        Command::Alerts => alerts(&store, &mut stdout)?,
        Command::Publication { id, hash } => {
            let result = store.publication(id, hash)?;
            writeln!(
                stdout,
                "authorized={} included={} effective={} current={} confirmed={}",
                result.flags.authorized,
                result.flags.included,
                result.flags.effective,
                result.current,
                result.confirmed
            )?;
        }
        Command::Retention { id, keep } => {
            if let Some(n) = keep {
                let removed = store.set_retention(id, n)?;
                writeln!(stdout, "retention={n} pruned={removed}")?;
            } else {
                writeln!(stdout, "retention={}", store.retention(id)?)?;
            }
        }
        Command::ReceiverKeys { id } => {
            let owner = store.owners().get(&id).ok_or(StoreError::UnknownOwner)?;
            for (ek, usage) in owner.receiver_keys() {
                writeln!(stdout, "{usage:?} {}", Identity::from_bytes(pkh_kem(ek)))?;
            }
        }
        Command::DiscardKey { id, hash } => {
            let owner = store.owners().get(&id).ok_or(StoreError::UnknownOwner)?;
            let ek = owner
                .receiver_keys()
                .find(|(ek, _)| pkh_kem(ek) == hash)
                .map(|(ek, _)| ek.clone())
                .ok_or(StoreError::MissingReceiver)?;
            store.discard_receiver(id, &ek)?;
            writeln!(stdout, "discarded {id} {}", Identity::from_bytes(hash))?;
            owner_alerts(&store, id, &mut io::stderr().lock())?;
        }
        Command::Prune { id } => writeln!(stdout, "pruned={}", store.prune_retired(id)?)?,
        Command::Revoke(Revocations::List { id }) => {
            for hash in store.revocation_hashes(id) {
                writeln!(stdout, "{}", Identity::from_bytes(hash))?;
            }
        }
        Command::Revoke(Revocations::Export { id, hash, output }) => {
            files::output(&output, false, |out| {
                let retained = match hash {
                    Some(hash) => Some(retained_revocation(&store, id, hash)?),
                    None => store.revocation(id),
                };
                let text = if let Some(raw) = retained {
                    Revocation::verify(raw)
                        .map_err(|_| StoreError::Corrupt)?
                        .encode()
                } else {
                    let key = store.signer(id)?;
                    let signer = hardware::resolve(&key, mode, || {
                        "create a certificate that can permanently revoke this identity".into()
                    })?;
                    store.revoke_certificate(&signer)?.encode()
                };
                out.write_all(text.as_bytes())?;
                Ok(())
            })?;
        }
        Command::Revoke(Revocations::Import { input }) => {
            let id = store.import_certificate(&certificate(&input)?)?;
            writeln!(stdout, "revoked locally {id}")?;
        }
        command @ (Command::Sync { .. }
        | Command::Publish { .. }
        | Command::Rotate { .. }
        | Command::Retry { .. }
        | Command::Retire { .. }
        | Command::Revoke(Revocations::Submit { .. })) => {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(online(&mut store, &profile, command, mode, &mut stdout))?;
        }
        command => {
            drop(stdout);
            return messages::execute(&store, command, mode, config.stale_after_seconds);
        }
    }
    Ok(())
}

fn number(value: Option<u64>) -> String {
    value.map_or_else(|| "none".into(), |n| n.to_string())
}

fn contact_status(store: &ClientStore<'_>, id: Identity) -> &'static str {
    match store.resolve_sender(id) {
        Sender::Revoked => return "revoked",
        Sender::Unchecked => return "unchecked",
        Sender::Valid => (),
    }
    let local = store.owners().get(&id);
    if local.is_some_and(Owner::restricted) {
        return "restricted";
    }
    if store
        .coverage(id)
        .and_then(|c| c.entry.as_ref())
        .is_none_or(|e| e.key.is_none())
    {
        return "no-encryption-key";
    }
    if local.is_some_and(|o| !o.receiver_keys().any(|(_, usage)| usage == KeyUse::Current)) {
        return "missing-receiver";
    }
    "ready"
}

fn coverage(record: &Coverage, threshold: u64, out: &mut impl Write) -> Result<()> {
    let freshness = record.freshness;
    let last = freshness
        .observed
        .map_or_else(|| "never".into(), |n| n.to_string());
    write!(
        out,
        " size={} freshness={} last-verified={last} stale={}",
        number(record.size),
        messages::freshness(freshness.status),
        freshness.stale(now(), threshold)
    )?;
    Ok(())
}

fn audited(owner: &Owner) -> Value {
    owner
        .audit
        .entry
        .as_ref()
        .map_or(Value::Absent, |e| e.leaf.value)
}

fn owners(
    store: &ClientStore<'_>,
    details: bool,
    threshold: u64,
    out: &mut impl Write,
) -> Result<()> {
    for (&id, owner) in store.owners() {
        let state = if store.revocation(id).is_some() {
            "revoked"
        } else {
            match audited(owner) {
                Value::Absent => "unregistered",
                Value::Active { ek_hash: None, .. } => "signing-only",
                Value::Active { .. } => "active",
                Value::Revoked { .. } => "revoked",
            }
        };
        let retries = store.retry_hashes(id)?;
        write!(
            out,
            "{id} state={state} pending={} retention={} alerts={} audit-incomplete={} recovery={}",
            !retries.is_empty(),
            store.retention(id)?,
            owner.unresolved.len(),
            owner.pending > 0,
            owner.recovery
        )?;
        coverage(&owner.audit, threshold, out)?;
        if details {
            write!(out, " signer={}", hardware::description(store, id)?)?;
        }
        writeln!(out)?;
        for hash in retries {
            writeln!(out, "retry {id} hash={}", Identity::from_bytes(hash))?;
        }
    }
    Ok(())
}

fn alerts(store: &ClientStore<'_>, out: &mut impl Write) -> Result<()> {
    for &id in store.owners().keys() {
        owner_alerts(store, id, out)?;
    }
    let mut seen = std::collections::BTreeSet::new();
    for &id in store.contacts().values() {
        if !store.owners().contains_key(&id) && store.revocation(id).is_some() && seen.insert(id) {
            writeln!(out, "alert: {id} revoked")?;
        }
    }
    Ok(())
}

fn owner_alerts(store: &ClientStore<'_>, id: Identity, out: &mut impl Write) -> Result<()> {
    let owner = store.owners().get(&id).ok_or(StoreError::UnknownOwner)?;
    let revoked = store.revocation(id).is_some();
    if revoked {
        writeln!(out, "alert: {id} revoked")?;
    } else {
        if owner.recovery {
            writeln!(out, "alert: {id} recovery pending")?;
        }
        if let Value::Active {
            hash,
            ek_hash: Some(ek),
            ..
        } = audited(owner)
            && owner
                .publications
                .get(&hash)
                .is_some_and(|flags| flags.authorized)
            && !owner.receiver_keys().any(|(key, _)| pkh_kem(key) == ek)
        {
            writeln!(
                out,
                "alert: {id} missing receiver key, cannot decrypt new messages to this key"
            )?;
        }
    }
    if owner.pending > 0 {
        writeln!(
            out,
            "alert: {id} audit incomplete at position {}, run sync --owner {id}",
            owner.pending
        )?;
    }
    for &(index, hash) in &owner.unresolved {
        writeln!(
            out,
            "alert: {id} unresolved publication index={index} hash={}",
            Identity::from_bytes(hash)
        )?;
        if !revoked && !owner.publications.get(&hash).is_some_and(|f| f.authorized) {
            writeln!(
                out,
                "warning: suspected signing key compromise. Revoke immediately if this publication is unknown or its original authorization cannot be recovered."
            )?;
        }
    }
    Ok(())
}

fn retained_revocation<'a>(
    store: &'a ClientStore<'_>,
    id: Identity,
    hash: Hash,
) -> Result<&'a [u8]> {
    store
        .revocation_by_hash(id, hash)
        .ok_or_else(|| Error::reject("no retained revocation with this identity and event hash"))
}

fn certificate(path: &Path) -> Result<Revocation<'static>> {
    let mut text = Vec::new();
    files::input(path)?
        .take(Revocation::TEXT_SIZE as u64 + 1)
        .read_to_end(&mut text)?;
    std::str::from_utf8(&text)
        .ok()
        .and_then(|s| decode_revoke(s).ok())
        .ok_or_else(|| Error::reject("invalid revocation certificate"))
}

fn network(profile: &Profile, credential: bool) -> Result<Network> {
    let mut network = Network::new(&profile.deployment(), &profile.roots()?)?;
    if credential && let Some(token) = profile.submission_token()? {
        network = network.with_submission_token(token);
    }
    Ok(network)
}

async fn sync(
    store: &mut ClientStore<'_>,
    profile: &Profile,
    directory: usize,
    selection: Selection,
    out: &mut impl Write,
) -> Result<()> {
    if directory >= profile.config.directories.len() {
        return Err(Error::usage("directory index out of range"));
    }
    match selection {
        Selection::Owner(id) if !store.owners().contains_key(&id) => {
            return Err(StoreError::UnknownOwner.into());
        }
        Selection::Contact(id) if store.contact(id).is_none() => {
            return Err(StoreError::ContactConflict.into());
        }
        _ => (),
    }
    let network = network(profile, false)?;
    let result = store
        .refresh_with_warnings(
            &network,
            directory,
            selection,
            now,
            |warning| match warning {
                RefreshWarning::Lookup(error) => {
                    eprintln!("warning: failed directory lookup ({error})")
                }
                RefreshWarning::Contact(id, status) => eprintln!(
                    "warning: contact {id} freshness={}",
                    messages::freshness(Some(status))
                ),
                RefreshWarning::Owner(id, status) => eprintln!(
                    "warning: owner {id} freshness={}",
                    messages::freshness(Some(status))
                ),
            },
        )
        .await;
    // An earlier bucket, owner audit or immediate protection can have
    // committed even when a later request failed.
    alerts(store, &mut io::stderr().lock())?;
    let report = result.map_err(|error| Error::online(format!("sync incomplete ({error})")))?;
    writeln!(out, "size={}", report.size)?;
    let mut fresh = true;
    for (id, status) in report.contacts {
        writeln!(
            out,
            "contact {id} freshness={}",
            messages::freshness(Some(status))
        )?;
        fresh &= status == Status::Verified;
        if let Some(hash) = store.logged_revocation(id) {
            writeln!(
                out,
                "revoked in log {id} hash={}",
                Identity::from_bytes(hash)
            )?;
        }
    }
    for audit in report.audits {
        let id = audit.id;
        writeln!(
            out,
            "owner {id} freshness={}",
            messages::freshness(Some(audit.status))
        )?;
        fresh &= audit.status == Status::Verified;
        match audited(&store.owners()[&id]) {
            Value::Active { hash, .. } if store.publication(id, hash)?.confirmed => {
                writeln!(out, "confirmed {id} hash={}", Identity::from_bytes(hash))?;
            }
            Value::Revoked { hash, .. } if store.contact(id).is_none() => {
                writeln!(
                    out,
                    "revoked in log {id} hash={}",
                    Identity::from_bytes(hash)
                )?;
            }
            _ => (),
        }
    }
    if !fresh {
        return Err(Error::online("sync incomplete"));
    }
    Ok(())
}

async fn online(
    store: &mut ClientStore<'_>,
    profile: &Profile,
    command: Command,
    mode: Mode,
    out: &mut impl Write,
) -> Result<()> {
    profile.config.warn_if_plaintext();
    match command {
        Command::Sync {
            directory,
            contacts,
            owner,
            contact,
        } => {
            let selection = if let Some(id) = owner {
                Selection::Owner(id)
            } else if let Some(id) = contact {
                Selection::Contact(id)
            } else if contacts {
                Selection::Contacts
            } else {
                Selection::All
            };
            return sync(store, profile, directory, selection, out).await;
        }
        Command::Revoke(Revocations::Submit {
            id,
            hash,
            input,
            without_token,
        }) => {
            let hash = if let Some(hash) = hash {
                retained_revocation(store, id, hash)?;
                hash
            } else {
                let cert = certificate(&input)?;
                if cert.identity() != id {
                    return Err(Error::reject(
                        "revocation certificate is for a different identity",
                    ));
                }
                store.import_certificate(&cert)?;
                leaf_hash(cert.as_bytes())
            };
            eprintln!("revoked locally {id}");
            let network = network(profile, !without_token)?;
            store
                .submit_revocation(&network, id, hash)
                .await
                .map_err(|e| Error::online(e.to_string()))?;
            writeln!(
                out,
                "admitted {id} hash={} (unconfirmed, run sync)",
                Identity::from_bytes(hash)
            )?;
            return Ok(());
        }
        _ => (),
    }
    let network = network(profile, true)?;
    let (id, hash) = match command {
        Command::Publish { id, signing_only } => {
            let choice = if signing_only {
                Publication::SigningOnly
            } else {
                Publication::Rotate
            };
            (id, prepare(store, mode, id, choice, true)?)
        }
        Command::Rotate { id } => (id, prepare(store, mode, id, Publication::Rotate, false)?),
        Command::Retire { id } => (
            id,
            prepare(store, mode, id, Publication::SigningOnly, false)?,
        ),
        Command::Retry { id, hash } => (id, hash),
        _ => unreachable!("offline command"),
    };
    let text = Identity::from_bytes(hash);
    store
        .submit_publish(&network, id, hash)
        .await
        .map_err(|error| {
            if matches!(
                error,
                StoreError::Transport(_) | StoreError::Http(_) | StoreError::InvalidResponse
            ) {
                eprintln!("publication saved locally {id} hash={text}, sync before retrying");
                Error::online(error.to_string())
            } else {
                error.into()
            }
        })?;
    writeln!(out, "admitted {id} hash={text} (unconfirmed, run sync)")?;
    Ok(())
}

fn prepare(
    store: &mut ClientStore<'_>,
    mode: Mode,
    id: Identity,
    choice: Publication,
    initial: bool,
) -> Result<Hash> {
    let owner = store.owners().get(&id).ok_or(StoreError::UnknownOwner)?;
    let previous = audited(owner);
    if store.revocation(id).is_some() || matches!(previous, Value::Revoked { .. }) {
        return Err(StoreError::Revoked.into());
    }
    if owner.restricted() {
        owner_alerts(store, id, &mut io::stderr().lock())?;
        return Err(StoreError::Restricted.into());
    }
    if matches!(previous, Value::Absent) != initial {
        return Err(Error::reject(if initial {
            "identity already registered"
        } else {
            "sync or publish this identity first"
        }));
    }
    let competing = !store.retry_hashes(id)?.is_empty();
    let key = store.signer(id)?;
    let signer = hardware::resolve(&key, mode, || {
        hardware::prompt::publication(previous, choice, competing)
    })?;
    Ok(leaf_hash(&store.prepare_publish(&signer, choice)?))
}
