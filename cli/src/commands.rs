use crate::{
    Error, Result,
    args::{Attachment, Cli, Command, Contacts, Identities, PublicationTarget, Revocations},
    config::Profile,
    files, hardware, messages, now,
};
use actual_trash_client::{
    Mode,
    store::{ClientStore, Publication},
    sync::Admission,
};
use actual_trash_identity::pkh_kem;
use actual_trash_keys::{
    Identity, Revocation, State,
    client::{Contact, Freshness, Reason},
    decode_revoke,
};
use std::{
    io::{self, Read, Write},
    path::Path,
};

pub(crate) fn execute(args: Cli) -> Result<()> {
    let profile = Profile::load(&args.config)?;
    let config = &profile.config;
    let mut stdout = io::stdout().lock();
    if let Command::CheckPolicy {
        shared_faults,
        profiles,
    } = args.command
    {
        let mut all = vec![profile];
        for path in profiles {
            all.push(Profile::load(&path)?);
        }
        return check_policies(&all, shared_faults, &mut stdout);
    }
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
    let open = || ClientStore::open(&config.store, profile.deployment());
    match args.command {
        Command::Init => unreachable!(),
        Command::Status => {
            let store = open()?;
            let state = store.client()?.snapshot();
            let last = state
                .last_verified_sync_time
                .map_or_else(|| "never".to_string(), |t| t.to_string());
            writeln!(
                stdout,
                "size={} freshness={} last-verified={last} stale={}",
                state.frontier.size(),
                messages::freshness(state.freshness),
                state.is_stale(now(), config.stale_after_seconds)
            )?;
            owners(&store, false, &mut stdout)?;
            alerts(&store, &mut io::stderr().lock())?;
        }
        Command::Identity(op) => {
            let mut store = open()?;
            match op {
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
                }
                Identities::Import { input } => {
                    let seed = files::seed(&input)?;
                    writeln!(stdout, "{}", store.import_identity(&seed)?)?;
                }
                Identities::List => owners(&store, true, &mut stdout)?,
                Identities::ExportAuthorizations { id, output } => {
                    let bytes = store
                        .client()?
                        .export_authorizations(id)
                        .map_err(|e| Error::reject(e.to_string()))?;
                    files::output(&output, false, |out| Ok(out.write_all(&bytes)?))?;
                }
                Identities::ImportAuthorizations { id, input } => {
                    let bytes = std::fs::read(input)?;
                    let added = store.import_authorizations(id, &bytes)?;
                    writeln!(stdout, "added={added}")?;
                }
            }
        }
        Command::Contact(op) => match op {
            Contacts::Add { name, id } => open()?.pin_contact(&name, id)?,
            Contacts::Remove { name, id } => open()?.remove_contact(&name, id)?,
            Contacts::List => {
                return ClientStore::with_local(&config.store, profile.deployment(), |local| {
                    for (name, id) in local.contacts() {
                        let status = match local.client().contact(*id) {
                            Contact::Ready(_) => "ready",
                            Contact::NoEncryptionKey => "no-encryption-key",
                            Contact::Unchecked => "unchecked",
                            Contact::Revoked => "revoked",
                        };
                        writeln!(stdout, "{name}\t{id}\t{status}")?;
                    }
                    Ok(())
                })?;
            }
        },
        Command::Alerts => alerts(&open()?, &mut stdout)?,
        Command::Review { id, index } => {
            let leaf = open()?
                .review(id, index)?
                .ok_or_else(|| Error::reject("no matching alert"))?;
            writeln!(stdout, "reviewed {id} index={index} leaf={}", hex(&leaf))?;
        }
        Command::Retention { id, keep } => {
            let mut store = open()?;
            if let Some(n) = keep {
                let removed = store.set_retention(id, n)?;
                writeln!(stdout, "retention={n} pruned={removed}")?;
            } else {
                writeln!(stdout, "retention={}", store.retention(id)?)?;
            }
        }
        Command::ReceiverKeys { id } => {
            let store = open()?;
            let local = store.local()?;
            let own = local
                .client()
                .snapshot()
                .own
                .get(&id)
                .ok_or_else(|| Error::reject("unknown local identity"))?;
            for (_, ek) in local.receiver_keys().filter(|(owner, _)| *owner == id) {
                writeln!(stdout, "{:?} {}", own.key_use(ek), hex(&pkh_kem(ek)))?;
            }
        }
        Command::DiscardKey { id, hash } => {
            let mut store = open()?;
            let ek = store
                .local()?
                .receiver_keys()
                .find(|(owner, ek)| *owner == id && pkh_kem(ek) == hash)
                .map(|(_, ek)| ek.clone())
                .ok_or_else(|| Error::reject("no matching local decryption key"))?;
            store.discard_receiver(id, &ek)?;
            writeln!(stdout, "discarded {id} {}", hex(&hash))?;
        }
        Command::Prune { id } => writeln!(stdout, "pruned={}", open()?.prune_retired(id)?)?,
        Command::Revoke(Revocations::Export { id, output }) => {
            let store = open()?;
            files::output(&output, false, |out| {
                let key = store.signer(id)?;
                let signer = hardware::resolve(&key, mode, || {
                    "create a certificate that can permanently revoke this identity".into()
                })?;
                let text = store.revoke_certificate(&signer)?.encode();
                out.write_all(text.as_bytes())?;
                Ok(())
            })?;
        }
        Command::Revoke(Revocations::Import { input }) => {
            let id = open()?.import_certificate(&certificate(&input)?)?;
            writeln!(stdout, "revoked locally {id}")?;
        }
        command @ (Command::Sync { .. }
        | Command::Publish { .. }
        | Command::Rotate(_)
        | Command::Retry { .. }
        | Command::Retire(_)
        | Command::Revoke(Revocations::Submit { .. })) => {
            let mut store = open()?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(online(&mut store, &profile, command, mode, &mut stdout))?;
        }
        command => {
            drop(stdout);
            return ClientStore::with_local(&config.store, profile.deployment(), |local| {
                messages::execute(local, command, mode, config.stale_after_seconds)
            })?;
        }
    }
    Ok(())
}

fn check_policies(profiles: &[Profile], bound: usize, out: &mut impl Write) -> Result<()> {
    let log = profiles[0].deployment().log.0;
    let mut policies = Vec::new();
    for profile in profiles {
        let deployment = profile.deployment();
        if deployment.log.0.as_bytes() != log.as_bytes() {
            return Err(Error::usage("profiles pin different log keys"));
        }
        policies.push(deployment.policy()?);
    }
    let mut accepted = true;
    for (b, right) in policies.iter().enumerate() {
        for (a, left) in policies[..b].iter().enumerate() {
            let overlap = left.overlap(right);
            let ok = overlap.tolerates(bound);
            writeln!(
                out,
                "pair={a},{b} quorums={} responses_a_quorum_b={} responses_b_quorum_a={} shared_faults={bound} compatible={ok}",
                overlap.quorums, overlap.responses_a_quorum_b, overlap.responses_b_quorum_a
            )?;
            accepted &= ok;
        }
    }
    if !accepted {
        return Err(Error::reject("insufficient witness overlap"));
    }
    Ok(())
}

fn owners(store: &ClientStore<'_>, details: bool, out: &mut impl Write) -> Result<()> {
    let client = store.client()?;
    for (id, own) in &client.snapshot().own {
        let state = if client.is_revoked(*id) {
            "revoked"
        } else {
            match client.snapshot().identities.get(id) {
                None => "unregistered",
                Some(State::Active { ek: None, .. }) => "signing-only",
                Some(State::Active { .. }) => "active",
                Some(State::Revoked) => "revoked",
            }
        };
        write!(
            out,
            "{id} state={state} pending={} retention={} alerts={}",
            own.pending.is_some(),
            store.retention(*id)?,
            own.unreviewed.len()
        )?;
        if details {
            write!(out, " signer={}", hardware::description(store, *id)?)?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn hex(hash: &[u8; 64]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(128);
    for byte in hash {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn alerts(store: &ClientStore<'_>, out: &mut impl Write) -> Result<()> {
    let client = store.client()?;
    for (id, own) in &client.snapshot().own {
        if client.is_revoked(*id) {
            writeln!(out, "alert: {id} revoked")?;
        } else if !client.own_state_matches(*id) && own.unreviewed.is_empty() {
            writeln!(out, "alert: {id} local key mismatch")?;
        }
        for (index, leaf) in &own.unreviewed {
            writeln!(out, "alert: {id} index={index} leaf={}", hex(leaf))?;
        }
    }
    Ok(())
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

fn witness_warnings(
    warnings: impl IntoIterator<Item = (Identity, actual_trash_keys::client::WitnessWarning)>,
) {
    for (id, warning) in warnings {
        eprintln!("warning: witness {id} {warning:?}");
    }
}

async fn online(
    store: &mut ClientStore<'_>,
    profile: &Profile,
    command: Command,
    mode: Mode,
    out: &mut impl Write,
) -> Result<()> {
    profile.config.warn_if_plaintext();
    let ca = profile.roots()?;
    let token = match command {
        Command::Sync { .. }
        | Command::Revoke(Revocations::Submit {
            without_token: true,
            ..
        }) => None,
        _ => profile.submission_token()?,
    };
    let id = match command {
        Command::Sync { budget } => {
            let mut remaining = budget.or(profile.config.budget_bytes).unwrap_or(u64::MAX);
            let sync = store
                .freshen(&ca, &mut remaining, now)
                .await
                .map_err(|failure| {
                    witness_warnings(failure.warnings);
                    failure.error
                })?;
            witness_warnings(sync.report.warnings);
            let state = store.client()?.snapshot();
            writeln!(
                out,
                "size={} freshness={}",
                state.frontier.size(),
                messages::freshness(Some(sync.freshness))
            )?;
            for id in sync.report.confirmed {
                writeln!(out, "confirmed {id}")?;
            }
            for index in sync.report.invalid_entries {
                eprintln!("warning: invalid log entry {index}");
            }
            alerts(store, &mut io::stderr().lock())?;
            match sync.freshness {
                Freshness::Verified => {}
                Freshness::NotFresh(Reason::NoWitnesses) => {
                    eprintln!("warning: witnessing is disabled")
                }
                Freshness::NotFresh(_) => return Err(Error::online("sync incomplete")),
            }
            return Ok(());
        }
        Command::Revoke(Revocations::Submit { input, .. }) => {
            let certificate = certificate(&input)?;
            let mut network = store.network(&ca)?;
            if let Some(token) = token {
                network = network.with_submission_token(token);
            }
            let result = network
                .submit_revoke(&certificate)
                .await
                .map_err(|e| Error::online(e.to_string()))?;
            return receipt(out, certificate.identity(), result);
        }
        Command::Publish {
            target,
            signing_only,
        } => {
            let choice = if signing_only {
                Publication::SigningOnly
            } else {
                Publication::Rotate
            };
            prepare(store, mode, target, choice, true)?
        }
        Command::Rotate(target) => prepare(store, mode, target, Publication::Rotate, false)?,
        Command::Retire(target) => prepare(store, mode, target, Publication::SigningOnly, false)?,
        Command::Retry { id } => id,
        _ => unreachable!("offline command"),
    };
    let result = store
        .submit_pending(&ca, id, token)
        .await
        .inspect_err(|error| {
            if matches!(error, actual_trash_client::store::Error::Sync(_)) {
                eprintln!("publication saved locally, sync before retrying");
            }
        })?;
    receipt(out, id, result)
}

fn prepare(
    store: &mut ClientStore<'_>,
    mode: Mode,
    target: PublicationTarget,
    choice: Publication,
    initial: bool,
) -> Result<Identity> {
    let id = target.id;
    let pending = store.pending_publish(id)?.is_some();
    if pending && !target.replace_pending {
        return Err(Error::reject(
            "publication already pending, sync or retry before using --replace-pending",
        ));
    }
    let previous = store.client()?.snapshot().identities.get(&id);
    if previous.is_some() == initial {
        return Err(Error::reject(if initial {
            "identity already registered"
        } else {
            "sync or publish this identity first"
        }));
    }
    let key = store.signer(id)?;
    let signer = hardware::resolve(&key, mode, || {
        hardware::prompt::publication(previous, choice, pending)
    })?;
    store.prepare_publish(&signer, choice)?;
    Ok(id)
}

fn receipt(out: &mut impl Write, id: Identity, result: Admission) -> Result<()> {
    let state = match result {
        Admission::Admitted => "admitted",
        Admission::Queued => "queued",
    };
    writeln!(out, "{state} {id} (unconfirmed, run sync)")?;
    Ok(())
}
