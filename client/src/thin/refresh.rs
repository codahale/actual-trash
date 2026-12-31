//! Verify and persist a directory pin first. Each bucket of contacts and
//! each requested owner then commits separately against that pin.

use super::{
    AuditReport, ClientStore, Entry, Error, Hash, Identity, Network, Result, Status, audit, bucket,
    net, pin,
};
use actual_trash_keys::directory::{Prefix, verify_group};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
pub enum Selection {
    All,
    Contacts,
    Contact(Identity),
    Owner(Identity),
}

#[derive(Debug)]
pub struct Report {
    pub size: u64,
    pub contacts: BTreeMap<Identity, Status>,
    pub audits: Vec<AuditReport>,
}

impl ClientStore<'_> {
    /// Submit a specific authorized event without re-signing it.
    pub async fn submit_publish(&self, network: &Network, id: Identity, hash: Hash) -> Result<()> {
        let raw = self.retry(id, hash)?;
        network.submit(&self.deployment, &raw).await
    }

    pub async fn submit_revocation(&self, network: &Network, id: Identity) -> Result<()> {
        self.check()?;
        let raw = self.revocation(id).ok_or(Error::InvalidEvent)?;
        network.submit(&self.deployment, raw).await
    }

    /// An unsuccessful attempt may already have committed the pin, some
    /// contacts, audits or immediate restrictions. Switching origins starts
    /// a new attempt and checks the current durable checkpoint again.
    pub async fn refresh(
        &mut self,
        network: &Network,
        directory: usize,
        selection: Selection,
        clock: impl Fn() -> Option<u64>,
    ) -> Result<Report> {
        let session = network.directory(&self.deployment, directory)?;
        match self.attempt(&session, selection, &clock).await {
            Err(Error::Stale) => {
                // Re-derive prefixes, cutoffs and observation times even if a
                // concurrent refresh only renewed the very same checkpoint.
                *self = Self::open(self.storage.root(), self.deployment.clone())?;
                self.attempt(&session, selection, &clock).await
            }
            result => result,
        }
    }

    async fn attempt(
        &mut self,
        session: &actual_trash_https::Session<'_>,
        selection: Selection,
        clock: &dyn Fn() -> Option<u64>,
    ) -> Result<Report> {
        let body = pin::pin(self, session).await?;
        let sample = clock();
        let bytes = self.profile.pin.certificate.clone().ok_or(Error::PinLost)?;
        let certificate = self.deployment.pins()?.verify(&bytes)?;
        let depth = body.population().depth();
        let group_depth = depth.saturating_sub(5);
        let mut groups: BTreeMap<Prefix, BTreeSet<Prefix>> = BTreeMap::new();
        let mut selected = BTreeSet::new();
        let mut add = |id| {
            groups
                .entry(Prefix::new(id, group_depth)?)
                .or_default()
                .insert(Prefix::new(id, depth)?);
            Ok::<(), Error>(())
        };
        match selection {
            Selection::Contact(id) => {
                self.contact(id).ok_or(Error::ContactConflict)?;
                add(id)?;
            }
            Selection::Owner(id) => {
                self.owners().get(&id).ok_or(Error::UnknownOwner)?;
                add(id)?;
                selected.insert(id);
            }
            Selection::All | Selection::Contacts => {
                for &id in self.profile.contacts.keys() {
                    add(id)?;
                }
                if matches!(selection, Selection::All) {
                    for &id in self.profile.owners.keys() {
                        add(id)?;
                        selected.insert(id);
                    }
                }
            }
        }
        let mut report = Report {
            size: body.tree_size(),
            contacts: BTreeMap::new(),
            audits: vec![],
        };
        let digest = Identity::from_bytes(body.directory_root().digest);
        for (group, paths) in groups {
            let url = format!("/proof/{digest}/{}", bucket::prefix(group));
            let q = 1usize << (depth - group_depth);
            let g = usize::from(group_depth);
            let limit = q * (72 + 16) + g.div_ceil(8) + 72 * g;
            let data = net::get(session, &url, limit).await?;
            let buckets = verify_group(
                body.tree_size(),
                body.directory_root(),
                body.population(),
                group,
                &data,
            )?;
            for bucket in buckets {
                let path = bucket.prefix();
                if !paths.contains(&path) {
                    continue;
                }
                let entries = bucket::lookup(self, session, bucket).await?;
                if self.profile.contacts.keys().any(|&id| path.contains(id)) {
                    self.update(|p| {
                        if p.pin.certificate.as_ref() != Some(&bytes) {
                            return Err(Error::Stale);
                        }
                        let now = clock();
                        for (&id, contact) in
                            p.contacts.iter_mut().filter(|(id, _)| path.contains(**id))
                        {
                            if let Some(entry) = entries.get(&id) {
                                contact.entry = Some(entry.clone());
                            }
                            if contact.entry.is_none() {
                                return Err(Error::InvalidProof);
                            }
                            contact.size = Some(body.tree_size());
                            let status = contact.freshness.commit(&certificate, sample, now);
                            report.contacts.insert(id, status);
                        }
                        Ok(())
                    })?;
                }
                for &id in selected.iter().filter(|id| path.contains(**id)) {
                    let target = entries
                        .get(&id)
                        .cloned()
                        .or_else(|| self.owners()[&id].audit.entry.clone())
                        .unwrap_or_else(|| Entry::empty(id));
                    let result = audit::audit(self, session, id, target, clock, sample).await?;
                    report.audits.push(result);
                }
            }
        }
        Ok(report)
    }
}
