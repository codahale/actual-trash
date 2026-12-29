use crate::{Error, Result};
use actual_trash_client::{store::Deployment, sync::Endpoint};
use actual_trash_keys::VerifyingKey87;
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Peer {
    url: String,
    key: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub database: PathBuf,
    pub ca: PathBuf,
    submission_token: Option<PathBuf>,
    log: Peer,
    #[serde(default)]
    witnesses: Vec<Peer>,
    threshold: usize,
    #[serde(default)]
    faults: usize,
    pub stale_after_seconds: u64,
    pub budget_bytes: Option<u64>,
}

impl Config {
    // This pass does no filesystem or network I/O.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)
            .map_err(|e| Error::usage(format!("invalid profile: {}", e.message())))?;
        for peer in std::iter::once(&config.log).chain(&config.witnesses) {
            peer.url
                .parse::<Endpoint>()
                .map_err(|_| Error::usage("invalid HTTPS base URL"))?;
            if peer.key.as_os_str().is_empty() {
                return Err(Error::usage("empty verifying key path"));
            }
        }
        if config.database.as_os_str().is_empty()
            || config.ca.as_os_str().is_empty()
            || config
                .submission_token
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(Error::usage("empty database, CA or submission token path"));
        }
        Ok(config)
    }
}

pub(crate) struct Profile {
    pub config: Config,
    log: VerifyingKey87,
    witnesses: Vec<VerifyingKey87>,
}

impl Profile {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .map_err(|e| Error::local(format!("cannot read profile {}: {e}", path.display())))?;
        let mut config = Config::parse(&text)?;
        let dir = path.parent().unwrap_or(Path::new("."));
        config.database = dir.join(&config.database);
        config.ca = dir.join(&config.ca);
        config.submission_token = config.submission_token.map(|p| dir.join(p));
        let key = |peer: &Peer| -> Result<VerifyingKey87> {
            let path = dir.join(&peer.key);
            let bytes = fs::read(&path)
                .map_err(|e| Error::local(format!("cannot read {}: {e}", path.display())))?;
            let raw = bytes.as_slice().try_into().map_err(|_| {
                Error::usage(format!(
                    "expected a 2592-byte verifying key in {}",
                    path.display()
                ))
            })?;
            Ok(VerifyingKey87::from_bytes(raw))
        };
        Ok(Self {
            log: key(&config.log)?,
            witnesses: config.witnesses.iter().map(key).collect::<Result<_>>()?,
            config,
        })
    }

    pub fn deployment(&self) -> Deployment<'_> {
        Deployment {
            log: (&self.log, &self.config.log.url),
            witnesses: self
                .witnesses
                .iter()
                .zip(&self.config.witnesses)
                .map(|(key, peer)| (key, peer.url.as_str()))
                .collect(),
            threshold: self.config.threshold,
            faults: self.config.faults,
        }
    }

    pub fn roots(&self) -> Result<Vec<u8>> {
        fs::read(&self.config.ca).map_err(|e| Error::local(format!("cannot read TLS roots: {e}")))
    }

    pub fn submission_token(&self) -> Result<Option<actual_trash_https::SubmissionToken>> {
        self.config
            .submission_token
            .as_ref()
            .map(|path| {
                let file = fs::File::open(path).map_err(|e| {
                    Error::local(format!("cannot open submission token file ({e})"))
                })?;
                Ok(actual_trash_https::SubmissionToken::read(file)?)
            })
            .transpose()
    }
}
