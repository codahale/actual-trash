use crate::{Error, Result};
use actual_trash_client::thin::Deployment;
use actual_trash_https::Endpoint;
use actual_trash_keys::VerifyingKey87;
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Log {
    url: String,
    key: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub store: PathBuf,
    pub ca: Option<PathBuf>,
    submission_token: Option<PathBuf>,
    log: Log,
    pub directories: Vec<String>,
    witnesses: Vec<PathBuf>,
    threshold: usize,
    #[serde(default)]
    faults: usize,
    pub stale_after_seconds: u64,
}

impl Config {
    pub fn warn_if_plaintext(&self) {
        if self.log.url.starts_with("http://")
            || self
                .directories
                .iter()
                .any(|url| url.starts_with("http://"))
        {
            eprintln!("warning: development HTTP exposes requests and credentials");
        }
    }

    // This pass does no filesystem or network I/O.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)
            .map_err(|e| Error::usage(format!("invalid profile: {}", e.message())))?;
        if config.directories.is_empty() {
            return Err(Error::usage("configure at least one directory"));
        }
        if config.threshold == 0
            || config.threshold > config.witnesses.len()
            || config.witnesses.len() > actual_trash_keys::certificate::MAX_WITNESSES
        {
            return Err(Error::usage("invalid witness count or threshold"));
        }
        for url in std::iter::once(&config.log.url).chain(&config.directories) {
            let endpoint = url
                .parse::<Endpoint>()
                .map_err(|_| Error::usage("invalid HTTP or HTTPS base URL"))?;
            if endpoint.is_https() && config.ca.is_none() {
                return Err(Error::usage("HTTPS requires a CA file"));
            }
        }
        if config.log.key.is_empty() || config.witnesses.iter().any(|p| p.is_empty()) {
            return Err(Error::usage("empty verifying key path"));
        }
        if config.store.is_empty()
            || config.ca.as_deref().is_some_and(Path::is_empty)
            || config
                .submission_token
                .as_deref()
                .is_some_and(Path::is_empty)
        {
            return Err(Error::usage("empty store, CA or submission token path"));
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
        config.store = dir.join(&config.store);
        config.ca = config.ca.map(|p| dir.join(p));
        config.submission_token = config.submission_token.map(|p| dir.join(p));
        let key = |path: &PathBuf| -> Result<VerifyingKey87> {
            let path = dir.join(path);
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
            log: key(&config.log.key)?,
            witnesses: config.witnesses.iter().map(key).collect::<Result<_>>()?,
            config,
        })
    }

    pub fn deployment(&self) -> Deployment<'_> {
        Deployment {
            log: (&self.log, &self.config.log.url),
            directories: self.config.directories.iter().map(String::as_str).collect(),
            witnesses: self.witnesses.iter().collect(),
            threshold: self.config.threshold,
            faults: self.config.faults,
        }
    }

    pub fn roots(&self) -> Result<Vec<u8>> {
        let Some(ca) = &self.config.ca else {
            return Ok(Vec::new());
        };
        fs::read(ca).map_err(|e| Error::local(format!("cannot read TLS roots: {e}")))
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
