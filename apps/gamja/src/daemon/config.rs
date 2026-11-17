use model::{DatasetId, Error, Result};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "metadata_cache")]
    pub metadata_cache_bytes: usize,
    #[serde(default = "filesystem_cache")]
    pub filesystem_cache_bytes: usize,
    #[serde(default = "workers")]
    pub max_blocking_workers: usize,
    pub s3: Option<S3>,
    pub nfs: Option<Nfs>,
}
fn metadata_cache() -> usize {
    4 * 1024 * 1024
}
fn filesystem_cache() -> usize {
    2 * 1024 * 1024
}
fn workers() -> usize {
    4
}
fn default_connections() -> usize {
    16
}
fn active() -> usize {
    4
}
fn object_bytes() -> u64 {
    5 * 1024 * 1024 * 1024
}
fn spool_bytes() -> u64 {
    16 * 1024 * 1024 * 1024
}
fn timeout() -> u64 {
    300
}
fn yes() -> bool {
    true
}
fn peers() -> Vec<IpAddr> {
    vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3 {
    pub bind: SocketAddr,
    pub buckets: BTreeMap<String, u64>,
    pub credentials: Vec<Credential>,
    #[serde(default)]
    pub policies: BTreeMap<String, PathBuf>,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "active")]
    pub max_active_requests: usize,
    #[serde(default = "object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "timeout")]
    pub request_timeout_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub access_key: String,
    pub secret_env: String,
    pub buckets: Vec<String>,
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Nfs {
    pub bind: SocketAddr,
    pub dataset: u64,
    #[serde(default = "yes")]
    pub root_squash: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "peers")]
    pub allowed_peers: Vec<IpAddr>,
    pub root_mode: Option<u32>,
    pub root_uid: Option<u32>,
    pub root_gid: Option<u32>,
}

impl Settings {
    pub fn read(path: &Path) -> Result<Self> {
        let mut source = String::new();
        File::open(path)?
            .take(256 * 1024 + 1)
            .read_to_string(&mut source)?;
        if source.len() > 256 * 1024 {
            return Err(Error::InvalidArgument("configuration exceeds 256 KiB"));
        }
        let result: Self = toml::from_str(&source).map_err(|e| Error::Backend(Box::new(e)))?;
        if result.s3.is_none() && result.nfs.is_none()
            || result.metadata_cache_bytes == 0
            || result.filesystem_cache_bytes == 0
            || result.max_blocking_workers == 0
            || result.max_blocking_workers > 32
        {
            return Err(Error::InvalidArgument("invalid daemon configuration"));
        }
        if let (Some(s3), Some(nfs)) = (&result.s3, &result.nfs)
            && s3.buckets.values().any(|dataset| *dataset == nfs.dataset)
        {
            return Err(Error::InvalidArgument(
                "reference mode requires distinct S3/NFS datasets; use native mode for a shared namespace",
            ));
        }
        Ok(result)
    }
}
impl S3 {
    pub fn build(&self, root: &Path) -> Result<s3::Config> {
        let mut result = s3::Config::new(root.join("s3-state"));
        result.buckets = self
            .buckets
            .iter()
            .map(|(name, id)| (name.clone(), DatasetId(*id)))
            .collect();
        for c in &self.credentials {
            let secret = std::env::var(&c.secret_env).map_err(|_| {
                Error::InvalidArgument("S3 credential environment variable is missing or non-UTF8")
            })?;
            result.credentials.push(s3::Credential {
                access_key: c.access_key.clone(),
                secret_key: secret,
                buckets: c.buckets.clone(),
                read: c.read,
                write: c.write,
            });
        }
        for (key, path) in &self.policies {
            let mut policy = String::new();
            File::open(path)?
                .take(64 * 1024 + 1)
                .read_to_string(&mut policy)?;
            if policy.len() > 64 * 1024 {
                return Err(Error::InvalidArgument("IAM policy exceeds 64 KiB"));
            }
            result
                .policies
                .insert(key.clone(), s3::Policy::from_json(&policy)?);
        }
        result.max_connections = self.max_connections;
        result.max_active_requests = self.max_active_requests;
        result.max_object_bytes = self.max_object_bytes;
        result.max_spool_bytes = self.max_spool_bytes;
        result.request_timeout = Duration::from_secs(self.request_timeout_seconds);
        Ok(result)
    }
}
