//! S3 gateway configuration, validation, and multipart workspace initialization.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use contracts::{
    ObjectService, StateStore,
    serde_defaults::default_true,
    validation::{MAX_IDENTIFIER_BYTES, validate_max_len, validate_non_empty_len},
};
use model::{DatasetId, Error, Result};

use super::staging::Quota;

/// Shared owner charge retained until the final stream frame is dropped.
pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;
pub type PutMemoryReserve = dyn Fn(usize) -> Result<Box<dyn std::any::Any + Send>> + Send + Sync;

/// A grant is explicitly scoped to named configured buckets. Empty grants allow nothing.
#[derive(Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub access_key: String,
    pub secret_key: String,
    pub buckets: Vec<String>,
    #[serde(default = "default_true")]
    pub read: bool,
    #[serde(default = "default_true")]
    pub write: bool,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("access_key", &self.access_key)
            .field("secret_key", &contracts::REDACTED)
            .field("buckets", &self.buckets)
            .field("read", &self.read)
            .field("write", &self.write)
            .finish()
    }
}

#[derive(Clone)]
pub struct PersistentState {
    pub records: Arc<dyn StateStore>,
    pub parts: Arc<dyn ObjectService>,
}

#[derive(Clone, Default)]
pub struct S3SecurityConfig {
    pub buckets: BTreeMap<String, DatasetId>,
    pub bucket_directory: Option<Arc<dyn contracts::containers::Directory>>,
    pub credentials: Vec<Credential>,
    pub credential_provider: Option<Arc<dyn crate::CredentialProvider>>,
    pub policies: BTreeMap<String, crate::Policy>,
}

#[derive(Clone)]
pub struct S3MultipartConfig {
    /// Gateway lock directory and bounded spill fallback for unreserved or large request bodies.
    pub multipart_dir: PathBuf,
    pub persistent_state: PersistentState,
    pub max_multipart_uploads: usize,
    pub multipart_ttl: Duration,
}

impl S3MultipartConfig {
    pub fn new(multipart_dir: PathBuf, persistent_state: PersistentState) -> Self {
        Self {
            multipart_dir,
            persistent_state,
            max_multipart_uploads: 1024,
            multipart_ttl: Duration::from_secs(86400),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct S3LimitsConfig {
    pub max_connections: usize,
    pub max_active_requests: usize,
    /// Bounded blocking publication/metadata work; standalone runtime capacity is caller-owned.
    pub storage_workers: usize,
    /// Bounded streaming GET worker pool.
    pub read_workers: usize,
    /// Reusable payload buffers including queued and in-flight frames.
    pub stream_buffer_bytes: usize,
    pub stream_buffer_count: usize,
    pub max_object_bytes: u64,
    /// Aggregate byte cap across in-flight staged request bodies and durable multipart uploads.
    pub max_spool_bytes: u64,
    pub request_timeout: Duration,
}

impl Default for S3LimitsConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_active_requests: 4,
            storage_workers: 2,
            read_workers: 2,
            stream_buffer_bytes: 64 * 1024,
            stream_buffer_count: 2,
            max_object_bytes: 5 * 1024 * 1024 * 1024,
            max_spool_bytes: 16 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Clone, Default)]
pub struct S3AdmissionConfig {
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Preserve the native reservation's identity when publishing a verified buffered PUT.
    pub put_memory_reserve: Option<Arc<PutMemoryReserve>>,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    /// Reserve bytes on ingress and acquire a node request slot for storage work.
    pub staged_credits: bool,
}

#[derive(Clone)]
pub struct Config {
    pub security: S3SecurityConfig,
    pub multipart: S3MultipartConfig,
    pub limits: S3LimitsConfig,
    pub admission: S3AdmissionConfig,
}

impl Config {
    pub fn new(multipart_dir: PathBuf, persistent_state: PersistentState) -> Self {
        Self {
            security: S3SecurityConfig::default(),
            multipart: S3MultipartConfig::new(multipart_dir, persistent_state),
            limits: S3LimitsConfig::default(),
            admission: S3AdmissionConfig::default(),
        }
    }
}

pub(super) fn validate(config: &Config, internal: bool) -> Result<()> {
    validate_limits(config, internal)?;
    let access_keys = validate_buckets_and_credentials(config)?;
    validate_policies(config, &access_keys)
}

fn validate_limits(config: &Config, internal: bool) -> Result<()> {
    let sec = &config.security;
    let lim = &config.limits;
    let mp = &config.multipart;
    if (!internal && sec.buckets.is_empty() && sec.bucket_directory.is_none())
        || sec.buckets.len() > 128
        || !internal && sec.credentials.is_empty() && sec.credential_provider.is_none()
        || sec.credentials.len() > 128
        || lim.max_connections == 0
        || lim.max_active_requests == 0
        || lim.storage_workers == 0
        || lim.storage_workers > 64
        || lim.read_workers == 0
        || lim.read_workers > 64
        || !(4096..=256 * 1024).contains(&lim.stream_buffer_bytes)
        || !(1..=8).contains(&lim.stream_buffer_count)
        || lim.max_object_bytes == 0
        || lim.max_object_bytes > i64::MAX as u64
        || lim.max_spool_bytes < lim.max_object_bytes
        || mp.max_multipart_uploads == 0
        || lim.request_timeout.is_zero()
        || mp.multipart_ttl.is_zero()
    {
        return Err(Error::InvalidArgument(
            "invalid S3 limits, bucket map, or credential configuration".into(),
        ));
    }
    Ok(())
}

fn validate_buckets_and_credentials(config: &Config) -> Result<BTreeSet<String>> {
    for bucket in config.security.buckets.keys() {
        if !s3s::path::check_bucket_name(bucket) {
            return Err(Error::InvalidArgument("invalid S3 bucket name".into()));
        }
    }
    let mut access_keys = BTreeSet::new();
    for credential in &config.security.credentials {
        validate_non_empty_len(
            &credential.access_key,
            MAX_IDENTIFIER_BYTES,
            "invalid S3 credential grant",
        )?;
        validate_non_empty_len(&credential.secret_key, 1024, "invalid S3 credential grant")?;
        if !access_keys.insert(credential.access_key.clone())
            || credential.buckets.len() > 128
            || credential
                .buckets
                .iter()
                .any(|bucket| !config.security.buckets.contains_key(bucket))
        {
            return Err(Error::InvalidArgument("invalid S3 credential grant".into()));
        }
    }
    Ok(access_keys)
}

fn validate_policies(config: &Config, access_keys: &BTreeSet<String>) -> Result<()> {
    if config.security.policies.len() > 128 {
        return Err(Error::InvalidArgument(
            "S3 policy refers to unknown credential".into(),
        ));
    }
    for key in config.security.policies.keys() {
        validate_max_len(
            key,
            MAX_IDENTIFIER_BYTES,
            "S3 policy refers to unknown credential",
        )?;
        if config.security.credential_provider.is_none() && !access_keys.contains(key) {
            return Err(Error::InvalidArgument(
                "S3 policy refers to unknown credential".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn prepare_workspace(config: &Config) -> Result<(std::fs::File, Arc<Quota>)> {
    let mp = &config.multipart;
    std::fs::create_dir_all(mp.multipart_dir.join("temporary"))?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(mp.multipart_dir.join(".gateway.lock"))?;
    lock.try_lock()
        .map_err(|_| Error::Conflict("S3 workspace is already in use".into()))?;
    if mp.multipart_dir.join("uploads").exists()
        && std::fs::read_dir(mp.multipart_dir.join("uploads"))?
            .next()
            .is_some()
    {
        return Err(Error::Conflict(
            "reference multipart uploads require explicit migration before native mode"
                .to_owned()
                .into(),
        ));
    }
    // The workspace belongs to this gateway. Incomplete transient spill files are never objects.
    for entry in std::fs::read_dir(mp.multipart_dir.join("temporary"))? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
        }
    }
    let used = crate::multipart::initialize(&mp.persistent_state)?;
    let quota = Arc::new(Quota::with_used(used, config.limits.max_spool_bytes)?);
    Ok((lock, quota))
}
