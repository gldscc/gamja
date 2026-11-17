//! Opt-in OCI endpoint and independent OIDC repository grants; no local user directory.
use super::{
    Settings, active, connections, object_bytes, spool_bytes, stream_bytes, stream_count, timeout,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    time::Duration,
};
fn workers() -> usize {
    2
}
fn manifest_bytes() -> usize {
    4 * 1024 * 1024
}
fn manifest_memory() -> usize {
    32 * 1024 * 1024
}
fn patch_bytes() -> u64 {
    64 * 1024 * 1024
}
fn uploads() -> usize {
    1024
}
fn ttl() -> u64 {
    86400
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub bind: SocketAddr,
    #[serde(default)]
    pub public_origin: String,
    pub work_directory: PathBuf,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default)]
    pub roles: Vec<RegistryRole>,
    #[serde(default = "connections")]
    pub max_connections: usize,
    #[serde(default = "active")]
    pub max_active_requests: usize,
    #[serde(default = "workers")]
    pub storage_workers: usize,
    #[serde(default = "stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "timeout")]
    pub request_timeout_seconds: u64,
    #[serde(default = "object_bytes")]
    pub max_blob_bytes: u64,
    #[serde(default = "manifest_bytes")]
    pub max_manifest_bytes: usize,
    #[serde(default = "manifest_memory")]
    pub manifest_memory_bytes: usize,
    #[serde(default = "patch_bytes")]
    pub max_patch_bytes: u64,
    #[serde(default = "uploads")]
    pub max_uploads: usize,
    #[serde(default = "spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "ttl")]
    pub upload_ttl_seconds: u64,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryRole {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub subjects_any: Vec<String>,
    #[serde(default)]
    pub groups_any: Vec<String>,
    #[serde(default)]
    pub roles_any: Vec<String>,
    #[serde(default)]
    pub allow_any_authenticated: bool,
    #[serde(default)]
    pub catalog: bool,
    #[serde(default)]
    pub repositories: Vec<RepositoryGrant>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryGrant {
    pub repository: String,
    #[serde(default)]
    pub pull: bool,
    #[serde(default)]
    pub push: bool,
    #[serde(default)]
    pub delete: bool,
}
impl Registry {
    pub fn origin(&self) -> Result<url::Url> {
        let origin = url::Url::parse(&self.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid registry public origin"))?;
        if origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
            || !matches!(origin.scheme(), "https" | "http")
        {
            return Err(Error::InvalidArgument(
                "registry origin must be an HTTP(S) origin without path or credentials",
            ));
        }
        let insecure = self.allow_insecure_loopback
            && self.bind.ip().is_loopback()
            && origin.host_str().is_some_and(|host| {
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
        if origin.scheme() != "https" && !insecure {
            return Err(Error::InvalidArgument(
                "registry requires HTTPS; HTTP is restricted to explicit loopback fixtures",
            ));
        }
        Ok(origin)
    }
    pub fn validate(&self, settings: &Settings) -> Result<()> {
        self.origin()?;
        if let Some(s3) = &settings.s3 {
            let registry = normalized_directory(&self.work_directory);
            let s3 = normalized_directory(&s3.work_directory);
            if registry.starts_with(&s3) || s3.starts_with(&registry) {
                return Err(Error::InvalidArgument(
                    "registry and S3 work directories must be separate non-overlapping paths",
                ));
            }
        }
        if settings.auth.oidc.is_none() {
            return Err(Error::InvalidArgument(
                "registry requires external OIDC configuration",
            ));
        }
        if self.max_connections == 0
            || self.max_connections > 64
            || self.max_active_requests == 0
            || self.max_active_requests > 16
            || self.storage_workers == 0
            || self.storage_workers > settings.max_blocking_workers
            || !(4096..=256 * 1024).contains(&self.stream_buffer_bytes)
            || !(1..=8).contains(&self.stream_buffer_count)
            || self.request_timeout_seconds == 0
            || self.request_timeout_seconds.saturating_add(2) > settings.drain_timeout_seconds
            || self.max_blob_bytes == 0
            || self.max_blob_bytes > 1024u64.pow(4)
            || self.max_manifest_bytes < 4 * 1024 * 1024
            || self.max_manifest_bytes > 16 * 1024 * 1024
            || self.manifest_memory_bytes < self.max_manifest_bytes * 4
            || self.manifest_memory_bytes > 256 * 1024 * 1024
            || self.max_patch_bytes == 0
            || self.max_patch_bytes > self.max_blob_bytes
            || self.max_spool_bytes < self.max_blob_bytes.max(self.max_manifest_bytes as u64)
            || self.max_spool_bytes > 1024u64.pow(4)
            || self.max_uploads == 0
            || self.max_uploads > 8192
            || self.upload_ttl_seconds == 0
            || self.upload_ttl_seconds > 7 * 86400
            || self.roles.len() > 64
            || self.trusted_proxy_ips.len() > 256
            || self.trusted_proxy_cidrs.len() > 64
        {
            return Err(Error::InvalidArgument("invalid registry resource limits"));
        }
        if !self.bind.ip().is_loopback()
            && self.trusted_proxy_ips.is_empty()
            && self.trusted_proxy_cidrs.is_empty()
        {
            return Err(Error::InvalidArgument(
                "registry public listener requires explicit TLS proxy networks",
            ));
        }
        for cidr in &self.trusted_proxy_cidrs {
            cidr.parse::<ipnet::IpNet>()
                .map_err(|_| Error::InvalidArgument("invalid registry trusted proxy CIDR"))?;
        }
        let mut names = BTreeSet::new();
        for role in &self.roles {
            if role.name.is_empty()
                || role.name.len() > 128
                || !role
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                || !names.insert(&role.name)
                || role.repositories.len() > 64
            {
                return Err(Error::InvalidArgument(
                    "invalid or duplicate registry role alias",
                ));
            }
            for selectors in [&role.subjects_any, &role.groups_any, &role.roles_any] {
                if selectors.len() > 64
                    || selectors
                        .iter()
                        .any(|s| s.is_empty() || s.len() > 256 || s.chars().any(char::is_control))
                {
                    return Err(Error::InvalidArgument("invalid registry identity selector"));
                }
            }
            for grant in &role.repositories {
                if grant.repository.is_empty()
                    || grant.repository.len() > 255
                    || !grant.repository.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"/_.-*?".contains(&b)
                    })
                {
                    return Err(Error::InvalidArgument(
                        "invalid registry repository pattern",
                    ));
                }
            }
        }
        Ok(())
    }
    pub fn build(&self, pool: &pool::Pool) -> ::registry::Config {
        let mut config = ::registry::Config::new(pool::SYSTEM_DATASET, self.work_directory.clone());
        config.public_origin = Some(self.public_origin.clone());
        config.max_connections = self.max_connections;
        config.max_active_requests = self.max_active_requests;
        config.storage_workers = self.storage_workers;
        config.stream_buffer_bytes = self.stream_buffer_bytes;
        config.stream_buffer_count = self.stream_buffer_count;
        config.request_timeout = Duration::from_secs(self.request_timeout_seconds);
        config.max_blob_bytes = self.max_blob_bytes;
        config.max_manifest_bytes = self.max_manifest_bytes;
        config.max_patch_bytes = self.max_patch_bytes;
        config.max_uploads = self.max_uploads as u64;
        config.manifest_memory_bytes = self.manifest_memory_bytes;
        let store = pool.raw_store();
        config.memory_reserve = Some(std::sync::Arc::new(move |bytes| {
            Ok(Box::new(store.reserve_memory(bytes)?) as Box<dyn Send>)
        }));
        config.max_spool_bytes = self.max_spool_bytes;
        config.upload_ttl = Duration::from_secs(self.upload_ttl_seconds);
        config
    }
}

// Settings resolves these to absolute paths first. No filesystem access or directory creation.
pub(super) fn normalized_directory(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}
