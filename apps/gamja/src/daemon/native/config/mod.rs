//! Native-owner configuration. Reading or serving never formats a device.
use model::{DatasetId, Error, Result};
mod block;
mod endpoints;
mod environment;
pub(super) mod object_routing;
mod registry;
pub(crate) mod replication;
#[cfg(test)]
pub use registry::RepositoryGrant;
pub use registry::{Registry, RegistryRole};
pub use replication::{Replication, ReplicationPeer, ReplicationRole};
mod secrets;
mod source;
#[cfg(test)]
mod tests;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub endpoints: endpoints::Endpoints,
    pub devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_directory: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_pool_id: Option<String>,
    pub control_socket: PathBuf,
    pub control_plane: Option<PathBuf>,
    #[serde(default)]
    pub limits: Memory,
    #[serde(default)]
    pub storage: Storage,
    #[serde(default = "workers")]
    pub max_blocking_workers: usize,
    #[serde(default = "drain_seconds")]
    pub drain_timeout_seconds: u64,
    pub auth: Identity,
    pub s3: Option<S3>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_routing: Option<object_routing::Settings>,
    pub registry: Option<Registry>,
    pub nfs: Option<Nfs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block: Option<block::Block>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<replication::Replication>,
    pub health: Option<Health>,
    #[serde(default)]
    pub console: Console,
}

pub(super) struct PoolPlan<'a> {
    pub files: volume::Limits,
    pub nfs: Option<OwnerPoolPlan<'a>>,
    pub block: Option<OwnerPoolPlan<'a>>,
    pub objects: Vec<(contracts::routing::ShardId, OwnerPoolPlan<'a>)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolPlacement {
    pub devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_directory: Option<PathBuf>,
    pub memory_bytes: usize,
}

pub(super) struct OwnerPoolPlan<'a> {
    pub devices: &'a [PathBuf],
    pub approval_directory: Option<&'a Path>,
    pub limits: volume::Limits,
}

impl<'a> PoolPlan<'a> {
    fn carve(
        &mut self,
        total: &volume::Limits,
        used: &mut BTreeSet<&'a PathBuf>,
        devices: &'a [PathBuf],
        approval_directory: Option<&'a Path>,
        memory_bytes: usize,
    ) -> Result<OwnerPoolPlan<'a>> {
        if !(1..self.files.memory_bytes).contains(&memory_bytes)
            || devices.is_empty()
            || devices.len() > 32
            || devices.iter().any(|device| !used.insert(device))
        {
            return Err(Error::InvalidArgument(
                "embedded owner Pools require distinct devices and shares of node memory",
            ));
        }
        let share =
            |n: usize| (n as u128 * memory_bytes as u128 / total.memory_bytes as u128) as usize;
        let mut limits = total.clone();
        limits.memory_bytes = memory_bytes;
        limits.cache_bytes = share(total.cache_bytes);
        limits.max_read_views =
            share(total.max_read_views).max(usize::from(self.files.max_read_views > 1));
        limits.max_write_waiters = share(total.max_write_waiters);
        limits.max_result_bytes = share(total.max_result_bytes);
        self.files.memory_bytes -= limits.memory_bytes;
        self.files.cache_bytes -= limits.cache_bytes;
        self.files.max_read_views -= limits.max_read_views;
        self.files.max_write_waiters -= limits.max_write_waiters;
        self.files.max_result_bytes -= limits.max_result_bytes;
        self.files.validate()?;
        limits.validate()?;
        Ok(OwnerPoolPlan {
            devices,
            approval_directory,
            limits,
        })
    }
}

fn small_threshold() -> usize {
    pool::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES
}
pub(super) fn stream_bytes() -> usize {
    64 * 1024
}
pub(super) fn stream_count() -> usize {
    2
}
fn s3_workers() -> usize {
    2
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    #[serde(default = "small_threshold")]
    pub small_object_threshold_bytes: usize,
    #[serde(default)]
    pub coordinated_io: bool,
    #[serde(default)]
    pub journal_wait_ms: u64,
}
impl Default for Storage {
    fn default() -> Self {
        Self {
            small_object_threshold_bytes: small_threshold(),
            coordinated_io: false,
            journal_wait_ms: 0,
        }
    }
}
fn workers() -> usize {
    4
}
fn drain_seconds() -> u64 {
    60
}
fn yes() -> bool {
    true
}
fn connections() -> usize {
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
    15
}
fn lease() -> u64 {
    90
}
fn states() -> usize {
    1024
}
fn clients() -> usize {
    128
}
fn io_bytes() -> u32 {
    64 * 1024
}
fn replay() -> usize {
    4 * 1024 * 1024
}
fn peers() -> Vec<IpAddr> {
    vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]
}
fn session_ttl() -> u64 {
    3600
}
fn credential_ttl() -> u64 {
    3600
}
fn cache_ttl() -> u64 {
    300
}
fn session_cap() -> u64 {
    4096
}
fn flow_cap() -> u64 {
    1024
}
fn maintenance_seconds() -> u64 {
    86400
}
fn copy_rate() -> u64 {
    64 * 1024 * 1024
}
fn web_max() -> u64 {
    1 << 40
}
fn web_quota() -> u64 {
    2 << 40
}
fn console_interval() -> u64 {
    5
}
fn console_history() -> usize {
    120
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub bind: SocketAddr,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Console {
    pub upload_work_directory: Option<PathBuf>,
    #[serde(default = "web_max")]
    pub max_upload_bytes: u64,
    #[serde(default = "web_quota")]
    pub max_pending_upload_bytes: u64,
    #[serde(default = "states")]
    pub max_upload_sessions: usize,
    #[serde(default = "maintenance_seconds")]
    pub upload_ttl_seconds: u64,
    #[serde(default = "maintenance_seconds")]
    pub maintenance_timeout_seconds: u64,
    #[serde(default = "copy_rate")]
    pub copy_bytes_per_second: u64,
    #[serde(default)]
    pub join_candidates: Vec<PathBuf>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "console_interval")]
    pub interval_seconds: u64,
    #[serde(default = "console_history")]
    pub history_samples: usize,
}
impl Default for Console {
    fn default() -> Self {
        Self {
            upload_work_directory: None,
            max_upload_bytes: web_max(),
            max_pending_upload_bytes: web_quota(),
            max_upload_sessions: states(),
            upload_ttl_seconds: maintenance_seconds(),
            enabled: true,
            join_candidates: Vec::new(),
            maintenance_timeout_seconds: maintenance_seconds(),
            copy_bytes_per_second: copy_rate(),
            interval_seconds: 5,
            history_samples: 120,
        }
    }
}

fn cooldown() -> u64 {
    30
}
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Memory {
    pub memory_bytes: Option<usize>,
    pub cache_bytes: Option<usize>,
    pub max_read_views: Option<usize>,
    pub max_write_waiters: Option<usize>,
    pub max_write_operations: Option<usize>,
    pub max_write_bytes: Option<usize>,
    pub max_result_bytes: Option<usize>,
    pub max_transfer_bytes: Option<usize>,
}
impl Memory {
    fn build(&self) -> Result<volume::Limits> {
        let mut limits = match self.memory_bytes {
            Some(memory_bytes) => volume::Limits::for_memory_budget(memory_bytes)?,
            None => volume::Limits::from_system(),
        };
        macro_rules! field {
            ($name:ident) => {
                if let Some(value) = self.$name {
                    limits.$name = value;
                }
            };
        }
        field!(cache_bytes);
        field!(max_read_views);
        field!(max_write_waiters);
        field!(max_write_operations);
        field!(max_write_bytes);
        field!(max_result_bytes);
        field!(max_transfer_bytes);
        limits.validate()?;
        Ok(limits)
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3 {
    pub bind: SocketAddr,
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    pub work_directory: PathBuf,
    #[serde(default = "connections")]
    pub max_connections: usize,
    #[serde(default = "active")]
    pub max_active_requests: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_credits: Option<bool>,
    #[serde(default = "s3_workers")]
    pub storage_workers: usize,
    #[serde(default = "s3_workers")]
    pub read_workers: usize,
    #[serde(default = "stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "object_bytes")]
    pub max_object_bytes: u64,
    #[serde(default = "spool_bytes")]
    pub max_spool_bytes: u64,
    #[serde(default = "timeout")]
    pub request_timeout_seconds: u64,
    #[serde(default = "states")]
    pub max_multipart_uploads: usize,
    #[serde(default = "session_ttl")]
    pub multipart_ttl_seconds: u64,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Nfs {
    pub public_host: Option<String>,
    pub public_port: Option<u16>,
    pub bind: SocketAddr,
    pub dataset: u64,
    #[serde(default)]
    pub create: bool,
    #[serde(default = "yes")]
    pub root_squash: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub cross_inode_write_groups: bool,
    #[serde(default = "connections")]
    pub max_connections: usize,
    #[serde(default = "peers")]
    pub allowed_peers: Vec<IpAddr>,
    #[serde(default = "lease")]
    pub lease_seconds: u64,
    #[serde(default = "clients")]
    pub max_clients: usize,
    #[serde(default = "states")]
    pub max_states: usize,
    #[serde(default = "io_bytes")]
    pub max_io_bytes: u32,
    #[serde(default = "replay")]
    pub max_replay_bytes: usize,
    pub root_mode: Option<u32>,
    pub root_uid: Option<u32>,
    pub root_gid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<PoolPlacement>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub rbac: Option<auth::rbac::Settings>,
    pub bind: SocketAddr,
    #[serde(default)]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
    #[serde(default = "session_cap")]
    pub max_sessions: u64,
    #[serde(default = "session_cap")]
    pub max_credentials: u64,
    #[serde(default = "flow_cap")]
    pub max_flows: u64,
    pub bootstrap_admin_password_env: Option<String>,
    #[serde(default)]
    pub mapping_files: Vec<PathBuf>,
    #[serde(default = "session_ttl")]
    pub session_ttl_seconds: u64,
    #[serde(default = "credential_ttl")]
    pub credential_max_ttl_seconds: u64,
    pub oidc: Option<Oidc>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_env: Option<String>,
    #[serde(default)]
    pub client_secret_post: bool,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub approved_endpoint_origins: Vec<String>,
    #[serde(default = "cache_ttl")]
    pub cache_ttl_seconds: u64,
    #[serde(default = "cooldown")]
    pub refresh_cooldown_seconds: u64,
}
impl Settings {
    pub(super) fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        let Some(raw) = &self.expected_pool_id else {
            return Ok(None);
        };
        if raw.len() != 32 || !raw.bytes().all(|value| value.is_ascii_hexdigit()) {
            return Err(Error::InvalidArgument(
                "expected_pool_id must contain 32 hexadecimal digits",
            ));
        }
        let mut id = [0; 16];
        for (index, part) in id.iter_mut().enumerate() {
            *part = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16)
                .expect("validated hexadecimal");
        }
        if id == [0; 16] {
            return Err(Error::InvalidArgument(
                "expected_pool_id must identify a formatted Pool",
            ));
        }
        Ok(Some(id))
    }
    pub fn devices(&self) -> &[PathBuf] {
        &self.devices
    }
    pub fn recovered_members(&self) -> Result<Vec<PathBuf>> {
        super::console::recover_members(self)?;
        self.member_devices()
    }
    pub fn member_devices(&self) -> Result<Vec<PathBuf>> {
        super::console::members(self)
    }
    pub fn upload_work_directory(&self) -> PathBuf {
        self.console
            .upload_work_directory
            .clone()
            .unwrap_or_else(|| {
                if let Some(s3) = &self.s3 {
                    let mut path = s3.work_directory.as_os_str().to_os_string();
                    path.push("-web");
                    path.into()
                } else {
                    self.control_socket
                        .parent()
                        .unwrap_or(Path::new("."))
                        .join("web-uploads")
                }
            })
    }
    pub fn limits(&self) -> Result<volume::Limits> {
        self.limits.build()
    }
    pub(super) fn pool_plan(&self, total: &volume::Limits) -> Result<PoolPlan<'_>> {
        let mut plan = PoolPlan {
            files: total.clone(),
            nfs: None,
            block: None,
            objects: Vec::new(),
        };
        let mut used = self.devices.iter().collect::<BTreeSet<_>>();
        if let Some(placement) = self.nfs.as_ref().and_then(|nfs| nfs.pool.as_ref()) {
            if !self.storage.coordinated_io {
                return Err(Error::InvalidArgument(
                    "independent NFS Pool requires coordinated I/O",
                ));
            }
            plan.nfs = Some(plan.carve(
                total,
                &mut used,
                &placement.devices,
                placement.approval_directory.as_deref(),
                placement.memory_bytes,
            )?);
        }
        if let Some(block) = &self.block
            && let Some(placement) = &block.pool
        {
            if !self.storage.coordinated_io {
                return Err(Error::InvalidArgument(
                    "independent Block Pool requires coordinated I/O",
                ));
            }
            plan.block = Some(plan.carve(
                total,
                &mut used,
                &placement.devices,
                placement.approval_directory.as_deref(),
                placement.memory_bytes,
            )?);
        }
        if let Some(routes) = &self.object_routing {
            for owner in &routes.pools {
                if !self.storage.coordinated_io {
                    return Err(Error::InvalidArgument(
                        "embedded S3 owners require coordinated I/O",
                    ));
                }
                let allocation = plan.carve(
                    total,
                    &mut used,
                    &owner.devices,
                    owner.approval_directory.as_deref(),
                    owner.memory_bytes,
                )?;
                plan.objects
                    .push((contracts::routing::ShardId(owner.shard), allocation));
            }
        }
        Ok(plan)
    }
    fn validate(&self) -> Result<()> {
        self.expected_group()?;
        self.pool_plan(&self.limits()?)?;
        let identity = self.auth.base_config()?;
        identity.validate()?;
        if !self.auth.bind.ip().is_loopback()
            && (identity.public_origin.scheme() != "https"
                || (identity.trusted_proxy_ips.is_empty()
                    && identity.trusted_proxy_cidrs.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "nonloopback authority listener requires HTTPS origin and trusted proxy networks",
            ));
        }
        if self.devices.is_empty()
            || self.devices.len() > 32
            || self.devices.iter().collect::<BTreeSet<_>>().len() != self.devices.len()
            || self.max_blocking_workers == 0
            || self.max_blocking_workers > 16
            || self.storage.small_object_threshold_bytes > pool::blob::MAX_SMALL_BYTES
            || self.storage.journal_wait_ms > 2000
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || self.auth.mapping_files.len() > 64
            || !(1..=60).contains(&self.console.interval_seconds)
            || !(1..=120).contains(&self.console.history_samples)
            || !(5..=30 * 86400).contains(&self.console.maintenance_timeout_seconds)
            || !(1024 * 1024..=256 * 1024 * 1024).contains(&self.console.copy_bytes_per_second)
            || self.console.max_upload_bytes == 0
            || self.console.max_upload_bytes > (10000u64 * 5 * 1024 * 1024 * 1024)
            || self.console.max_pending_upload_bytes
                < self.console.max_upload_bytes.saturating_add(
                    2 * s3::multipart::web::part_bytes(self.console.max_upload_bytes)
                        .unwrap_or(u64::MAX / 4)
                        + 10000 * 4096
                        + 64 * 1024,
                )
            || !(1..=8192).contains(&self.console.max_upload_sessions)
            || !(60..=30 * 86400).contains(&self.console.upload_ttl_seconds)
            || self.console.join_candidates.len() > 32
            || self
                .console
                .join_candidates
                .iter()
                .any(|p| p.as_os_str().len() > 2048)
            || self
                .console
                .join_candidates
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.console.join_candidates.len()
            || self.control_socket.as_os_str().len() > 96
        {
            return Err(Error::InvalidArgument(
                "invalid native owner device/resource configuration",
            ));
        }
        if let Some(s3) = &self.s3
            && (s3.buckets.len() > 128
                || s3.buckets.values().any(|id| *id == u64::MAX)
                || s3.max_connections == 0
                || s3.max_connections > 64
                || s3.max_active_requests == 0
                || s3.max_active_requests > 16
                || s3.storage_workers == 0
                || s3.storage_workers > self.max_blocking_workers
                || s3.read_workers == 0
                || s3.read_workers > self.max_blocking_workers
                || !(4096..=256 * 1024).contains(&s3.stream_buffer_bytes)
                || !(1..=8).contains(&s3.stream_buffer_count)
                || s3.max_object_bytes == 0
                || s3.max_spool_bytes < s3.max_object_bytes
                || s3.request_timeout_seconds == 0
                || s3.request_timeout_seconds.saturating_add(2) > self.drain_timeout_seconds
                || s3.max_multipart_uploads == 0
                || s3.max_multipart_uploads > 8192
                || s3.multipart_ttl_seconds == 0)
        {
            return Err(Error::InvalidArgument("invalid native S3 limits"));
        }
        if self
            .s3
            .as_ref()
            .is_some_and(|s3| s3.staged_credits == Some(true))
            && !self.storage.coordinated_io
        {
            return Err(Error::InvalidArgument(
                "S3 staged credits require coordinated I/O",
            ));
        }
        if let Some(nfs) = &self.nfs
            && (nfs.public_port == Some(0)
                || nfs.public_host.as_ref().is_some_and(|s| {
                    s.is_empty()
                        || s.len() > 253
                        || !s.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                        })
                }))
        {
            return Err(Error::InvalidArgument("invalid public NFS endpoint"));
        }
        if let Some(nfs) = &self.nfs
            && (nfs.dataset == u64::MAX
                || nfs.allowed_peers.is_empty()
                || nfs.allowed_peers.len() > 256
                || nfs.max_connections == 0
                || nfs.max_connections > 64
                || nfs.max_clients == 0
                || nfs.max_clients > 4096
                || nfs.max_states == 0
                || nfs.max_states > 16384
                || nfs.max_io_bytes == 0
                || nfs.max_io_bytes > 1024 * 1024
                || nfs.max_replay_bytes > 16 * 1024 * 1024
                || nfs.lease_seconds == 0
                || nfs.lease_seconds > 3600
                || nfs.root_mode.is_some_and(|mode| mode > 0o7777))
        {
            return Err(Error::InvalidArgument("invalid native NFS limits"));
        }
        if let Some(block) = &self.block {
            block.validate(self.max_blocking_workers)?;
        }
        if let Some(registry) = &self.registry {
            registry.validate(self)?;
        }
        if let Some(routing) = &self.object_routing {
            routing.validate(self)?;
        }
        if let Some(replication) = &self.replication {
            replication.validate(self)?;
        }
        self.validate_approval_directories()?;
        if self.console.enabled && (self.s3.is_some() || self.nfs.is_some()) {
            let web = registry::normalized_directory(&self.upload_work_directory());
            for path in [
                self.s3.as_ref().map(|s| &s.work_directory),
                self.registry.as_ref().map(|r| &r.work_directory),
            ]
            .into_iter()
            .flatten()
            {
                let other = registry::normalized_directory(path);
                if web.starts_with(&other) || other.starts_with(&web) {
                    return Err(Error::InvalidArgument(
                        "web, S3 and registry work directories must be separate non-overlapping paths",
                    ));
                }
            }
        }
        let mut listeners = Vec::<SocketAddr>::with_capacity(8);
        for address in [
            Some(self.auth.bind),
            self.s3.as_ref().map(|s| s.bind),
            self.registry.as_ref().map(|s| s.bind),
            self.nfs.as_ref().map(|s| s.bind),
            self.health.as_ref().map(|s| s.bind),
            self.block.as_ref().map(|s| s.bind),
            self.replication.as_ref().map(|r| r.bind),
            self.object_routing
                .as_ref()
                .and_then(|routing| routing.bind()),
        ]
        .into_iter()
        .flatten()
        {
            if address.port() != 0
                && listeners.iter().any(|other| {
                    other.port() == address.port()
                        && (other.ip() == address.ip()
                            || other.ip().is_unspecified()
                            || address.ip().is_unspecified())
                })
            {
                return Err(Error::InvalidArgument("native listeners share a port"));
            }
            listeners.push(address);
        }
        Ok(())
    }
}
impl Identity {
    fn base_config(&self) -> Result<auth::Config> {
        if let Some(name) = &self.bootstrap_admin_password_env {
            secrets::validate_name(name)?;
        }
        if let Some(oidc) = &self.oidc
            && let Some(name) = &oidc.client_secret_env
        {
            secrets::validate_name(name)?;
        }
        let mut config = auth::Config::new(&self.public_origin)?;
        config.rbac = self
            .rbac
            .as_ref()
            .map(|s| auth::rbac::Policy::new(s.clone()))
            .transpose()?
            .map(std::sync::Arc::new);
        config.allow_insecure_loopback = self.allow_insecure_loopback;
        config.trusted_proxy_ips = self.trusted_proxy_ips.clone();
        config.trusted_proxy_cidrs = self
            .trusted_proxy_cidrs
            .iter()
            .map(|cidr| {
                cidr.parse()
                    .map_err(|_| Error::InvalidArgument("invalid trusted proxy CIDR"))
            })
            .collect::<Result<_>>()?;
        config.max_sessions = self.max_sessions;
        config.max_credentials = self.max_credentials;
        config.max_flows = self.max_flows;
        config.session_ttl = Duration::from_secs(self.session_ttl_seconds);
        config.credential_max_ttl = Duration::from_secs(self.credential_max_ttl_seconds);
        if let Some(value) = &self.oidc {
            let mut oidc = auth::OidcConfig::new(&value.issuer, &value.client_id);
            oidc.client_secret_post = value.client_secret_post;
            oidc.cache_ttl = Duration::from_secs(value.cache_ttl_seconds);
            oidc.refresh_cooldown = Duration::from_secs(value.refresh_cooldown_seconds);
            if !value.scopes.is_empty() {
                oidc.scopes = value.scopes.clone();
            }
            if !value.allowed_algorithms.is_empty() {
                oidc.allowed_algorithms = value
                    .allowed_algorithms
                    .iter()
                    .map(|value| match value.as_str() {
                        "RS256" => Ok(auth::oidc::JwtAlgorithm::RS256),
                        "ES256" => Ok(auth::oidc::JwtAlgorithm::ES256),
                        "EdDSA" => Ok(auth::oidc::JwtAlgorithm::EdDSA),
                        _ => Err(Error::InvalidArgument("unsupported OIDC algorithm")),
                    })
                    .collect::<Result<_>>()?;
            }
            oidc.approved_endpoint_origins = value.approved_endpoint_origins.clone();
            config.oidc = Some(oidc);
        }
        Ok(config)
    }
    pub fn build(&self, pool: &pool::Pool) -> Result<auth::Config> {
        let mut config = self.base_config()?;
        if let Some(name) = &self.bootstrap_admin_password_env {
            config.bootstrap_admin_password = Some(secrets::secret(name)?);
        }
        if let (Some(source), Some(oidc)) = (&self.oidc, &mut config.oidc)
            && let Some(name) = &source.client_secret_env
        {
            oidc.client_secret = Some(secrets::secret(name)?);
        }
        for path in &self.mapping_files {
            let mut bytes = Vec::new();
            File::open(path)?
                .take(60 * 1024 + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() > 60 * 1024 {
                return Err(Error::InvalidArgument("identity mapping exceeds60KiB"));
            }
            let mapping: auth::Mapping = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid external identity mapping JSON"))?;
            mapping.validate()?;
            config.initial_mappings.push(mapping);
        }
        let store = pool.raw_store();
        config.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store.reserve_memory(bytes)?) as Box<dyn Send>)
        }));
        Ok(config)
    }
}
use std::sync::Arc;
fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.into()
    } else {
        base.join(path)
    }
}
impl Settings {
    pub(super) fn approval_directories(&self) -> Vec<&Path> {
        let mut dirs = Vec::new();
        if let Some(path) = &self.approval_directory {
            dirs.push(path.as_path());
        }
        if let Some(path) = self
            .nfs
            .as_ref()
            .and_then(|nfs| nfs.pool.as_ref())
            .and_then(|pool| pool.approval_directory.as_deref())
        {
            dirs.push(path);
        }
        if let Some(path) = self
            .block
            .as_ref()
            .and_then(|block| block.pool.as_ref())
            .and_then(|pool| pool.approval_directory.as_deref())
        {
            dirs.push(path);
        }
        if let Some(routing) = &self.object_routing {
            for pool in &routing.pools {
                if let Some(path) = pool.approval_directory.as_deref() {
                    dirs.push(path);
                }
            }
        }
        dirs
    }

    fn validate_approval_directories(&self) -> Result<()> {
        let mut normalized = Vec::new();
        for dir in self.approval_directories() {
            if dir.as_os_str().is_empty() || dir.as_os_str().len() > 4096 || !dir.is_absolute() {
                return Err(Error::InvalidArgument(
                    "approval_directory must be a bounded absolute directory path",
                ));
            }
            let norm = registry::normalized_directory(dir);
            if norm == Path::new("/dev")
                || norm.starts_with("/dev")
                || norm == Path::new("/private/dev")
                || norm.starts_with("/private/dev")
            {
                return Err(Error::InvalidArgument(
                    "approval_directory must reside outside /dev",
                ));
            }
            if normalized
                .iter()
                .any(|other: &PathBuf| norm.starts_with(other) || other.starts_with(&norm))
            {
                return Err(Error::InvalidArgument(
                    "approval_directory paths must be distinct and non-overlapping",
                ));
            }
            normalized.push(norm);
        }
        if normalized.is_empty() {
            return Ok(());
        }
        let mut other_paths: Vec<PathBuf> = Vec::new();
        if let Some(s3) = &self.s3 {
            other_paths.push(registry::normalized_directory(&s3.work_directory));
        }
        if let Some(registry) = &self.registry {
            other_paths.push(registry::normalized_directory(&registry.work_directory));
        }
        if self.console.enabled && (self.s3.is_some() || self.nfs.is_some()) {
            other_paths.push(registry::normalized_directory(
                &self.upload_work_directory(),
            ));
        }
        for device in &self.devices {
            other_paths.push(registry::normalized_directory(device));
        }
        if let Some(pool) = self.nfs.as_ref().and_then(|nfs| nfs.pool.as_ref()) {
            for device in &pool.devices {
                other_paths.push(registry::normalized_directory(device));
            }
        }
        if let Some(pool) = self.block.as_ref().and_then(|block| block.pool.as_ref()) {
            for device in &pool.devices {
                other_paths.push(registry::normalized_directory(device));
            }
        }
        if let Some(routing) = &self.object_routing {
            for pool in &routing.pools {
                for device in &pool.devices {
                    other_paths.push(registry::normalized_directory(device));
                }
            }
        }
        for approval in &normalized {
            for other in &other_paths {
                if approval.starts_with(other) || other.starts_with(approval) {
                    return Err(Error::InvalidArgument(
                        "approval_directory must not overlap device or service work directories",
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn staged_s3_credits(&self) -> bool {
        self.s3.as_ref().is_some_and(|s3| {
            s3.staged_credits.unwrap_or(
                self.storage.coordinated_io && (self.block.is_some() || self.nfs.is_some()),
            )
        })
    }
}

impl S3 {
    pub fn build(
        &self,
        pool: &pool::Pool,
        provider: Arc<dyn s3::CredentialProvider>,
    ) -> Result<s3::Config> {
        let mut config = s3::Config::new(self.work_directory.clone());
        config.buckets = self
            .buckets
            .iter()
            .map(|(name, id)| (name.clone(), DatasetId(*id)))
            .collect();
        config.credential_provider = Some(provider);
        config.persistent_state = Some(s3::PersistentState {
            records: pool.protocol_records("s3-state")?,
            parts: pool.tenant_protocol_objects("s3-parts")?,
        });
        config.max_connections = self.max_connections;
        config.max_active_requests = self.max_active_requests;
        config.storage_workers = self.storage_workers;
        config.read_workers = self.read_workers;
        config.stream_buffer_bytes = self.stream_buffer_bytes;
        config.stream_buffer_count = self.stream_buffer_count;
        let store = pool.raw_store();
        let reserve = Arc::new(move |bytes| -> Result<Box<dyn std::any::Any + Send>> {
            Ok(Box::new(store.reserve_memory(bytes)?))
        });
        config.put_memory_reserve = Some(reserve.clone());
        config.memory_reserve = Some(Arc::new(move |bytes| Ok(reserve(bytes)? as Box<dyn Send>)));
        config.max_object_bytes = self.max_object_bytes;
        config.max_spool_bytes = self.max_spool_bytes;
        config.max_multipart_uploads = self.max_multipart_uploads;
        config.request_timeout = Duration::from_secs(self.request_timeout_seconds);
        config.multipart_ttl = Duration::from_secs(self.multipart_ttl_seconds);
        Ok(config)
    }
}
