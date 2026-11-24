//! Optional 2-Tier Asymmetric Replication configuration (`[replication]`).
//!
//! When omitted (`Settings.replication == None`), single-node behavior and
//! deployment manifests remain completely unchanged.

use super::{Settings, registry::normalized_directory, resolve};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReconcilePolicy,
    ReplicaGroupId, ReplicaId, ReplicaRole,
};
use model::{ChunkId, Error, Result};
use placement::replication::MAX_REPLICATION_TARGETS;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{ClientConfig, ReplicationClient, ServerConfig};
use zeroize::Zeroizing;

const MAX_TOKEN_BYTES: usize = 1026;
const MAX_PEM_BYTES: usize = 128 * 1024;
const MIN_CATCHUP_BYTES: u64 = 64 * 1024;
const MAX_CATCHUP_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MIN_RPC_TIMEOUT_MS: u64 = 100;
const MAX_RPC_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_PEER_CAPACITY_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const MAX_BACKING_DEVICES: usize = 64;

const fn default_term() -> u64 {
    1
}

const fn default_max_catchup_bytes() -> u64 {
    pool::replication::DEFAULT_MAX_CATCHUP_BYTES
}

const fn default_rpc_timeout_ms() -> u64 {
    DEFAULT_RPC_TIMEOUT_MS
}

const fn default_peer_quorum() -> bool {
    true
}

const fn default_peer_capacity_bytes() -> u64 {
    DEFAULT_PEER_CAPACITY_BYTES
}

const fn default_peer_weight() -> u8 {
    1
}

/// Configured replication role for a node participating in a replication group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationRole {
    Primary,
    Follower,
}

impl ReplicationRole {
    pub const fn to_contract(self) -> ReplicaRole {
        match self {
            Self::Primary => ReplicaRole::Primary,
            Self::Follower => ReplicaRole::Follower,
        }
    }
}

/// Mutual TLS credentials for replication RPC listeners and peer clients.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationTls {
    pub ca_file: PathBuf,
    pub certificate_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_certificate_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_key_file: Option<PathBuf>,
}

pub(crate) struct ReplicationPem {
    pub ca: Zeroizing<Vec<u8>>,
    pub certificate: Zeroizing<Vec<u8>>,
    pub key: Zeroizing<Vec<u8>>,
}

impl ReplicationTls {
    pub(super) fn resolve_paths(&mut self, base: &Path) {
        self.ca_file = resolve(base, &self.ca_file);
        self.certificate_file = resolve(base, &self.certificate_file);
        self.key_file = resolve(base, &self.key_file);
        if let Some(path) = &mut self.client_certificate_file {
            *path = resolve(base, path);
        }
        if let Some(path) = &mut self.client_key_file {
            *path = resolve(base, path);
        }
    }

    fn validate(&self) -> Result<()> {
        if !valid_path(&self.ca_file)
            || !valid_path(&self.certificate_file)
            || !valid_path(&self.key_file)
        {
            return Err(Error::InvalidArgument(
                "invalid replication TLS credential path",
            ));
        }
        match (&self.client_certificate_file, &self.client_key_file) {
            (Some(cert), Some(key)) => {
                if !valid_path(cert) || !valid_path(key) {
                    return Err(Error::InvalidArgument(
                        "invalid replication client TLS credential path",
                    ));
                }
            }
            (None, None) => {}
            _ => {
                return Err(Error::InvalidArgument(
                    "replication client_certificate_file and client_key_file must be set together",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn read_server_pem(&self) -> Result<ReplicationPem> {
        Ok(ReplicationPem {
            ca: read_pem_file(&self.ca_file)?,
            certificate: read_pem_file(&self.certificate_file)?,
            key: read_pem_file(&self.key_file)?,
        })
    }

    pub(crate) fn read_client_pem(&self) -> Result<ReplicationPem> {
        let cert_path = self
            .client_certificate_file
            .as_deref()
            .unwrap_or(&self.certificate_file);
        let key_path = self.client_key_file.as_deref().unwrap_or(&self.key_file);
        Ok(ReplicationPem {
            ca: read_pem_file(&self.ca_file)?,
            certificate: read_pem_file(cert_path)?,
            key: read_pem_file(key_path)?,
        })
    }
}

/// Configured peer replica reachable over TCP/mTLS replication RPC.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationPeer {
    pub replica_id: ReplicaId,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    pub address: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ReplicationTls>,
    #[serde(default = "default_peer_quorum")]
    pub quorum: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    #[serde(default = "default_peer_capacity_bytes")]
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_peer_weight")]
    pub weight: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unhealthy: bool,
}

impl ReplicationPeer {
    pub(super) fn resolve_paths(&mut self, base: &Path) {
        if let Some(path) = &mut self.token_file {
            *path = resolve(base, path);
        }
        if let Some(tls) = &mut self.tls {
            tls.resolve_paths(base);
        }
    }

    pub(crate) fn effective_token_file<'a>(&'a self, local: &'a Replication) -> &'a Path {
        self.token_file.as_deref().unwrap_or(&local.token_file)
    }

    pub(crate) fn effective_tls<'a>(
        &'a self,
        local: &'a Replication,
    ) -> Option<&'a ReplicationTls> {
        self.tls.as_ref().or(local.tls.as_ref())
    }

    pub(crate) fn pool_id_hex(&self) -> String {
        self.pool
            .clone()
            .unwrap_or_else(|| synthetic_peer_pool_id(self.replica_id))
    }

    pub(crate) fn connect(&self, local: &Replication) -> Result<ReplicationClient> {
        let token = read_token_file(self.effective_token_file(local))?;
        let mut config = ClientConfig::new(self.address, token.as_str());
        config.timeout = local.rpc_timeout();
        config.max_stream_bytes = MAX_SEGMENT_BYTES;
        if let Some(tls) = self.effective_tls(local) {
            let pem = tls.read_client_pem()?;
            ReplicationClient::with_tls(
                self.replica_id,
                config,
                &pem.ca,
                &pem.certificate,
                &pem.key,
            )
        } else {
            ReplicationClient::with_config(self.replica_id, config)
        }
    }
}

/// Optional 2-Tier Asymmetric Replication configuration section (`[replication]`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Replication {
    pub replica_id: ReplicaId,
    pub group_id: ReplicaGroupId,
    pub node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    pub role: ReplicationRole,
    #[serde(default = "default_term")]
    pub term: u64,
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ReplicationTls>,
    pub shard_directory: PathBuf,
    pub catchup_directory: PathBuf,
    #[serde(default = "default_max_catchup_bytes")]
    pub max_catchup_bytes: u64,
    #[serde(default = "default_rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    #[serde(default)]
    pub peers: Vec<ReplicationPeer>,
    #[serde(default)]
    pub erasure: ErasureScheme,
    #[serde(default)]
    pub reconcile: ReconcilePolicy,
}

impl Replication {
    pub(super) fn resolve_paths(&mut self, base: &Path) {
        self.token_file = resolve(base, &self.token_file);
        self.shard_directory = resolve(base, &self.shard_directory);
        self.catchup_directory = resolve(base, &self.catchup_directory);
        if let Some(tls) = &mut self.tls {
            tls.resolve_paths(base);
        }
        for peer in &mut self.peers {
            peer.resolve_paths(base);
        }
    }

    pub(crate) fn rpc_timeout(&self) -> Duration {
        Duration::from_millis(self.rpc_timeout_ms)
    }

    pub(crate) fn build_server_config(
        &self,
        settings: &Settings,
        store: Arc<volume::Store>,
    ) -> Result<ServerConfig> {
        let token = read_token_file(&self.token_file)?;
        let mut config = ServerConfig::loopback(self.bind.port(), token.as_str());
        config.bind = self.bind;
        config.max_connections = (self.peers.len().saturating_mul(4)).clamp(16, 128);
        config.max_workers = (settings.max_blocking_workers.saturating_mul(2)).clamp(4, 32);
        config.max_stream_bytes = MAX_SEGMENT_BYTES;
        config.request_timeout = self.rpc_timeout();
        config.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store.reserve_memory(bytes)?))
        }));
        Ok(config)
    }

    pub(super) fn validate(&self, settings: &Settings) -> Result<()> {
        self.replica_id.validate()?;
        self.group_id.validate()?;
        if !valid_domain_id(&self.node) || self.rack.as_deref().is_some_and(|r| !valid_domain_id(r))
        {
            return Err(Error::InvalidArgument(
                "invalid replication node or rack identifier",
            ));
        }
        validate_backing_devices(&self.backing_devices)?;
        if self.role == ReplicationRole::Primary {
            AuthorityTerm(self.term).validate()?;
        }
        if self.bind.ip().is_multicast()
            || (!self.bind.ip().is_loopback() && self.tls.is_none())
            || !valid_path(&self.token_file)
        {
            return Err(Error::InvalidArgument(
                "replication non-loopback listener requires mTLS and a valid token file",
            ));
        }
        if let Some(tls) = &self.tls {
            tls.validate()?;
        }
        if !valid_path(&self.shard_directory) || !valid_path(&self.catchup_directory) {
            return Err(Error::InvalidArgument(
                "invalid replication shard or catch-up directory path",
            ));
        }
        if !(MIN_CATCHUP_BYTES..=MAX_CATCHUP_BYTES).contains(&self.max_catchup_bytes)
            || !(MIN_RPC_TIMEOUT_MS..=MAX_RPC_TIMEOUT_MS).contains(&self.rpc_timeout_ms)
        {
            return Err(Error::InvalidArgument(
                "replication catch-up log budget or RPC timeout is out of bounds",
            ));
        }
        self.erasure.validate()?;
        self.reconcile.validate()?;

        // Enforce non-overlapping replication directories against each other and service directories.
        let shard_dir = normalized_directory(&self.shard_directory);
        let catchup_dir = normalized_directory(&self.catchup_directory);
        if paths_overlap(&shard_dir, &catchup_dir) {
            return Err(Error::InvalidArgument(
                "replication shard_directory and catchup_directory must not overlap",
            ));
        }
        let mut other_dirs: Vec<PathBuf> = Vec::new();
        if let Some(s3) = &settings.s3 {
            other_dirs.push(normalized_directory(&s3.work_directory));
        }
        if let Some(registry) = &settings.registry {
            other_dirs.push(normalized_directory(&registry.work_directory));
        }
        if settings.console.enabled && (settings.s3.is_some() || settings.nfs.is_some()) {
            other_dirs.push(normalized_directory(&settings.upload_work_directory()));
        }
        for device in &settings.devices {
            other_dirs.push(normalized_directory(device));
        }
        for approval in settings.approval_directories() {
            other_dirs.push(normalized_directory(approval));
        }
        for other in &other_dirs {
            if paths_overlap(&shard_dir, other) || paths_overlap(&catchup_dir, other) {
                return Err(Error::InvalidArgument(
                    "replication directories must not overlap device, approval, or service work directories",
                ));
            }
        }

        if self.peers.len() >= MAX_REPLICATION_TARGETS {
            return Err(Error::InvalidArgument(
                "replication peer count exceeds MAX_REPLICATION_TARGETS",
            ));
        }
        let quorum_peers = self.peers.iter().filter(|peer| peer.quorum).count();
        if 1 + quorum_peers > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "Tier 1 quorum group exceeds MAX_REPLICAS_PER_GROUP",
            ));
        }

        let mut seen_replicas = BTreeSet::from([self.replica_id]);
        let mut seen_quorum_nodes = BTreeSet::from([self.node.as_str()]);
        let mut seen_pools = BTreeSet::<&str>::new();
        for peer in &self.peers {
            peer.replica_id.validate()?;
            if !seen_replicas.insert(peer.replica_id) {
                return Err(Error::InvalidArgument(
                    "duplicate or local replica_id in replication peers",
                ));
            }
            if !valid_domain_id(&peer.node)
                || peer.rack.as_deref().is_some_and(|r| !valid_domain_id(r))
            {
                return Err(Error::InvalidArgument(
                    "invalid replication peer node or rack identifier",
                ));
            }
            if peer.quorum && !seen_quorum_nodes.insert(peer.node.as_str()) {
                return Err(Error::InvalidArgument(
                    "Tier 1 quorum peers must occupy distinct failure-domain nodes",
                ));
            }
            validate_backing_devices(&peer.backing_devices)?;
            if let Some(pool_hex) = &peer.pool {
                validate_pool_hex(pool_hex)?;
                if !seen_pools.insert(pool_hex.as_str()) {
                    return Err(Error::InvalidArgument(
                        "duplicate explicit pool identifier in replication peers",
                    ));
                }
            }
            if peer.address.port() == 0
                || peer.address.ip().is_unspecified()
                || peer.address.ip().is_multicast()
                || (!peer.address.ip().is_loopback() && peer.effective_tls(self).is_none())
                || !valid_path(peer.effective_token_file(self))
            {
                return Err(Error::InvalidArgument(
                    "invalid replication peer address or missing mTLS for non-loopback peer",
                ));
            }
            if let Some(tls) = &peer.tls {
                tls.validate()?;
            }
            if peer.capacity_bytes == 0
                || peer.unavailable_bytes > peer.capacity_bytes
                || !(1..=100).contains(&peer.weight)
            {
                return Err(Error::InvalidArgument(
                    "invalid replication peer capacity or weight bounds",
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn synthetic_peer_pool_id(replica: ReplicaId) -> String {
    let mut input = [0u8; 39];
    input[..23].copy_from_slice(b"gamja/repl/peer-pool/v1");
    input[23..].copy_from_slice(&replica.0);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&ChunkId::from_bytes(&input).0[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn read_token_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidArgument(
            "replication RPC token file exceeds bound",
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::InvalidArgument("replication RPC token must be UTF-8"))?;
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn read_pem_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_PEM_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > MAX_PEM_BYTES {
        return Err(Error::InvalidArgument(
            "replication TLS credential PEM size is invalid",
        ));
    }
    Ok(raw)
}

fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn valid_domain_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_backing_devices(devices: &[String]) -> Result<()> {
    if devices.len() > MAX_BACKING_DEVICES {
        return Err(Error::InvalidArgument(
            "replication backing_devices exceeds bound",
        ));
    }
    let mut seen = BTreeSet::new();
    for dev in devices {
        if !valid_domain_id(dev) || !seen.insert(dev.as_str()) {
            return Err(Error::InvalidArgument(
                "invalid or duplicate replication backing device identifier",
            ));
        }
    }
    Ok(())
}

fn validate_pool_hex(raw: &str) -> Result<()> {
    if raw.len() != 32
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || raw.bytes().all(|b| b == b'0')
    {
        return Err(Error::InvalidArgument(
            "replication peer pool must be 32 nonzero lowercase hex digits",
        ));
    }
    Ok(())
}
