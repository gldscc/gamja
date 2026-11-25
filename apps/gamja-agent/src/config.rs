//! `gamja-agent` configuration: TOML + typed environment overrides (zero implicit formatting).

use crate::block::ColdSettings;
use contracts::replication::{
    AuthorityTerm, ErasureScheme, MAX_REPLICAS_PER_GROUP, MAX_SEGMENT_BYTES, ReconcilePolicy,
    ReplicaGroupId, ReplicaId, ReplicaRole,
};
use model::{ChunkId, Error, Result};
use placement::replication::MAX_REPLICATION_TARGETS;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{
    BootstrapConfig, BootstrapMode, ClientConfig, ReplicationClient, pki::DEFAULT_RENEW_BEFORE_SECS,
};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_TOKEN_BYTES: usize = 1026;
const MAX_PEM_BYTES: usize = 128 * 1024;
const MIN_CATCHUP_BYTES: u64 = 64 * 1024;
const MAX_CATCHUP_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MIN_RPC_TIMEOUT_MS: u64 = 100;
const MAX_RPC_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_PEER_CAPACITY_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const MAX_BACKING_DEVICES: usize = 64;

fn default_node_id() -> String {
    "gamja-agent".to_owned()
}
fn default_rpc_bind() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 7000))
}
fn default_metrics_bind() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}
const fn default_workers() -> usize {
    4
}
const fn default_drain_secs() -> u64 {
    30
}
const fn default_heartbeat_ms() -> u64 {
    5_000
}
const fn default_small_threshold() -> usize {
    pool::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES
}
const fn default_true() -> bool {
    true
}
const fn default_term() -> u64 {
    1
}
const fn default_max_catchup_bytes() -> u64 {
    pool::replication::DEFAULT_MAX_CATCHUP_BYTES
}
const fn default_rpc_timeout_ms() -> u64 {
    DEFAULT_RPC_TIMEOUT_MS
}
const fn default_peer_capacity_bytes() -> u64 {
    DEFAULT_PEER_CAPACITY_BYTES
}
const fn default_peer_weight() -> u8 {
    1
}
const fn default_gc_interval_secs() -> u64 {
    60
}
const fn default_gc_bandwidth_mib_s() -> u64 {
    64
}
const fn default_gc_snapshot_pin_ttl_secs() -> u64 {
    volume::DEFAULT_SNAPSHOT_PIN_TTL.as_secs()
}
const fn default_gc_high_pressure_pin_ttl_secs() -> u64 {
    volume::DEFAULT_HIGH_PRESSURE_PIN_TTL.as_secs()
}
const fn default_ec_auto_seal_interval_secs() -> u64 {
    60
}
const fn default_ec_auto_seal_bandwidth_mib_s() -> u64 {
    64
}
const fn default_ec_orphan_grace_secs() -> u64 {
    pool::replication::DEFAULT_ORPHAN_GRACE_WINDOW_MS / 1000
}
const fn default_ec_orphan_scrub_interval_secs() -> u64 {
    60
}

/// Tier 2 asynchronous erasure auto-sealing & orphan shard GC configuration (`[ec]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EcSettings {
    /// Enable asynchronous background Tier 2 auto-sealing of closed immutable segments.
    /// Automatically skips cleanly with zero errors when healthy disjoint domains are insufficient.
    #[serde(default = "default_true")]
    pub auto_seal_enabled: bool,
    /// Periodic background auto-sealing sweep interval in seconds (`0` disables timer).
    #[serde(default = "default_ec_auto_seal_interval_secs")]
    pub auto_seal_interval_secs: u64,
    /// Maximum background auto-sealing bandwidth ceiling in MiB/s.
    #[serde(default = "default_ec_auto_seal_bandwidth_mib_s")]
    pub auto_seal_bandwidth_mib_s: u64,
    /// Grace window in seconds before deleting obsolete remote or aged local orphan shards.
    #[serde(default = "default_ec_orphan_grace_secs")]
    pub orphan_grace_secs: u64,
    /// Periodic background orphan shard sweep & local reverse-scrub interval in seconds (`0` disables timer).
    #[serde(default = "default_ec_orphan_scrub_interval_secs")]
    pub orphan_scrub_interval_secs: u64,
}

impl Default for EcSettings {
    fn default() -> Self {
        Self {
            auto_seal_enabled: true,
            auto_seal_interval_secs: default_ec_auto_seal_interval_secs(),
            auto_seal_bandwidth_mib_s: default_ec_auto_seal_bandwidth_mib_s(),
            orphan_grace_secs: default_ec_orphan_grace_secs(),
            orphan_scrub_interval_secs: default_ec_orphan_scrub_interval_secs(),
        }
    }
}

impl EcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.auto_seal_interval_secs > 86_400
            || !(1..=4096).contains(&self.auto_seal_bandwidth_mib_s)
            || self.orphan_grace_secs > 86_400
            || self.orphan_scrub_interval_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent Tier 2 EC auto-seal or orphan GC settings",
            ));
        }
        Ok(())
    }

    pub const fn auto_seal_max_bytes_per_sec(&self) -> u64 {
        self.auto_seal_bandwidth_mib_s.saturating_mul(1024 * 1024)
    }

    pub const fn orphan_grace_ms(&self) -> u64 {
        self.orphan_grace_secs.saturating_mul(1000)
    }
}

/// Online background GC & snapshot pin starvation guard configuration (`[gc]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GcSettings {
    /// Periodic background GC sweep interval in seconds (`0` disables timer; RPC stays enabled).
    #[serde(default = "default_gc_interval_secs")]
    pub interval_secs: u64,
    /// Maximum background compaction bandwidth ceiling in MiB/s.
    #[serde(default = "default_gc_bandwidth_mib_s")]
    pub bandwidth_mib_s: u64,
    /// Snapshot pin TTL in seconds under normal disk usage (`< 90%`).
    #[serde(default = "default_gc_snapshot_pin_ttl_secs")]
    pub snapshot_pin_ttl_secs: u64,
    /// Tightened snapshot pin TTL in seconds under high disk usage (`>= 90%`).
    #[serde(default = "default_gc_high_pressure_pin_ttl_secs")]
    pub high_pressure_pin_ttl_secs: u64,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            interval_secs: default_gc_interval_secs(),
            bandwidth_mib_s: default_gc_bandwidth_mib_s(),
            snapshot_pin_ttl_secs: default_gc_snapshot_pin_ttl_secs(),
            high_pressure_pin_ttl_secs: default_gc_high_pressure_pin_ttl_secs(),
        }
    }
}

impl GcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.interval_secs > 86_400
            || !(1..=4096).contains(&self.bandwidth_mib_s)
            || !(1..=86_400).contains(&self.snapshot_pin_ttl_secs)
            || self.high_pressure_pin_ttl_secs == 0
            || self.high_pressure_pin_ttl_secs > self.snapshot_pin_ttl_secs
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent online GC settings",
            ));
        }
        Ok(())
    }

    pub fn to_online_gc_config(&self) -> pool::gc::OnlineGcConfig {
        pool::gc::OnlineGcConfig {
            max_bytes_per_sec: self.bandwidth_mib_s.saturating_mul(1024 * 1024),
            snapshot_pin_ttl: Duration::from_secs(self.snapshot_pin_ttl_secs),
            high_pressure_pin_ttl: Duration::from_secs(self.high_pressure_pin_ttl_secs),
            ..pool::gc::OnlineGcConfig::default()
        }
    }
}

/// Storage engine tuning parameters for `gamja-agent`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    #[serde(default = "default_small_threshold")]
    pub small_object_threshold_bytes: usize,
    #[serde(default)]
    pub coordinated_io: bool,
    #[serde(default)]
    pub journal_wait_ms: u64,
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            small_object_threshold_bytes: default_small_threshold(),
            coordinated_io: false,
            journal_wait_ms: 0,
        }
    }
}

/// Optional memory/cache limit overrides (auto-sized from system memory when omitted).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryLimits {
    pub memory_bytes: Option<usize>,
    pub cache_bytes: Option<usize>,
    pub max_read_views: Option<usize>,
    pub max_write_waiters: Option<usize>,
    pub max_write_operations: Option<usize>,
    pub max_write_bytes: Option<usize>,
    pub max_result_bytes: Option<usize>,
    pub max_transfer_bytes: Option<usize>,
}

impl MemoryLimits {
    pub fn build(&self) -> Result<volume::Limits> {
        let mut limits = match self.memory_bytes {
            Some(bytes) => volume::Limits::for_memory_budget(bytes)?,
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

/// Cluster-mode enrollment and discovery settings (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub controller_seeds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<String>,
    pub pki_dir: PathBuf,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    #[serde(default = "default_renew_before")]
    pub renew_before_secs: u64,
}

const fn default_renew_before() -> u64 {
    DEFAULT_RENEW_BEFORE_SECS
}

/// Optional root NFS dataset seeded into the agent catalog.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NfsRootConfig {
    pub dataset: u64,
    #[serde(default)]
    pub create: bool,
    #[serde(default)]
    pub read_only: bool,
    pub root_mode: Option<u32>,
    pub root_uid: Option<u32>,
    pub root_gid: Option<u32>,
}

/// Block owner shard settings mounted on `:7000` (`/v1/block*`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlockConfig {
    #[serde(default)]
    pub shard: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_writer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold: Option<ColdSettings>,
    #[serde(default)]
    pub standalone_attachment_recovery: bool,
}

/// Replication role for a node participating in 2-Tier Asymmetric Replication.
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

/// Peer replica descriptor for Tier 1 quorum + Tier 2 EC shard placement.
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
    #[serde(default = "default_true")]
    pub quorum: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
    #[serde(default = "default_peer_capacity_bytes")]
    pub capacity_bytes: u64,
    #[serde(default)]
    pub unavailable_bytes: u64,
    #[serde(default = "default_peer_weight")]
    pub weight: u8,
    #[serde(default)]
    pub draining: bool,
    #[serde(default)]
    pub unhealthy: bool,
}

impl ReplicationPeer {
    pub fn pool_id_hex(&self) -> String {
        self.pool
            .clone()
            .unwrap_or_else(|| synthetic_peer_pool_id(self.replica_id))
    }

    pub fn connect(
        &self,
        timeout: Duration,
        tls: Option<(&[u8], &[u8], &[u8])>,
        bearer: Option<&str>,
    ) -> Result<ReplicationClient> {
        let mut config = if let Some(tok) = bearer {
            ClientConfig::new(self.address, tok)
        } else {
            ClientConfig::mtls(self.address)
        };
        config.timeout = timeout;
        config.max_stream_bytes = MAX_SEGMENT_BYTES;
        if let Some((ca, cert, key)) = tls {
            ReplicationClient::with_tls(self.replica_id, config, ca, cert, key)
        } else {
            ReplicationClient::with_config(self.replica_id, config)
        }
    }
}

/// Optional 2-Tier Asymmetric Replication configuration (`[replication]`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationConfig {
    pub replica_id: ReplicaId,
    pub group_id: ReplicaGroupId,
    pub role: ReplicationRole,
    #[serde(default = "default_term")]
    pub term: u64,
    pub shard_directory: PathBuf,
    pub catchup_directory: PathBuf,
    #[serde(default = "default_max_catchup_bytes")]
    pub max_catchup_bytes: u64,
    #[serde(default = "default_rpc_timeout_ms")]
    pub rpc_timeout_ms: u64,
    #[serde(default)]
    pub backing_devices: Vec<String>,
    #[serde(default)]
    pub peers: Vec<ReplicationPeer>,
    #[serde(default)]
    pub erasure: ErasureScheme,
    #[serde(default)]
    pub reconcile: ReconcilePolicy,
}

impl ReplicationConfig {
    pub fn rpc_timeout(&self) -> Duration {
        Duration::from_millis(self.rpc_timeout_ms)
    }

    fn resolve_paths(&mut self, base: &Path) {
        self.shard_directory = resolve(base, &self.shard_directory);
        self.catchup_directory = resolve(base, &self.catchup_directory);
    }

    fn validate(
        &self,
        node_id: &str,
        rack: &str,
        has_tls: bool,
        devices: &[PathBuf],
    ) -> Result<()> {
        self.replica_id.validate()?;
        self.group_id.validate()?;
        if !valid_domain_id(node_id) || (!rack.is_empty() && !valid_domain_id(rack)) {
            return Err(Error::InvalidArgument(
                "invalid replication node_id or rack identifier",
            ));
        }
        validate_backing_devices(&self.backing_devices)?;
        if self.role == ReplicationRole::Primary {
            AuthorityTerm(self.term).validate()?;
        }
        if !valid_path(&self.shard_directory) || !valid_path(&self.catchup_directory) {
            return Err(Error::InvalidArgument(
                "invalid replication shard or catchup directory path",
            ));
        }
        if !(MIN_CATCHUP_BYTES..=MAX_CATCHUP_BYTES).contains(&self.max_catchup_bytes)
            || !(MIN_RPC_TIMEOUT_MS..=MAX_RPC_TIMEOUT_MS).contains(&self.rpc_timeout_ms)
        {
            return Err(Error::InvalidArgument(
                "replication catchup budget or RPC timeout out of bounds",
            ));
        }
        self.erasure.validate()?;
        self.reconcile.validate()?;

        let shard_dir = normalize_path(&self.shard_directory);
        let catchup_dir = normalize_path(&self.catchup_directory);
        if paths_overlap(&shard_dir, &catchup_dir) {
            return Err(Error::InvalidArgument(
                "replication shard_directory and catchup_directory must not overlap",
            ));
        }
        for dev in devices {
            let other = normalize_path(dev);
            if paths_overlap(&shard_dir, &other) || paths_overlap(&catchup_dir, &other) {
                return Err(Error::InvalidArgument(
                    "replication directories must not overlap storage device paths",
                ));
            }
        }
        if self.peers.len() >= MAX_REPLICATION_TARGETS {
            return Err(Error::InvalidArgument(
                "replication peer count exceeds MAX_REPLICATION_TARGETS",
            ));
        }
        let quorum_peers = self.peers.iter().filter(|p| p.quorum).count();
        if 1 + quorum_peers > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "Tier 1 quorum group exceeds MAX_REPLICAS_PER_GROUP",
            ));
        }
        let mut seen_replicas = BTreeSet::from([self.replica_id]);
        let mut seen_quorum_nodes = BTreeSet::from([node_id]);
        for peer in &self.peers {
            peer.replica_id.validate()?;
            if !seen_replicas.insert(peer.replica_id) {
                return Err(Error::InvalidArgument("duplicate replica_id in peers"));
            }
            if !valid_domain_id(&peer.node)
                || peer.rack.as_deref().is_some_and(|r| !valid_domain_id(r))
            {
                return Err(Error::InvalidArgument("invalid peer node or rack"));
            }
            if peer.quorum && !seen_quorum_nodes.insert(peer.node.as_str()) {
                return Err(Error::InvalidArgument(
                    "Tier 1 quorum peers must occupy distinct failure-domain nodes",
                ));
            }
            validate_backing_devices(&peer.backing_devices)?;
            if peer.address.port() == 0
                || peer.address.ip().is_unspecified()
                || peer.address.ip().is_multicast()
                || (!peer.address.ip().is_loopback() && !has_tls)
            {
                return Err(Error::InvalidArgument(
                    "invalid peer address or missing mTLS for non-loopback peer",
                ));
            }
            if peer.capacity_bytes == 0
                || peer.unavailable_bytes > peer.capacity_bytes
                || !(1..=100).contains(&peer.weight)
            {
                return Err(Error::InvalidArgument(
                    "invalid peer capacity or weight bounds",
                ));
            }
        }
        Ok(())
    }
}

/// Top-level `gamja-agent` configuration.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub rack: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replica_id: Option<ReplicaId>,
    pub devices: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_directory: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_pool_id: Option<String>,
    #[serde(default = "default_rpc_bind")]
    pub rpc_bind: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_addr: Option<String>,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_interval_ms: u64,
    #[serde(default)]
    pub limits: MemoryLimits,
    #[serde(default)]
    pub storage: StorageSettings,
    #[serde(default)]
    pub gc: GcSettings,
    #[serde(default)]
    pub ec: EcSettings,
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default)]
    pub join_candidates: Vec<PathBuf>,
    /// Optional Cluster Mode (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<ClusterConfig>,
    /// Optional standalone static mTLS directory (`ca.crt`, `tls.crt`, `tls.key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    /// Optional loopback bearer token (standalone single-node dev / direct mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Optional path to a file holding the loopback bearer token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Allow `PeerRole::Console` to invoke `/v1/agent/admin` in direct standalone mode.
    #[serde(default)]
    pub allow_console_admin: bool,
    #[serde(default = "default_true")]
    pub buckets_enabled: bool,
    #[serde(default = "default_true")]
    pub shares_enabled: bool,
    #[serde(default)]
    pub buckets: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_root: Option<NfsRootConfig>,
    #[serde(default)]
    pub block: Option<BlockConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replication: Option<ReplicationConfig>,
}

impl AgentConfig {
    /// Load TOML config from `path`, resolve relative paths, apply env overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument("agent config exceeds 256 KiB"));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("agent config must be valid UTF-8"))?;
        let mut cfg: Self = toml::from_str(text)
            .map_err(|_| Error::InvalidArgument("invalid gamja-agent TOML configuration"))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        cfg.resolve_paths(base);
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Build configuration solely from environment variables (for Docker Compose / K8s / E2E).
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic env-only constructor for unit testing.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self {
            node_id: default_node_id(),
            rack: String::new(),
            replica_id: None,
            devices: Vec::new(),
            approval_directory: None,
            expected_pool_id: None,
            rpc_bind: default_rpc_bind(),
            advertise_addr: None,
            metrics_bind: default_metrics_bind(),
            heartbeat_interval_ms: default_heartbeat_ms(),
            limits: MemoryLimits::default(),
            storage: StorageSettings::default(),
            gc: GcSettings::default(),
            ec: EcSettings::default(),
            max_blocking_workers: default_workers(),
            drain_timeout_seconds: default_drain_secs(),
            join_candidates: Vec::new(),
            cluster: None,
            tls_dir: None,
            token: None,
            token_file: None,
            allow_console_admin: false,
            buckets_enabled: true,
            shares_enabled: true,
            buckets: BTreeMap::new(),
            nfs_root: None,
            block: Some(BlockConfig::default()),
            replication: None,
        };
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn resolve_paths(&mut self, base: &Path) {
        for dev in &mut self.devices {
            *dev = resolve(base, dev);
        }
        if let Some(dir) = &mut self.approval_directory {
            *dir = resolve(base, dir);
        }
        for candidate in &mut self.join_candidates {
            *candidate = resolve(base, candidate);
        }
        if let Some(dir) = &mut self.tls_dir {
            *dir = resolve(base, dir);
        }
        if let Some(tok) = &mut self.token_file {
            *tok = resolve(base, tok);
        }
        if let Some(cluster) = &mut self.cluster {
            cluster.pki_dir = resolve(base, &cluster.pki_dir);
        }
        if let Some(repl) = &mut self.replication {
            repl.resolve_paths(base);
        }
    }

    fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = non_empty(&get, "GAMJA_NODE_ID").or_else(|| non_empty(&get, "HOSTNAME")) {
            self.node_id = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_RACK") {
            self.rack = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_REPLICA_ID") {
            self.replica_id = Some(ReplicaId(parse_hex16(&v)?));
        }
        if let Some(v) =
            non_empty(&get, "GAMJA_DEVICES").or_else(|| non_empty(&get, "GAMJA_DEVICE"))
        {
            self.devices = v
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_APPROVAL_DIR") {
            self.approval_directory = Some(PathBuf::from(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_EXPECTED_POOL_ID") {
            self.expected_pool_id = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_BIND") {
            self.rpc_bind = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT_BIND"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_ADVERTISE") {
            self.advertise_addr = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_METRICS_BIND") {
            if matches!(v.as_str(), "off" | "none" | "disabled") {
                self.metrics_bind = None;
            } else {
                self.metrics_bind = Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND"))?,
                );
            }
        }
        if let Some(v) = non_empty(&get, "GAMJA_HEARTBEAT_INTERVAL_MS") {
            self.heartbeat_interval_ms = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_HEARTBEAT_INTERVAL_MS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_MEMORY_BYTES") {
            self.limits.memory_bytes = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_MEMORY_BYTES"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_MAX_BLOCKING_WORKERS") {
            self.max_blocking_workers = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_MAX_BLOCKING_WORKERS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_DRAIN_TIMEOUT_SECS") {
            self.drain_timeout_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_DRAIN_TIMEOUT_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_GC_INTERVAL_SECS") {
            self.gc.interval_secs = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_GC_INTERVAL_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_GC_BANDWIDTH_MIB_S") {
            self.gc.bandwidth_mib_s = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_GC_BANDWIDTH_MIB_S"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_GC_SNAPSHOT_PIN_TTL_SECS") {
            self.gc.snapshot_pin_ttl_secs = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_GC_SNAPSHOT_PIN_TTL_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS") {
            self.gc.high_pressure_pin_ttl_secs = v.parse().map_err(|_| {
                Error::InvalidArgument("invalid GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS")
            })?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_EC_AUTO_SEAL_ENABLED") {
            self.ec.auto_seal_enabled = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_EC_AUTO_SEAL_INTERVAL_SECS") {
            self.ec.auto_seal_interval_secs = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_EC_AUTO_SEAL_INTERVAL_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S") {
            self.ec.auto_seal_bandwidth_mib_s = v.parse().map_err(|_| {
                Error::InvalidArgument("invalid GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S")
            })?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_EC_ORPHAN_GRACE_SECS") {
            self.ec.orphan_grace_secs = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_EC_ORPHAN_GRACE_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS") {
            self.ec.orphan_scrub_interval_secs = v.parse().map_err(|_| {
                Error::InvalidArgument("invalid GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS")
            })?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_JOIN_CANDIDATES") {
            self.join_candidates = v
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_TLS_DIR") {
            self.tls_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_TOKEN") {
            self.token = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_TOKEN_FILE") {
            self.token_file = Some(PathBuf::from(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_AGENT_ALLOW_CONSOLE_ADMIN") {
            self.allow_console_admin = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_BUCKETS") {
            for entry in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (name, ds) = entry.split_once('=').ok_or(Error::InvalidArgument(
                    "GAMJA_BUCKETS entries must be <name>=<dataset_id>",
                ))?;
                let id = ds
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument("invalid bucket dataset id"))?;
                self.buckets.insert(name.trim().to_owned(), id);
            }
        }
        if let Some(v) = non_empty(&get, "GAMJA_NFS_DATASET") {
            let dataset = v
                .parse::<u64>()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_DATASET"))?;
            let create = non_empty(&get, "GAMJA_NFS_CREATE")
                .map(|b| parse_bool(&b))
                .transpose()?
                .unwrap_or(true);
            let read_only = non_empty(&get, "GAMJA_NFS_READ_ONLY")
                .map(|b| parse_bool(&b))
                .transpose()?
                .unwrap_or(false);
            let root_mode = non_empty(&get, "GAMJA_NFS_ROOT_MODE")
                .map(|m| {
                    u32::from_str_radix(m.trim_start_matches("0o"), 8)
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_ROOT_MODE"))
                })
                .transpose()?;
            let root_uid = non_empty(&get, "GAMJA_NFS_ROOT_UID")
                .map(|u| {
                    u.parse::<u32>()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_ROOT_UID"))
                })
                .transpose()?;
            let root_gid = non_empty(&get, "GAMJA_NFS_ROOT_GID")
                .map(|g| {
                    g.parse::<u32>()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_NFS_ROOT_GID"))
                })
                .transpose()?;
            self.nfs_root = Some(NfsRootConfig {
                dataset,
                create,
                read_only,
                root_mode,
                root_uid,
                root_gid,
            });
        }
        if let Some(v) = non_empty(&get, "GAMJA_BLOCK_SHARD") {
            let shard = v
                .parse::<u32>()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_BLOCK_SHARD"))?;
            let block = self.block.get_or_insert_with(BlockConfig::default);
            block.shard = shard;
        }
        if let Some(v) = non_empty(&get, "GAMJA_BLOCK_WRITER") {
            let block = self.block.get_or_insert_with(BlockConfig::default);
            block.local_writer = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_BLOCK_ADMIN_ID") {
            let block = self.block.get_or_insert_with(BlockConfig::default);
            block.admin_identity = Some(v);
        }
        if non_empty(&get, "GAMJA_CONTROLLER").is_some() {
            let boot = BootstrapConfig::from_env_with(&get)?;
            if let BootstrapMode::Cluster {
                controller_seeds,
                join_token,
                pki_dir,
                node_id,
                dns_names,
                ip_addrs,
                renew_before_secs,
                ..
            } = boot.mode
            {
                self.node_id = node_id;
                self.cluster = Some(ClusterConfig {
                    controller_seeds,
                    join_token: join_token.map(|t| t.to_string()),
                    pki_dir,
                    dns_names,
                    ip_addrs,
                    renew_before_secs,
                });
            }
        }
        Ok(())
    }

    pub fn has_tls(&self) -> bool {
        self.cluster.is_some() || self.tls_dir.is_some()
    }

    pub fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(parse_hex16)
            .transpose()
    }

    pub fn read_bearer_token(&self) -> Result<Option<Zeroizing<String>>> {
        if let Some(token) = &self.token {
            return Ok(Some(Zeroizing::new(token.clone())));
        }
        if let Some(path) = &self.token_file {
            return Ok(Some(read_token_file(path)?));
        }
        Ok(None)
    }

    pub fn read_static_tls(&self) -> Result<Option<StaticTlsPem>> {
        let Some(dir) = &self.tls_dir else {
            return Ok(None);
        };
        Ok(Some(StaticTlsPem {
            ca: read_pem_file(&dir.join("ca.crt"))?,
            cert: read_pem_file(&dir.join("tls.crt"))?,
            key: read_pem_file(&dir.join("tls.key"))?,
        }))
    }

    pub fn build_bootstrap_config(&self) -> Result<Option<BootstrapConfig>> {
        let Some(cluster) = &self.cluster else {
            return Ok(None);
        };
        let mut ip_addrs = cluster.ip_addrs.clone();
        if !self.rpc_bind.ip().is_unspecified() {
            let ip_str = self.rpc_bind.ip().to_string();
            if !ip_addrs.contains(&ip_str) {
                ip_addrs.push(ip_str);
            }
        }
        if ip_addrs.is_empty() {
            ip_addrs.push("127.0.0.1".to_owned());
        }
        Ok(Some(BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: cluster.controller_seeds.clone(),
                join_token: cluster
                    .join_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.clone())),
                pki_dir: cluster.pki_dir.clone(),
                node_id: self.node_id.clone(),
                dns_names: cluster.dns_names.clone(),
                ip_addrs,
                renew_before_secs: cluster.renew_before_secs,
                discover_wait_ms: 5_000,
                background_poll_interval: Duration::from_secs(5),
            },
        }))
    }

    pub fn validate(&self) -> Result<()> {
        transport::pki::validate_node_id(&self.node_id)?;
        if !self.rack.is_empty() && !valid_domain_id(&self.rack) {
            return Err(Error::InvalidArgument("invalid rack identifier"));
        }
        if let Some(id) = self.replica_id {
            id.validate()?;
        }
        self.expected_group()?;
        self.limits.build()?;
        self.gc.validate()?;
        self.ec.validate()?;
        if self.devices.is_empty()
            || self.devices.len() > 32
            || self.devices.iter().collect::<BTreeSet<_>>().len() != self.devices.len()
        {
            return Err(Error::InvalidArgument(
                "gamja-agent requires 1..=32 distinct device/image paths",
            ));
        }
        if self.max_blocking_workers == 0
            || self.max_blocking_workers > 16
            || !(5..=600).contains(&self.drain_timeout_seconds)
            || !(100..=60_000).contains(&self.heartbeat_interval_ms)
            || self.storage.small_object_threshold_bytes > pool::blob::MAX_SMALL_BYTES
            || self.storage.journal_wait_ms > 2000
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent worker, drain, heartbeat, or storage settings",
            ));
        }
        if self.cluster.is_some() && self.tls_dir.is_some() {
            return Err(Error::InvalidArgument(
                "cluster mode (GAMJA_CONTROLLER) and static tls_dir are mutually exclusive",
            ));
        }
        if self.rpc_bind.ip().is_multicast() {
            return Err(Error::InvalidArgument("rpc_bind cannot be multicast"));
        }
        if !self.has_tls() {
            if !self.rpc_bind.ip().is_loopback() {
                return Err(Error::InvalidArgument(
                    "non-loopback gamja-agent rpc_bind requires mTLS (GAMJA_CONTROLLER or GAMJA_TLS_DIR)",
                ));
            }
            if self.token.is_none() && self.token_file.is_none() {
                return Err(Error::InvalidArgument(
                    "loopback plaintext gamja-agent requires token or token_file (GAMJA_AGENT_TOKEN)",
                ));
            }
        }
        if let Some(cluster) = &self.cluster {
            if cluster.controller_seeds.is_empty() {
                return Err(Error::InvalidArgument(
                    "cluster.controller_seeds must not be empty",
                ));
            }
            if !cluster.pki_dir.is_absolute() {
                return Err(Error::InvalidArgument(
                    "cluster.pki_dir must be an absolute path",
                ));
            }
            for ip in &cluster.ip_addrs {
                ip.parse::<IpAddr>()
                    .map_err(|_| Error::InvalidArgument("invalid IP in cluster.ip_addrs"))?;
            }
        }
        if let Some(dir) = &self.tls_dir
            && !dir.is_absolute()
        {
            return Err(Error::InvalidArgument("tls_dir must be an absolute path"));
        }
        if self.buckets.len() > 128 || self.buckets.values().any(|&d| d == u64::MAX) {
            return Err(Error::InvalidArgument("invalid seeded bucket table"));
        }
        if let Some(nfs) = &self.nfs_root
            && (nfs.dataset == u64::MAX || nfs.root_mode.is_some_and(|m| m > 0o7777))
        {
            return Err(Error::InvalidArgument("invalid nfs_root settings"));
        }
        if let Some(block) = &self.block {
            if let Some(writer) = &block.local_writer {
                parse_hex16(writer)?;
            }
            if let Some(admin) = &block.admin_identity {
                parse_hex16(admin)?;
            }
            if let Some(cold) = &block.cold {
                cold.resolve()?;
            }
        }
        if let Some(repl) = &self.replication {
            repl.validate(&self.node_id, &self.rack, self.has_tls(), &self.devices)?;
        }
        if let Some(metrics_bind) = self.metrics_bind
            && metrics_bind.port() != 0
            && self.rpc_bind.port() != 0
            && metrics_bind.port() == self.rpc_bind.port()
            && (metrics_bind.ip() == self.rpc_bind.ip()
                || metrics_bind.ip().is_unspecified()
                || self.rpc_bind.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "rpc_bind and metrics_bind cannot share a port",
            ));
        }
        if self.join_candidates.len() > 32
            || self.join_candidates.iter().collect::<BTreeSet<_>>().len()
                != self.join_candidates.len()
        {
            return Err(Error::InvalidArgument("invalid join_candidates list"));
        }
        Ok(())
    }
}

pub struct StaticTlsPem {
    pub ca: Zeroizing<Vec<u8>>,
    pub cert: Zeroizing<Vec<u8>>,
    pub key: Zeroizing<Vec<u8>>,
}

pub fn parse_hex16(raw: &str) -> Result<[u8; 16]> {
    if raw.len() != 32 || !raw.is_ascii() {
        return Err(Error::InvalidArgument(
            "16-byte identity must be 32 hexadecimal characters",
        ));
    }
    let mut out = [0u8; 16];
    let (chunks, _) = raw.as_bytes().as_chunks::<2>();
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let s = std::str::from_utf8(chunk)
            .map_err(|_| Error::InvalidArgument("invalid hexadecimal identity"))?;
        *slot = u8::from_str_radix(s, 16)
            .map_err(|_| Error::InvalidArgument("invalid hexadecimal identity"))?;
    }
    if out == [0u8; 16] {
        return Err(Error::InvalidArgument("16-byte identity must be nonzero"));
    }
    Ok(out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn derive_replica_id(pool_id: [u8; 16], node_id: &str) -> ReplicaId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/agent/replica-id/v1");
    hasher.update(&pool_id);
    hasher.update(node_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    ReplicaId(out)
}

fn synthetic_peer_pool_id(replica: ReplicaId) -> String {
    let mut input = [0u8; 39];
    input[..23].copy_from_slice(b"gamja/repl/peer-pool/v1");
    input[23..].copy_from_slice(&replica.0);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&ChunkId::from_bytes(&input).0[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    encode_hex(&bytes)
}

fn read_token_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidArgument("RPC token file exceeds bound"));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::InvalidArgument("RPC token file must be UTF-8"))?;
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
        return Err(Error::InvalidArgument("invalid TLS PEM credential size"));
    }
    Ok(raw)
}

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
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
                "invalid or duplicate backing device identifier",
            ));
        }
    }
    Ok(())
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
    }
}
