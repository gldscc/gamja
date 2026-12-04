use super::{
    domains::{StoragePlacementSettings, StorageZeroKnobOverrides, validate_storage_placement},
    helpers::parse_hex16,
};
use crate::block::ColdSettings;
use contracts::secret::REDACTED;
use gateway_kit::default_true;
use model::{Error, Result};
use pki::DEFAULT_RENEW_BEFORE_SECS;
use placement::{MediaClass, TierRole};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, net::IpAddr, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

const fn default_small_threshold() -> usize {
    pool::DEFAULT_SMALL_OBJECT_THRESHOLD_BYTES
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
const fn default_scrub_interval_secs() -> u64 {
    300
}
const fn default_one_shard() -> usize {
    1
}
const fn default_ec_auto_seal_interval_secs() -> u64 {
    60
}
const fn default_ec_auto_seal_bandwidth_mib_s() -> u64 {
    64
}
const fn default_ec_orphan_grace_secs() -> u64 {
    replication::DEFAULT_ORPHAN_GRACE_WINDOW_MS / 1000
}
const fn default_ec_orphan_scrub_interval_secs() -> u64 {
    60
}
const fn default_renew_before() -> u64 {
    DEFAULT_RENEW_BEFORE_SECS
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
                "invalid gamja-agent Tier 2 EC auto-seal or orphan GC settings".into(),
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
    /// Periodic background `P2` bit-rot scrubber interval in seconds (`0` disables timer).
    #[serde(default = "default_scrub_interval_secs")]
    pub scrub_interval_secs: u64,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            interval_secs: default_gc_interval_secs(),
            bandwidth_mib_s: default_gc_bandwidth_mib_s(),
            snapshot_pin_ttl_secs: default_gc_snapshot_pin_ttl_secs(),
            high_pressure_pin_ttl_secs: default_gc_high_pressure_pin_ttl_secs(),
            scrub_interval_secs: default_scrub_interval_secs(),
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
            || self.scrub_interval_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent online GC or scrub settings".into(),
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

/// Per-disk specification for Micro-Store linear scaling (`[storage.microstore_disks]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MicroStoreDiskSettings {
    pub disk_id: String,
    pub control_path: PathBuf,
    #[serde(default)]
    pub devices: Vec<PathBuf>,
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards_override: Option<usize>,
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
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default = "default_one_shard")]
    pub nvme_shards_per_disk: usize,
    #[serde(default = "default_one_shard")]
    pub ssd_shards_per_disk: usize,
    #[serde(default)]
    pub microstore_shards_enabled: bool,
    #[serde(default)]
    pub microstore_disks: Vec<MicroStoreDiskSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_role: Option<TierRole>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memtable_budget_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_group_commit_max: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_iops_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_iops_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_worker_threads: Option<usize>,
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            small_object_threshold_bytes: default_small_threshold(),
            coordinated_io: false,
            journal_wait_ms: 0,
            media_class: MediaClass::default(),
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
            microstore_shards_enabled: false,
            microstore_disks: Vec::new(),
            zone: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
            max_connections: None,
            memtable_budget_bytes: None,
            wal_group_commit_max: None,
            rebuild_iops_cap: None,
            scrub_iops_cap: None,
            background_worker_threads: None,
        }
    }
}

impl StorageSettings {
    /// Snapshot the placement metadata domain (`media_class`, `zone`, `tier_role`, `labels`, `primary_affinity`).
    pub fn placement(&self) -> StoragePlacementSettings {
        StoragePlacementSettings {
            media_class: self.media_class,
            zone: self.zone.clone(),
            tier_role: self.tier_role,
            labels: self.labels.clone(),
            primary_affinity: self.primary_affinity,
        }
    }

    /// Apply a cohesive [`StoragePlacementSettings`] block.
    pub fn with_placement(mut self, placement: StoragePlacementSettings) -> Self {
        self.media_class = placement.media_class;
        self.zone = placement.zone;
        self.tier_role = placement.tier_role;
        self.labels = placement.labels;
        self.primary_affinity = placement.primary_affinity;
        self
    }

    /// Snapshot the optional explicit Zero-Knob runtime tuning overrides.
    pub const fn zero_knob_overrides(&self) -> StorageZeroKnobOverrides {
        StorageZeroKnobOverrides {
            max_connections: self.max_connections,
            memtable_budget_bytes: self.memtable_budget_bytes,
            wal_group_commit_max: self.wal_group_commit_max,
            rebuild_iops_cap: self.rebuild_iops_cap,
            scrub_iops_cap: self.scrub_iops_cap,
            background_worker_threads: self.background_worker_threads,
        }
    }

    /// Apply a cohesive [`StorageZeroKnobOverrides`] block.
    pub const fn with_zero_knob_overrides(mut self, overrides: StorageZeroKnobOverrides) -> Self {
        self.max_connections = overrides.max_connections;
        self.memtable_budget_bytes = overrides.memtable_budget_bytes;
        self.wal_group_commit_max = overrides.wal_group_commit_max;
        self.rebuild_iops_cap = overrides.rebuild_iops_cap;
        self.scrub_iops_cap = overrides.scrub_iops_cap;
        self.background_worker_threads = overrides.background_worker_threads;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.nvme_shards_per_disk == 0
            || self.nvme_shards_per_disk > 64
            || self.ssd_shards_per_disk == 0
            || self.ssd_shards_per_disk > 64
        {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be within 1..=64".into(),
            ));
        }
        validate_storage_placement(self.zone.as_deref(), self.primary_affinity)?;
        self.zero_knob_overrides().validate()
    }

    /// True when Micro-Store linear scaling beyond single-device `N=1` parity is enabled.
    pub fn uses_microstore_router(&self) -> bool {
        self.microstore_shards_enabled
            || !self.microstore_disks.is_empty()
            || self.nvme_shards_per_disk > 1
            || self.ssd_shards_per_disk > 1
    }

    pub fn build_microstore_config(
        &self,
        approval_root: Option<PathBuf>,
        limits: volume::Limits,
    ) -> pool::MicroStoreConfig {
        pool::MicroStoreConfig {
            approval_root,
            limits,
            nvme_shards_per_disk: self.nvme_shards_per_disk,
            ssd_shards_per_disk: self.ssd_shards_per_disk,
        }
    }

    pub fn resolve_microstore_disks(&self, devices: &[PathBuf]) -> Vec<pool::DiskSpec> {
        if !self.microstore_disks.is_empty() {
            return self
                .microstore_disks
                .iter()
                .map(|d| pool::DiskSpec {
                    disk_id: d.disk_id.clone(),
                    control_path: d.control_path.clone(),
                    devices: d.devices.clone(),
                    media_class: d.media_class,
                    shards_override: d.shards_override,
                })
                .collect();
        }
        devices
            .iter()
            .enumerate()
            .map(|(idx, path)| {
                let mut shards_path = path.as_os_str().to_os_string();
                shards_path.push(".shards");
                let control_path = if self.media_class == MediaClass::Hdd
                    || (self.nvme_shards_per_disk == 1 && self.ssd_shards_per_disk == 1)
                {
                    PathBuf::from(shards_path).join("hdd-000.img")
                } else {
                    path.clone()
                };
                pool::DiskSpec {
                    disk_id: format!("disk-{idx:02}"),
                    control_path,
                    devices: Vec::new(),
                    media_class: self.media_class,
                    shards_override: None,
                }
            })
            .collect()
    }

    pub fn media_class_str(&self) -> &'static str {
        match self.media_class {
            MediaClass::Nvme => "nvme",
            MediaClass::Ssd => "ssd",
            MediaClass::Hdd => "hdd",
        }
    }

    pub fn tier_role_str(&self) -> Option<&'static str> {
        self.tier_role.map(|r| match r {
            TierRole::Hot => "hot",
            TierRole::Cold => "cold",
            TierRole::Hybrid => "hybrid",
        })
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
#[derive(Clone, Deserialize, Serialize)]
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

impl fmt::Debug for ClusterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterConfig")
            .field("controller_seeds", &self.controller_seeds)
            .field("join_token", &self.join_token.as_ref().map(|_| REDACTED))
            .field("pki_dir", &self.pki_dir)
            .field("dns_names", &self.dns_names)
            .field("ip_addrs", &self.ip_addrs)
            .field("renew_before_secs", &self.renew_before_secs)
            .finish()
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if self.controller_seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "cluster.controller_seeds must not be empty".into(),
            ));
        }
        if !self.pki_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "cluster.pki_dir must be an absolute path".into(),
            ));
        }
        for ip in &self.ip_addrs {
            ip.parse::<IpAddr>()
                .map_err(|e| Error::invalid_input("invalid IP in cluster.ip_addrs", e))?;
        }
        Ok(())
    }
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

impl NfsRootConfig {
    pub fn validate(&self) -> Result<()> {
        if self.dataset == u64::MAX || self.root_mode.is_some_and(|m| m > 0o7777) {
            return Err(Error::InvalidArgument("invalid nfs_root settings".into()));
        }
        Ok(())
    }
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

impl BlockConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(writer) = &self.local_writer {
            parse_hex16(writer)?;
        }
        if let Some(admin) = &self.admin_identity {
            parse_hex16(admin)?;
        }
        if let Some(cold) = &self.cold {
            cold.resolve()?;
        }
        Ok(())
    }
}

pub struct StaticTlsPem {
    pub ca: Zeroizing<Vec<u8>>,
    pub cert: Zeroizing<Vec<u8>>,
    pub key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for StaticTlsPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTlsPem")
            .field("ca_len", &self.ca.len())
            .field("cert_len", &self.cert.len())
            .field("key", &REDACTED)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_config_and_static_tls_pem_debug_redact_secrets() {
        let cluster = ClusterConfig {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.cluster.secret.token".into()),
            pki_dir: PathBuf::from("/var/lib/gamja/pki"),
            dns_names: vec!["agent-1".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            renew_before_secs: 600,
        };
        let cluster_dbg = format!("{cluster:?}");
        assert!(cluster_dbg.contains(REDACTED));
        assert!(!cluster_dbg.contains("gjt1.cluster.secret.token"));

        let tls = StaticTlsPem {
            ca: Zeroizing::new(b"CA-CERT".to_vec()),
            cert: Zeroizing::new(b"NODE-CERT".to_vec()),
            key: Zeroizing::new(b"BEGIN PRIVATE KEY SUPER SECRET".to_vec()),
        };
        let tls_dbg = format!("{tls:?}");
        assert!(tls_dbg.contains(REDACTED));
        assert!(!tls_dbg.contains("SUPER SECRET"));
    }
}
