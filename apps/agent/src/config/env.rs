use super::{
    AgentConfig, BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, NfsRootConfig,
    StorageSettings, default_drain_secs, default_heartbeat_ms, default_metrics_bind,
    default_node_id, default_rpc_bind, default_workers,
    helpers::{non_empty, parse_bool, parse_hex16},
};
use contracts::replication::ReplicaId;
use model::{Error, Result};
use std::{collections::BTreeMap, path::PathBuf};
use transport::{BootstrapConfig, BootstrapMode};

impl AgentConfig {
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

    pub(super) fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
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
        if let Some(v) = non_empty(&get, "GAMJA_SCRUB_INTERVAL_SECS") {
            self.gc.scrub_interval_secs = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_SCRUB_INTERVAL_SECS"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_MEDIA_CLASS") {
            self.storage.media_class = match v.to_ascii_lowercase().as_str() {
                "nvme" => placement::MediaClass::Nvme,
                "ssd" => placement::MediaClass::Ssd,
                "hdd" => placement::MediaClass::Hdd,
                _ => return Err(Error::InvalidArgument("invalid GAMJA_MEDIA_CLASS")),
            };
        }
        if let Some(v) = non_empty(&get, "GAMJA_NVME_SHARDS_PER_DISK") {
            self.storage.nvme_shards_per_disk = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_NVME_SHARDS_PER_DISK"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_SSD_SHARDS_PER_DISK") {
            self.storage.ssd_shards_per_disk = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_SSD_SHARDS_PER_DISK"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_MICROSTORE_ENABLED") {
            self.storage.microstore_shards_enabled = parse_bool(&v)?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_ZONE") {
            self.storage.zone = Some(v);
        }
        if let Some(v) = non_empty(&get, "GAMJA_TIER_ROLE") {
            self.storage.tier_role = Some(match v.to_ascii_lowercase().as_str() {
                "hot" => placement::TierRole::Hot,
                "cold" => placement::TierRole::Cold,
                "hybrid" => placement::TierRole::Hybrid,
                _ => return Err(Error::InvalidArgument("invalid GAMJA_TIER_ROLE")),
            });
        }
        if let Some(v) = non_empty(&get, "GAMJA_PRIMARY_AFFINITY") {
            self.storage.primary_affinity = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_PRIMARY_AFFINITY"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_MAX_CONNECTIONS") {
            self.storage.max_connections = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_MAX_CONNECTIONS"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_MEMTABLE_BUDGET_BYTES") {
            self.storage.memtable_budget_bytes = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_MEMTABLE_BUDGET_BYTES"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_WAL_GROUP_COMMIT_MAX") {
            self.storage.wal_group_commit_max = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_WAL_GROUP_COMMIT_MAX"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_REBUILD_IOPS_CAP") {
            self.storage.rebuild_iops_cap = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_REBUILD_IOPS_CAP"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_SCRUB_IOPS_CAP") {
            self.storage.scrub_iops_cap = Some(
                v.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_SCRUB_IOPS_CAP"))?,
            );
        }
        if let Some(v) = non_empty(&get, "GAMJA_BACKGROUND_WORKER_THREADS") {
            self.storage.background_worker_threads =
                Some(v.parse().map_err(|_| {
                    Error::InvalidArgument("invalid GAMJA_BACKGROUND_WORKER_THREADS")
                })?);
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
}
