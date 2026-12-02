use super::{
    AgentConfig, AgentDatasetConfig, AgentIdentityConfig, AgentNetworkConfig, AgentSecurityConfig,
    BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, NfsRootConfig,
    StorageSettings, helpers::parse_hex16,
};
use contracts::replication::ReplicaId;
use gateway_kit::EnvReader;
use model::{Error, Result};
use std::path::PathBuf;
use transport::{BootstrapConfig, BootstrapMode};

impl AgentConfig {
    /// Build configuration solely from environment variables (for Docker Compose / K8s / E2E).
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic env-only constructor for unit testing.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let identity = AgentIdentityConfig::default();
        let network = AgentNetworkConfig::default();
        let security = AgentSecurityConfig::default();
        let datasets = AgentDatasetConfig::default();
        let mut cfg = Self {
            node_id: identity.node_id,
            rack: identity.rack,
            replica_id: identity.replica_id,
            devices: datasets.devices,
            approval_directory: datasets.approval_directory,
            expected_pool_id: identity.expected_pool_id,
            rpc_bind: network.rpc_bind,
            advertise_addr: network.advertise_addr,
            metrics_bind: network.metrics_bind,
            heartbeat_interval_ms: network.heartbeat_interval_ms,
            limits: MemoryLimits::default(),
            storage: StorageSettings::default(),
            gc: GcSettings::default(),
            ec: EcSettings::default(),
            max_blocking_workers: network.max_blocking_workers,
            drain_timeout_seconds: network.drain_timeout_seconds,
            join_candidates: datasets.join_candidates,
            cluster: None,
            tls_dir: security.tls_dir,
            token: security.token,
            token_file: security.token_file,
            allow_console_admin: security.allow_console_admin,
            buckets_enabled: datasets.buckets_enabled,
            shares_enabled: datasets.shares_enabled,
            buckets: datasets.buckets,
            nfs_root: None,
            block: Some(BlockConfig::default()),
            replication: None,
        };
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub(super) fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.apply_identity_and_bind_env(&env)?;
        self.apply_gc_and_ec_env(&env)?;
        self.apply_storage_env(&env)?;
        self.apply_subsystems_env(&env)
    }

    fn apply_identity_and_bind_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        env.set_str_any(&["GAMJA_NODE_ID", "HOSTNAME"], &mut self.node_id);
        env.set_str("GAMJA_RACK", &mut self.rack);
        if let Some(v) = env.get("GAMJA_REPLICA_ID") {
            self.replica_id = Some(ReplicaId(parse_hex16(&v)?));
        }
        if let Some(v) = env.get_any(&["GAMJA_DEVICES", "GAMJA_DEVICE"]) {
            self.devices = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect();
        }
        env.set_opt_path("GAMJA_APPROVAL_DIR", &mut self.approval_directory);
        env.set_opt_str("GAMJA_EXPECTED_POOL_ID", &mut self.expected_pool_id);
        env.set_parsed(
            "GAMJA_AGENT_BIND",
            &mut self.rpc_bind,
            "invalid GAMJA_AGENT_BIND",
        )?;
        env.set_opt_str("GAMJA_AGENT_ADVERTISE", &mut self.advertise_addr);
        env.set_metrics_bind(&mut self.metrics_bind)?;
        env.set_parsed(
            "GAMJA_HEARTBEAT_INTERVAL_MS",
            &mut self.heartbeat_interval_ms,
            "invalid GAMJA_HEARTBEAT_INTERVAL_MS",
        )?;
        env.set_opt_parsed(
            "GAMJA_MEMORY_BYTES",
            &mut self.limits.memory_bytes,
            "invalid GAMJA_MEMORY_BYTES",
        )?;
        env.set_parsed(
            "GAMJA_MAX_BLOCKING_WORKERS",
            &mut self.max_blocking_workers,
            "invalid GAMJA_MAX_BLOCKING_WORKERS",
        )?;
        env.set_parsed(
            "GAMJA_DRAIN_TIMEOUT_SECS",
            &mut self.drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        env.set_csv_mapped("GAMJA_JOIN_CANDIDATES", &mut self.join_candidates, |s| {
            Ok(PathBuf::from(s))
        })?;
        env.set_opt_path("GAMJA_TLS_DIR", &mut self.tls_dir);
        env.set_opt_str("GAMJA_AGENT_TOKEN", &mut self.token);
        env.set_opt_path("GAMJA_AGENT_TOKEN_FILE", &mut self.token_file);
        env.set_bool(
            "GAMJA_AGENT_ALLOW_CONSOLE_ADMIN",
            &mut self.allow_console_admin,
        )?;
        env.insert_u64_map(
            "GAMJA_BUCKETS",
            &mut self.buckets,
            "GAMJA_BUCKETS entries must be <name>=<dataset_id>",
            "invalid bucket dataset id",
        )
    }

    fn apply_gc_and_ec_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        env.set_parsed(
            "GAMJA_GC_INTERVAL_SECS",
            &mut self.gc.interval_secs,
            "invalid GAMJA_GC_INTERVAL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_GC_BANDWIDTH_MIB_S",
            &mut self.gc.bandwidth_mib_s,
            "invalid GAMJA_GC_BANDWIDTH_MIB_S",
        )?;
        env.set_parsed(
            "GAMJA_GC_SNAPSHOT_PIN_TTL_SECS",
            &mut self.gc.snapshot_pin_ttl_secs,
            "invalid GAMJA_GC_SNAPSHOT_PIN_TTL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS",
            &mut self.gc.high_pressure_pin_ttl_secs,
            "invalid GAMJA_GC_HIGH_PRESSURE_PIN_TTL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_SCRUB_INTERVAL_SECS",
            &mut self.gc.scrub_interval_secs,
            "invalid GAMJA_SCRUB_INTERVAL_SECS",
        )?;
        env.set_bool("GAMJA_EC_AUTO_SEAL_ENABLED", &mut self.ec.auto_seal_enabled)?;
        env.set_parsed(
            "GAMJA_EC_AUTO_SEAL_INTERVAL_SECS",
            &mut self.ec.auto_seal_interval_secs,
            "invalid GAMJA_EC_AUTO_SEAL_INTERVAL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S",
            &mut self.ec.auto_seal_bandwidth_mib_s,
            "invalid GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S",
        )?;
        env.set_parsed(
            "GAMJA_EC_ORPHAN_GRACE_SECS",
            &mut self.ec.orphan_grace_secs,
            "invalid GAMJA_EC_ORPHAN_GRACE_SECS",
        )?;
        env.set_parsed(
            "GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS",
            &mut self.ec.orphan_scrub_interval_secs,
            "invalid GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS",
        )
    }

    fn apply_storage_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        if let Some(v) = env.get("GAMJA_MEDIA_CLASS") {
            self.storage.media_class = match v.to_ascii_lowercase().as_str() {
                "nvme" => placement::MediaClass::Nvme,
                "ssd" => placement::MediaClass::Ssd,
                "hdd" => placement::MediaClass::Hdd,
                _ => return Err(Error::InvalidArgument("invalid GAMJA_MEDIA_CLASS")),
            };
        }
        env.set_parsed(
            "GAMJA_NVME_SHARDS_PER_DISK",
            &mut self.storage.nvme_shards_per_disk,
            "invalid GAMJA_NVME_SHARDS_PER_DISK",
        )?;
        env.set_parsed(
            "GAMJA_SSD_SHARDS_PER_DISK",
            &mut self.storage.ssd_shards_per_disk,
            "invalid GAMJA_SSD_SHARDS_PER_DISK",
        )?;
        env.set_bool(
            "GAMJA_MICROSTORE_ENABLED",
            &mut self.storage.microstore_shards_enabled,
        )?;
        env.set_opt_str("GAMJA_ZONE", &mut self.storage.zone);
        if let Some(v) = env.get("GAMJA_TIER_ROLE") {
            self.storage.tier_role = Some(match v.to_ascii_lowercase().as_str() {
                "hot" => placement::TierRole::Hot,
                "cold" => placement::TierRole::Cold,
                "hybrid" => placement::TierRole::Hybrid,
                _ => return Err(Error::InvalidArgument("invalid GAMJA_TIER_ROLE")),
            });
        }
        env.set_opt_parsed(
            "GAMJA_PRIMARY_AFFINITY",
            &mut self.storage.primary_affinity,
            "invalid GAMJA_PRIMARY_AFFINITY",
        )?;
        env.set_opt_parsed(
            "GAMJA_MAX_CONNECTIONS",
            &mut self.storage.max_connections,
            "invalid GAMJA_MAX_CONNECTIONS",
        )?;
        env.set_opt_parsed(
            "GAMJA_MEMTABLE_BUDGET_BYTES",
            &mut self.storage.memtable_budget_bytes,
            "invalid GAMJA_MEMTABLE_BUDGET_BYTES",
        )?;
        env.set_opt_parsed(
            "GAMJA_WAL_GROUP_COMMIT_MAX",
            &mut self.storage.wal_group_commit_max,
            "invalid GAMJA_WAL_GROUP_COMMIT_MAX",
        )?;
        env.set_opt_parsed(
            "GAMJA_REBUILD_IOPS_CAP",
            &mut self.storage.rebuild_iops_cap,
            "invalid GAMJA_REBUILD_IOPS_CAP",
        )?;
        env.set_opt_parsed(
            "GAMJA_SCRUB_IOPS_CAP",
            &mut self.storage.scrub_iops_cap,
            "invalid GAMJA_SCRUB_IOPS_CAP",
        )?;
        env.set_opt_parsed(
            "GAMJA_BACKGROUND_WORKER_THREADS",
            &mut self.storage.background_worker_threads,
            "invalid GAMJA_BACKGROUND_WORKER_THREADS",
        )
    }

    fn apply_subsystems_env<F: Fn(&str) -> Option<String>>(
        &mut self,
        env: &EnvReader<F>,
    ) -> Result<()> {
        if let Some(dataset) = env.parse::<u64>("GAMJA_NFS_DATASET", "invalid GAMJA_NFS_DATASET")? {
            let root_mode = env
                .get("GAMJA_NFS_ROOT_MODE")
                .map(|m| {
                    u32::from_str_radix(m.trim_start_matches("0o"), 8)
                        .map_err(|e| Error::invalid_input("invalid GAMJA_NFS_ROOT_MODE", e))
                })
                .transpose()?;
            self.nfs_root = Some(NfsRootConfig {
                dataset,
                create: env.get_bool("GAMJA_NFS_CREATE")?.unwrap_or(true),
                read_only: env.get_bool("GAMJA_NFS_READ_ONLY")?.unwrap_or(false),
                root_mode,
                root_uid: env.parse("GAMJA_NFS_ROOT_UID", "invalid GAMJA_NFS_ROOT_UID")?,
                root_gid: env.parse("GAMJA_NFS_ROOT_GID", "invalid GAMJA_NFS_ROOT_GID")?,
            });
        }
        if let Some(shard) = env.parse::<u32>("GAMJA_BLOCK_SHARD", "invalid GAMJA_BLOCK_SHARD")? {
            self.block.get_or_insert_with(BlockConfig::default).shard = shard;
        }
        if let Some(v) = env.get("GAMJA_BLOCK_WRITER") {
            self.block
                .get_or_insert_with(BlockConfig::default)
                .local_writer = Some(v);
        }
        if let Some(v) = env.get("GAMJA_BLOCK_ADMIN_ID") {
            self.block
                .get_or_insert_with(BlockConfig::default)
                .admin_identity = Some(v);
        }
        if env.has("GAMJA_CONTROLLER") {
            let boot = BootstrapConfig::from_env_with(env.getter())?;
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
