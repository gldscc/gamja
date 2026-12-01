//! Cohesive domain sub-configurations for [`super::AgentConfig`] and [`super::StorageSettings`].

use super::{
    default_drain_secs, default_heartbeat_ms, default_metrics_bind, default_node_id,
    default_rpc_bind, default_workers,
    helpers::{parse_hex16, valid_domain_id},
};
use contracts::replication::ReplicaId;
use model::{Error, Result};
use placement::{MediaClass, TierRole};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::validate_distinct_metrics_port;

/// Node identity, failure-domain rack, replica ID, and expected pool identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentIdentityConfig {
    pub node_id: String,
    pub rack: String,
    pub replica_id: Option<ReplicaId>,
    pub expected_pool_id: Option<String>,
}

impl Default for AgentIdentityConfig {
    fn default() -> Self {
        Self {
            node_id: default_node_id(),
            rack: String::new(),
            replica_id: None,
            expected_pool_id: None,
        }
    }
}

impl AgentIdentityConfig {
    pub fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(parse_hex16)
            .transpose()
    }

    pub fn validate(&self) -> Result<()> {
        validate_agent_identity(
            &self.node_id,
            &self.rack,
            self.replica_id,
            self.expected_pool_id.as_deref(),
        )
    }
}

/// RPC listener bind, advertised address, metrics bind, heartbeat, and worker/drain bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentNetworkConfig {
    pub rpc_bind: SocketAddr,
    pub advertise_addr: Option<String>,
    pub metrics_bind: Option<SocketAddr>,
    pub heartbeat_interval_ms: u64,
    pub max_blocking_workers: usize,
    pub drain_timeout_seconds: u64,
}

impl Default for AgentNetworkConfig {
    fn default() -> Self {
        Self {
            rpc_bind: default_rpc_bind(),
            advertise_addr: None,
            metrics_bind: default_metrics_bind(),
            heartbeat_interval_ms: default_heartbeat_ms(),
            max_blocking_workers: default_workers(),
            drain_timeout_seconds: default_drain_secs(),
        }
    }
}

impl AgentNetworkConfig {
    pub fn validate(&self) -> Result<()> {
        validate_agent_network(
            self.rpc_bind,
            self.metrics_bind,
            self.heartbeat_interval_ms,
            self.max_blocking_workers,
            self.drain_timeout_seconds,
        )
    }
}

/// Static mTLS directory, loopback bearer token, and console admin permission settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentSecurityConfig {
    pub tls_dir: Option<PathBuf>,
    pub token: Option<String>,
    pub token_file: Option<PathBuf>,
    pub allow_console_admin: bool,
}

impl AgentSecurityConfig {
    pub fn validate(&self, rpc_bind: SocketAddr, has_cluster: bool) -> Result<()> {
        validate_agent_security(
            rpc_bind,
            has_cluster,
            self.tls_dir.as_deref(),
            self.token.is_some(),
            self.token_file.is_some(),
        )
    }
}

/// Block devices, approval directory, join candidates, and seeded bucket/share exposure settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDatasetConfig {
    pub devices: Vec<PathBuf>,
    pub approval_directory: Option<PathBuf>,
    pub join_candidates: Vec<PathBuf>,
    pub buckets_enabled: bool,
    pub shares_enabled: bool,
    pub buckets: BTreeMap<String, u64>,
}

impl Default for AgentDatasetConfig {
    fn default() -> Self {
        Self {
            devices: Vec::new(),
            approval_directory: None,
            join_candidates: Vec::new(),
            buckets_enabled: true,
            shares_enabled: true,
            buckets: BTreeMap::new(),
        }
    }
}

impl AgentDatasetConfig {
    pub fn validate(&self) -> Result<()> {
        validate_agent_datasets(&self.devices, &self.join_candidates, &self.buckets)
    }
}

/// Storage node placement metadata (media class, zone, tier role, labels, primary affinity).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoragePlacementSettings {
    pub media_class: MediaClass,
    pub zone: Option<String>,
    pub tier_role: Option<TierRole>,
    pub labels: BTreeMap<String, String>,
    pub primary_affinity: Option<u8>,
}

impl StoragePlacementSettings {
    pub fn validate(&self) -> Result<()> {
        validate_storage_placement(self.zone.as_deref(), self.primary_affinity)
    }
}

/// Optional explicit overrides for Zero-Knob auto-sized storage runtime limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StorageZeroKnobOverrides {
    pub max_connections: Option<usize>,
    pub memtable_budget_bytes: Option<u64>,
    pub wal_group_commit_max: Option<usize>,
    pub rebuild_iops_cap: Option<u64>,
    pub scrub_iops_cap: Option<u64>,
    pub background_worker_threads: Option<usize>,
}

impl StorageZeroKnobOverrides {
    pub fn validate(&self) -> Result<()> {
        if self.max_connections.is_some_and(|v| v == 0 || v > 1024)
            || self.memtable_budget_bytes.is_some_and(|v| v == 0)
            || self.wal_group_commit_max.is_some_and(|v| v == 0)
            || self.rebuild_iops_cap.is_some_and(|v| v == 0)
            || self.scrub_iops_cap.is_some_and(|v| v == 0)
            || self
                .background_worker_threads
                .is_some_and(|v| v == 0 || v > 128)
        {
            return Err(Error::InvalidArgument(
                "invalid explicit zero-knob storage tuning override",
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_agent_identity(
    node_id: &str,
    rack: &str,
    replica_id: Option<ReplicaId>,
    expected_pool_id: Option<&str>,
) -> Result<()> {
    transport::pki::validate_node_id(node_id)?;
    if !rack.is_empty() && !valid_domain_id(rack) {
        return Err(Error::InvalidArgument("invalid rack identifier"));
    }
    if let Some(id) = replica_id {
        id.validate()?;
    }
    expected_pool_id.map(parse_hex16).transpose()?;
    Ok(())
}

pub(super) fn validate_agent_network(
    rpc_bind: SocketAddr,
    metrics_bind: Option<SocketAddr>,
    heartbeat_interval_ms: u64,
    max_blocking_workers: usize,
    drain_timeout_seconds: u64,
) -> Result<()> {
    if max_blocking_workers == 0
        || max_blocking_workers > 16
        || !(5..=600).contains(&drain_timeout_seconds)
        || !(100..=60_000).contains(&heartbeat_interval_ms)
    {
        return Err(Error::InvalidArgument(
            "invalid gamja-agent worker, drain, heartbeat, or storage settings",
        ));
    }
    if rpc_bind.ip().is_multicast() {
        return Err(Error::InvalidArgument("rpc_bind cannot be multicast"));
    }
    validate_distinct_metrics_port(
        rpc_bind,
        metrics_bind,
        "rpc_bind and metrics_bind cannot share a port",
    )
}

pub(super) fn validate_agent_security(
    rpc_bind: SocketAddr,
    has_cluster: bool,
    tls_dir: Option<&Path>,
    has_token: bool,
    has_token_file: bool,
) -> Result<()> {
    if has_cluster && tls_dir.is_some() {
        return Err(Error::InvalidArgument(
            "cluster mode (GAMJA_CONTROLLER) and static tls_dir are mutually exclusive",
        ));
    }
    let has_tls = has_cluster || tls_dir.is_some();
    if !has_tls {
        if !rpc_bind.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "non-loopback gamja-agent rpc_bind requires mTLS (GAMJA_CONTROLLER or GAMJA_TLS_DIR)",
            ));
        }
        if !has_token && !has_token_file {
            return Err(Error::InvalidArgument(
                "loopback plaintext gamja-agent requires token or token_file (GAMJA_AGENT_TOKEN)",
            ));
        }
    }
    if let Some(dir) = tls_dir
        && !dir.is_absolute()
    {
        return Err(Error::InvalidArgument("tls_dir must be an absolute path"));
    }
    Ok(())
}

pub(super) fn validate_agent_datasets(
    devices: &[PathBuf],
    join_candidates: &[PathBuf],
    buckets: &BTreeMap<String, u64>,
) -> Result<()> {
    if devices.is_empty()
        || devices.len() > 32
        || devices.iter().collect::<BTreeSet<_>>().len() != devices.len()
    {
        return Err(Error::InvalidArgument(
            "gamja-agent requires 1..=32 distinct device/image paths",
        ));
    }
    if buckets.len() > 128 || buckets.values().any(|&d| d == u64::MAX) {
        return Err(Error::InvalidArgument("invalid seeded bucket table"));
    }
    if join_candidates.len() > 32
        || join_candidates.iter().collect::<BTreeSet<_>>().len() != join_candidates.len()
    {
        return Err(Error::InvalidArgument("invalid join_candidates list"));
    }
    Ok(())
}

pub(super) fn validate_storage_placement(
    zone: Option<&str>,
    primary_affinity: Option<u8>,
) -> Result<()> {
    if let Some(affinity) = primary_affinity
        && affinity > 100
    {
        return Err(Error::InvalidArgument(
            "primary_affinity must be within 0..=100",
        ));
    }
    if let Some(zone) = zone
        && (zone.is_empty() || zone.len() > 128)
    {
        return Err(Error::InvalidArgument("invalid node zone metadata"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_domain_sub_configs_validate_bounds() {
        let id = AgentIdentityConfig::default();
        id.validate().unwrap();
        assert!(
            AgentIdentityConfig {
                rack: "bad rack!".into(),
                ..id
            }
            .validate()
            .is_err()
        );

        let net = AgentNetworkConfig::default();
        net.validate().unwrap();
        assert!(
            AgentNetworkConfig {
                max_blocking_workers: 0,
                ..net.clone()
            }
            .validate()
            .is_err()
        );

        let sec = AgentSecurityConfig {
            token: Some("tok".into()),
            ..AgentSecurityConfig::default()
        };
        sec.validate(net.rpc_bind, false).unwrap();
        assert!(
            AgentSecurityConfig::default()
                .validate(net.rpc_bind, false)
                .is_err()
        );

        let mut zk = StorageZeroKnobOverrides::default();
        zk.validate().unwrap();
        zk.max_connections = Some(0);
        assert!(zk.validate().is_err());
    }
}
