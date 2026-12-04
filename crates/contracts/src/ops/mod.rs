#![forbid(unsafe_code)]
//! Canonical operability, telemetry, zero-knob sizing, doctor/preflight, backup,
//! ILM, tenant quota, upgrade, and topology planning contracts.

pub mod auth;
#[cfg(any(feature = "control", feature = "table"))]
pub mod table_telemetry;
pub mod telemetry;

use crate::serde_defaults::default_true;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

pub use auth::{
    ExternalAuthConfig, ExternalAuthRuntimeConfig, ExternalAuthUpsertReq,
    MAX_WORKLOAD_OIDC_ISSUERS, OidcDiscoveryTestReq, OidcDiscoveryTestResp, OidcExternalAuthConfig,
    OidcExternalAuthUpsertReq, OidcPreset, SamlExternalAuthConfig, SamlExternalAuthUpsertReq,
    ScimExternalAuthConfig, ScimExternalAuthUpsertReq, ScimRotateTokenResp,
    WorkloadOidcIssuerConfig,
};
pub use telemetry::{
    CapacityWaterfall, ClusterTelemetrySummary, ElasticMemorySummary, LATENCY_HISTOGRAM_BUCKETS,
    MAX_MICRO_STORE_CELLS, MetricSample, MicroStoreCell, NodeTelemetrySnapshot,
    OverviewTelemetryBands, QosPipeStats, ReadWritePoint, ReadWriteSeries, RollupWindow,
    WorkloadMix, default_latency_histogram, latency_percentiles_ms,
};

/// Reserved internal operations namespace prefix in data `volume::Store` (never Raft `controller.img`).
pub const OPS_KEY_PREFIX: &[u8] = b"\x82ops/";

/// Hardware-derived zero-knob runtime resource limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroKnobLimits {
    pub effective_ram_bytes: u64,
    pub page_cache_bytes: u64,
    pub write_buffer_bytes: u64,
    pub metadata_cache_bytes: u64,
    pub worker_threads: usize,
    pub io_queues: usize,
    pub max_concurrent_rebalance: usize,
    pub scrub_iops_limit: u64,
    pub max_open_files: u64,
}

/// Deterministically derive safe node resource budgets from host & cgroup hardware limits.
pub fn compute_zero_knob_limits(
    total_ram_bytes: u64,
    cpu_cores: usize,
    nvme_disks: usize,
    cgroup_ram_limit_bytes: Option<u64>,
) -> ZeroKnobLimits {
    let effective_ram_bytes = match cgroup_ram_limit_bytes {
        Some(limit) if total_ram_bytes == 0 => limit,
        Some(limit) => total_ram_bytes.min(limit),
        None => total_ram_bytes,
    };
    let page_cache_bytes = effective_ram_bytes / 100 * 40;
    let write_buffer_bytes = effective_ram_bytes / 100 * 15;
    let metadata_cache_bytes = effective_ram_bytes / 100 * 10;

    let cores = cpu_cores.clamp(1, 128);
    let disks = nvme_disks.max(1);
    let io_queues = disks
        .saturating_mul(2)
        .min(cores.saturating_mul(4))
        .clamp(1, 256);
    let max_concurrent_rebalance = disks.min(cores).clamp(1, 32);
    let scrub_iops_limit = (disks as u64).saturating_mul(500).clamp(100, 20_000);
    let max_open_files = (disks as u64).saturating_mul(2048).clamp(1024, 262_144);

    ZeroKnobLimits {
        effective_ram_bytes,
        page_cache_bytes,
        write_buffer_bytes,
        metadata_cache_bytes,
        worker_threads: cores,
        io_queues,
        max_concurrent_rebalance,
        scrub_iops_limit,
        max_open_files,
    }
}

/// Outcome of a single doctor or preflight diagnostic check.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    #[default]
    Pass,
    Warn,
    Fail,
}

impl DoctorCheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

impl fmt::Display for DoctorCheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Individual check item in a [`DoctorReport`] or [`PreflightReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheckItem {
    pub id: String,
    pub category: String,
    pub status: DoctorCheckStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregated cluster/node health diagnostic report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub generated_at_ms: u64,
    pub overall: DoctorCheckStatus,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    #[serde(default)]
    pub checks: Vec<DoctorCheckItem>,
}

impl DoctorReport {
    pub fn from_checks(generated_at_ms: u64, checks: Vec<DoctorCheckItem>) -> Self {
        let mut passed = 0usize;
        let mut warned = 0usize;
        let mut failed = 0usize;
        let mut overall = DoctorCheckStatus::Pass;
        for item in &checks {
            match item.status {
                DoctorCheckStatus::Pass => passed += 1,
                DoctorCheckStatus::Warn => {
                    warned += 1;
                    if overall == DoctorCheckStatus::Pass {
                        overall = DoctorCheckStatus::Warn;
                    }
                }
                DoctorCheckStatus::Fail => {
                    failed += 1;
                    overall = DoctorCheckStatus::Fail;
                }
            }
        }
        Self {
            generated_at_ms,
            overall,
            passed,
            warned,
            failed,
            checks,
        }
    }
}

/// Pre-flight environment validation report prior to node startup or upgrade.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightReport {
    pub generated_at_ms: u64,
    pub ready: bool,
    #[serde(default)]
    pub checks: Vec<DoctorCheckItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ZeroKnobLimits>,
}

/// Automated dataset snapshot schedule and retention policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSchedule {
    pub schedule_id: String,
    pub dataset: String,
    pub interval_secs: u64,
    pub keep_last: usize,
    pub max_age_secs: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_ms: Option<u64>,
}

impl SnapshotSchedule {
    pub fn validate(&self) -> Result<()> {
        if self.schedule_id.is_empty() || self.schedule_id.len() > 128 {
            return Err(Error::InvalidArgument(
                "invalid snapshot schedule_id".into(),
            ));
        }
        if self.dataset.is_empty() || self.dataset.len() > 256 {
            return Err(Error::InvalidArgument("invalid snapshot dataset".into()));
        }
        if self.interval_secs == 0 {
            return Err(Error::InvalidArgument(
                "snapshot interval_secs must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Reference to a single content-addressed chunk within a [`BackupManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupChunkRef {
    pub chunk_hash: String,
    pub offset: u64,
    pub len: u64,
}

/// Self-contained verifiable backup manifest supporting incremental delta chains.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupManifest {
    pub backup_id: String,
    pub dataset: String,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<String>,
    pub total_bytes: u64,
    pub chunk_count: u64,
    #[serde(default)]
    pub chunks: Vec<BackupChunkRef>,
    pub manifest_checksum: String,
}

/// Verification outcome for a backup bundle and all referenced BLAKE3 chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupVerifyResult {
    pub backup_id: String,
    pub valid: bool,
    pub verified_chunks: u64,
    pub missing_chunks: u64,
    pub corrupt_chunks: u64,
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Request to restore a dataset or point-in-time snapshot from backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreRequest {
    pub backup_id: String,
    pub target_dataset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_timestamp_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub verify_before_restore: bool,
}

impl RestoreRequest {
    pub fn validate(&self) -> Result<()> {
        if self.backup_id.is_empty() || self.backup_id.len() > 128 {
            return Err(Error::InvalidArgument("invalid restore backup_id".into()));
        }
        if self.target_dataset.is_empty() || self.target_dataset.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid restore target_dataset".into(),
            ));
        }
        Ok(())
    }
}

/// Information Lifecycle Management transition or expiration action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IlmAction {
    TransitionCold { after_days: u32 },
    Expire { after_days: u32 },
}

/// Single prefix-scoped lifecycle rule within an [`IlmPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IlmRule {
    pub id: String,
    pub prefix: String,
    pub action: IlmAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl IlmRule {
    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() || self.id.len() > 128 {
            return Err(Error::InvalidArgument("invalid ILM rule id".into()));
        }
        if self.prefix.len() > 1024 {
            return Err(Error::InvalidArgument(
                "ILM rule prefix exceeds 1024 bytes".into(),
            ));
        }
        let days = match self.action {
            IlmAction::TransitionCold { after_days } | IlmAction::Expire { after_days } => {
                after_days
            }
        };
        if days == 0 {
            return Err(Error::InvalidArgument("ILM after_days must be >= 1".into()));
        }
        Ok(())
    }
}

/// Dataset-level Information Lifecycle Management policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IlmPolicy {
    pub policy_id: String,
    pub dataset: String,
    #[serde(default)]
    pub rules: Vec<IlmRule>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl IlmPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.policy_id.is_empty() || self.policy_id.len() > 128 {
            return Err(Error::InvalidArgument("invalid ILM policy_id".into()));
        }
        if self.dataset.is_empty() || self.dataset.len() > 256 {
            return Err(Error::InvalidArgument("invalid ILM dataset".into()));
        }
        if self.rules.len() > 256 {
            return Err(Error::InvalidArgument(
                "ILM policy exceeds 256 rules".into(),
            ));
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }
}

/// Capacity, IOPS, bandwidth, and warning-threshold quota limits parameterized by limit
/// representation (`Option<u64>` for optional pool enforcement rules, `u64` for wire DTOs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaRule<T = Option<u64>> {
    pub soft_bytes: T,
    pub hard_bytes: T,
    pub max_iops: T,
    pub max_bandwidth_bps: T,
    pub warn_at_pct: u8,
}

impl QuotaRule<Option<u64>> {
    /// Validate optional capacity and rate-limit bounds for pool quota enforcement.
    pub fn validate(&self) -> Result<()> {
        if self.warn_at_pct == 0 || self.warn_at_pct > 100 {
            return Err(Error::InvalidArgument(
                "quota warn_at_pct must be in 1..=100".into(),
            ));
        }
        if let (Some(soft), Some(hard)) = (self.soft_bytes, self.hard_bytes)
            && soft > hard
        {
            return Err(Error::InvalidArgument(
                "quota soft_bytes cannot exceed hard_bytes".into(),
            ));
        }
        if self.max_iops == Some(0) {
            return Err(Error::InvalidArgument("quota max_iops must be >= 1".into()));
        }
        if self.max_bandwidth_bps == Some(0) {
            return Err(Error::InvalidArgument(
                "quota max_bandwidth_bps must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

impl QuotaRule<u64> {
    /// Validate concrete tenant quota bounds.
    pub fn validate(&self) -> Result<()> {
        if self.soft_bytes > self.hard_bytes {
            return Err(Error::InvalidArgument(
                "tenant quota soft_bytes cannot exceed hard_bytes".into(),
            ));
        }
        if self.warn_at_pct > 100 {
            return Err(Error::InvalidArgument(
                "tenant quota warn_at_pct must be <= 100".into(),
            ));
        }
        Ok(())
    }

    /// Convert a concrete wire quota rule into a pool enforcement rule.
    ///
    /// Zero-valued byte or rate fields represent unbounded limits (`None`).
    /// `warn_at_pct == 0` is normalized to `100` so soft-limit warnings trigger
    /// upon reaching `soft_bytes` (or `hard_bytes` if `soft_bytes == 0`).
    pub fn to_pool_rule(&self) -> QuotaRule<Option<u64>> {
        QuotaRule {
            soft_bytes: (self.soft_bytes > 0).then_some(self.soft_bytes),
            hard_bytes: (self.hard_bytes > 0).then_some(self.hard_bytes),
            max_iops: (self.max_iops > 0).then_some(self.max_iops),
            max_bandwidth_bps: (self.max_bandwidth_bps > 0).then_some(self.max_bandwidth_bps),
            warn_at_pct: if self.warn_at_pct == 0 {
                100
            } else {
                self.warn_at_pct.min(100)
            },
        }
    }
}

/// Per-tenant capacity, IOPS, and bandwidth enforcement quota.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "TenantQuotaWire")]
pub struct TenantQuota {
    pub tenant_id: String,
    #[serde(flatten)]
    pub limits: QuotaRule<u64>,
}

#[derive(Deserialize)]
struct TenantQuotaWire {
    tenant_id: String,
    #[serde(flatten)]
    limits: QuotaRule<u64>,
    #[serde(flatten)]
    _deny_unknown: crate::validation::RejectUnknownFields,
}

impl From<TenantQuotaWire> for TenantQuota {
    fn from(w: TenantQuotaWire) -> Self {
        Self {
            tenant_id: w.tenant_id,
            limits: w.limits,
        }
    }
}

impl TenantQuota {
    pub fn validate(&self) -> Result<()> {
        if self.tenant_id.is_empty() || self.tenant_id.len() > 128 {
            return Err(Error::InvalidArgument("invalid tenant_id".into()));
        }
        self.limits.validate()
    }
}

/// Cluster-wide mixed-version protocol feature gate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterFeatureGate {
    pub min_node_version: String,
    #[serde(default)]
    pub supported_features: Vec<String>,
    #[serde(default)]
    pub active_features: Vec<String>,
}

/// Rolling upgrade pre-check and node ordering plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradePlanReport {
    pub target_version: String,
    pub can_proceed: bool,
    pub current_min_version: String,
    pub feature_gate: ClusterFeatureGate,
    #[serde(default)]
    pub node_order: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
}

/// Post-upgrade verification report across all nodes and feature gates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeVerifyReport {
    pub target_version: String,
    pub verified: bool,
    pub nodes_at_target: usize,
    pub nodes_remaining: usize,
    pub feature_gate: ClusterFeatureGate,
    #[serde(default)]
    pub issues: Vec<String>,
}

/// Concise summary of a cluster placement policy for topology planning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicySummary {
    pub policy_id: String,
    pub erasure_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_media_class: Option<String>,
    pub single_node_disk_ec: bool,
}

/// Cluster topology and placement planner inspection report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyPlanReport {
    pub epoch: u64,
    pub total_nodes: usize,
    pub active_nodes: usize,
    pub total_groups: usize,
    pub under_replicated_groups: usize,
    #[serde(default)]
    pub policies: Vec<PlacementPolicySummary>,
    #[serde(default)]
    pub recommendations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_knob_limits_are_deterministic_and_bounded() {
        let bare = compute_zero_knob_limits(64 * 1024 * 1024 * 1024, 16, 4, None);
        let cgroup =
            compute_zero_knob_limits(64 * 1024 * 1024 * 1024, 16, 4, Some(8 * 1024 * 1024 * 1024));
        assert_eq!(bare.effective_ram_bytes, 64 * 1024 * 1024 * 1024);
        assert_eq!(cgroup.effective_ram_bytes, 8 * 1024 * 1024 * 1024);
        assert!(cgroup.page_cache_bytes < bare.page_cache_bytes);
        assert_eq!(bare.worker_threads, 16);
        assert_eq!(bare.io_queues, 8);
        assert_eq!(bare.max_concurrent_rebalance, 4);

        let min_host = compute_zero_knob_limits(0, 0, 0, None);
        assert_eq!(min_host.effective_ram_bytes, 0);
        assert_eq!(min_host.worker_threads, 1);
        assert_eq!(min_host.io_queues, 2);
        assert_eq!(min_host.max_concurrent_rebalance, 1);
    }

    #[test]
    fn doctor_report_aggregates_counts_and_overall_status() {
        let report = DoctorReport::from_checks(
            1000,
            vec![
                DoctorCheckItem {
                    id: "tls".into(),
                    category: "security".into(),
                    status: DoctorCheckStatus::Pass,
                    summary: "ok".into(),
                    remediation: None,
                },
                DoctorCheckItem {
                    id: "ntp".into(),
                    category: "clock".into(),
                    status: DoctorCheckStatus::Warn,
                    summary: "skew".into(),
                    remediation: Some("sync ntp".into()),
                },
            ],
        );
        assert_eq!(report.overall, DoctorCheckStatus::Warn);
        assert_eq!(report.passed, 1);
        assert_eq!(report.warned, 1);
        assert_eq!(report.failed, 0);
    }

    #[test]
    fn quota_and_ilm_validation() {
        let quota = TenantQuota {
            tenant_id: "acme".into(),
            limits: QuotaRule {
                soft_bytes: 100,
                hard_bytes: 200,
                max_iops: 500,
                max_bandwidth_bps: 10_000_000,
                warn_at_pct: 80,
            },
        };
        assert!(quota.validate().is_ok());
        // Verify flattened TenantQuota wire JSON matches Dashboard Web / Controller API exactly.
        let wire = serde_json::to_value(&quota).unwrap();
        assert_eq!(
            wire,
            serde_json::json!({
                "tenant_id": "acme",
                "soft_bytes": 100,
                "hard_bytes": 200,
                "max_iops": 500,
                "max_bandwidth_bps": 10_000_000,
                "warn_at_pct": 80
            })
        );
        assert_eq!(
            serde_json::from_value::<TenantQuota>(wire.clone()).unwrap(),
            quota
        );
        let mut with_extra = wire;
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("unknown".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<TenantQuota>(with_extra).is_err());

        let bad_quota = TenantQuota {
            limits: QuotaRule {
                soft_bytes: 300,
                ..quota.limits
            },
            ..quota
        };
        assert!(bad_quota.validate().is_err());

        let rule = QuotaRule {
            soft_bytes: Some(100),
            hard_bytes: Some(200),
            max_iops: Some(10),
            max_bandwidth_bps: None,
            warn_at_pct: 80,
        };
        assert!(rule.validate().is_ok());
        assert_eq!(
            serde_json::from_value::<QuotaRule>(serde_json::to_value(rule).unwrap()).unwrap(),
            rule
        );

        let mapped = quota.limits.to_pool_rule();
        assert_eq!(
            mapped,
            QuotaRule {
                soft_bytes: Some(100),
                hard_bytes: Some(200),
                max_iops: Some(500),
                max_bandwidth_bps: Some(10_000_000),
                warn_at_pct: 80,
            }
        );
        assert!(mapped.validate().is_ok());

        let unbounded = QuotaRule::<u64> {
            soft_bytes: 0,
            hard_bytes: 0,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 0,
        }
        .to_pool_rule();
        assert_eq!(
            unbounded,
            QuotaRule {
                soft_bytes: None,
                hard_bytes: None,
                max_iops: None,
                max_bandwidth_bps: None,
                warn_at_pct: 100,
            }
        );
        assert!(unbounded.validate().is_ok());

        let policy = IlmPolicy {
            policy_id: "default-ilm".into(),
            dataset: "logs".into(),
            rules: vec![IlmRule {
                id: "cold-30d".into(),
                prefix: "2025/".into(),
                action: IlmAction::TransitionCold { after_days: 30 },
                enabled: true,
            }],
            updated_at_ms: 1_700_000_000_000,
        };
        assert!(policy.validate().is_ok());
    }
}
