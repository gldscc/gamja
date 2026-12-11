#![forbid(unsafe_code)]
//! Canonical operability, telemetry, zero-knob sizing, doctor/preflight, backup,
//! ILM, tenant quota, upgrade, and topology planning contracts.

#[cfg(feature = "control")]
pub mod admin;
pub mod auth;
mod auth_alg;
mod doctor;
mod lifecycle;
mod limits;
#[cfg(any(feature = "control", feature = "table"))]
pub mod table_telemetry;
pub mod telemetry;

#[cfg(feature = "control")]
pub use admin::{
    AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, CONFIRMATION_TTL_SECS,
    ConsoleAdminOp,
};

pub use auth::{
    ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
    ExternalAuthRuntimeConfig, ExternalAuthUpsertReq, MAX_WORKLOAD_OIDC_ALGORITHMS,
    MAX_WORKLOAD_OIDC_AUDIENCES, MAX_WORKLOAD_OIDC_ISSUERS, OidcDiscoveryTestReq,
    OidcDiscoveryTestResp, OidcExternalAuthConfig, OidcExternalAuthUpsertReq, OidcPreset,
    SamlExternalAuthConfig, SamlExternalAuthUpsertReq, ScimExternalAuthConfig,
    ScimExternalAuthUpsertReq, ScimRotateTokenResp, WorkloadOidcAlgorithm,
    WorkloadOidcIssuerConfig, validate_workload_oidc_issuers,
};
pub use doctor::{
    ClusterFeatureGate, DoctorCheckItem, DoctorCheckStatus, DoctorReport, PlacementPolicySummary,
    PreflightReport, TopologyPlanReport, UpgradePlanReport, UpgradeVerifyReport,
};
pub use lifecycle::{IlmAction, IlmPolicy, IlmRule, SnapshotSchedule};
pub use limits::{QuotaRule, TenantQuota, ZeroKnobLimits, compute_zero_knob_limits};
pub use telemetry::{
    CapacityWaterfall, ClusterTelemetrySummary, ElasticMemorySummary, LATENCY_HISTOGRAM_BUCKETS,
    MAX_MICRO_STORE_CELLS, MetricSample, MicroStoreCell, NodeTelemetrySnapshot,
    OverviewTelemetryBands, QosPipeStats, ReadWritePoint, ReadWriteSeries, RollupWindow,
    WorkloadMix, default_latency_histogram, latency_percentiles_ms,
};

/// Reserved internal operations namespace in data `volume::Store` (never Raft `controller.img`).
/// Contains both replicated operational state and node-local best-effort telemetry.
pub const OPS_KEY_PREFIX: &[u8] = b"\x82ops/";

/// Node-local telemetry rollup resolution prefixes, not replicated through TKV1.
pub const ROLLUP_1M_PREFIX: &[u8] = b"\x82ops/1m/";
pub const ROLLUP_5M_PREFIX: &[u8] = b"\x82ops/5m/";
pub const ROLLUP_1H_PREFIX: &[u8] = b"\x82ops/1h/";

/// Replicated snapshot schedule state: schedule key -> last run and window ID.
pub const SNAP_SCHED_STATE_PREFIX: &[u8] = b"\x82ops/snap_sched/";
/// Replicated ILM cold marker: dataset/key -> object version and transition timestamp.
pub const ILM_COLD_MARKER_PREFIX: &[u8] = b"\x82ops/ilm/cold/";
/// Replicated quota ledger: dataset ID -> logical byte total.
pub const QUOTA_DATASET_BYTES_PREFIX: &[u8] = b"\x82ops/quota/ds_bytes/";

/// Only explicitly replicated ops namespaces may enter authoritative KV batches.
/// Node-local rollups, their checkpoint/retirement metadata, and unknown operations
/// keys are excluded even though they share the reserved operations namespace.
pub(crate) fn is_replicated_ops_key(key: &[u8]) -> bool {
    key.starts_with(SNAP_SCHED_STATE_PREFIX)
        || key.starts_with(ILM_COLD_MARKER_PREFIX)
        || key.starts_with(QUOTA_DATASET_BYTES_PREFIX)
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
