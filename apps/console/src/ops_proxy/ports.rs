//! Segregated ISP backend ports for [`super::OpsProxyService`].
//!
//! Splits the console control-plane backend into three cohesive capability boundaries:
//! - [`OpsPolicyBackend`]: tenant quotas, ILM lifecycle policies, and snapshot schedules.
//! - [`OpsEventsBackend`]: outbox event listing.
//! - [`OpsTelemetryBackend`]: cluster telemetry rollups, doctor, preflight, and erasure summaries.
//!
//! Webhooks live in the shared `crate::shared::hooks_client` owner used by both binaries.
//! [`OpsBackend`] composes all three sub-traits via a blanket implementation so callers can
//! depend on the narrowest capability they need while services inject a single
//! `Arc<dyn OpsBackend>`.

use super::ErasureSummaryReply;
use contracts::{
    events::OutboxEventRecord,
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
use std::sync::Arc;

/// Control-plane governance policy capability: tenant quotas, ILM policies, and backup schedules.
pub trait OpsPolicyBackend: Send + Sync {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>>;
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota>;
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>>;
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy>;
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>>;
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule>;
}

/// Event-stream capability: outbox pagination.
pub trait OpsEventsBackend: Send + Sync {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>>;
}

/// Read-only cluster diagnostics capability: telemetry rollups, doctor, preflight, and erasure summary.
pub trait OpsTelemetryBackend: Send + Sync {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary>;
    fn doctor(&self) -> Result<DoctorReport>;
    fn preflight(&self) -> Result<PreflightReport>;
    fn erasure_summary(&self) -> Result<ErasureSummaryReply>;
}

/// Composite domain port abstracting cluster Controller RPCs vs standalone in-memory ops state.
///
/// Automatically implemented for any type implementing [`OpsPolicyBackend`],
/// [`OpsEventsBackend`], and [`OpsTelemetryBackend`].
pub trait OpsBackend: OpsPolicyBackend + OpsEventsBackend + OpsTelemetryBackend {}

impl<T> OpsBackend for T where T: OpsPolicyBackend + OpsEventsBackend + OpsTelemetryBackend + ?Sized {}

impl<T: OpsPolicyBackend + ?Sized> OpsPolicyBackend for Arc<T> {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        (**self).list_quotas()
    }
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        (**self).upsert_quota(quota)
    }
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        (**self).list_ilm()
    }
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        (**self).upsert_ilm(policy)
    }
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        (**self).list_backup_schedules()
    }
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        (**self).upsert_backup_schedule(schedule)
    }
}

impl<T: OpsEventsBackend + ?Sized> OpsEventsBackend for Arc<T> {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        (**self).list_outbox(since_seq, limit)
    }
}

impl<T: OpsTelemetryBackend + ?Sized> OpsTelemetryBackend for Arc<T> {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        (**self).telemetry(window)
    }
    fn doctor(&self) -> Result<DoctorReport> {
        (**self).doctor()
    }
    fn preflight(&self) -> Result<PreflightReport> {
        (**self).preflight()
    }
    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        (**self).erasure_summary()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::{AutoSchemeResolution, ErasurePolicy};

    struct StubOpsBackend;

    impl OpsPolicyBackend for StubOpsBackend {
        fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
            Ok(vec![])
        }
        fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
            Ok(quota)
        }
        fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
            Ok(vec![])
        }
        fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
            Ok(policy)
        }
        fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
            Ok(vec![])
        }
        fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
            Ok(schedule)
        }
    }

    impl OpsEventsBackend for StubOpsBackend {
        fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
            Ok(vec![])
        }
    }

    impl OpsTelemetryBackend for StubOpsBackend {
        fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
            Ok(ClusterTelemetrySummary {
                window,
                ..ClusterTelemetrySummary::default()
            })
        }
        fn doctor(&self) -> Result<DoctorReport> {
            Ok(DoctorReport::from_checks(0, vec![]))
        }
        fn preflight(&self) -> Result<PreflightReport> {
            Ok(PreflightReport {
                generated_at_ms: 0,
                ready: true,
                checks: vec![],
                limits: None,
            })
        }
        fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
            Ok(ErasureSummaryReply {
                policy: ErasurePolicy::Auto,
                healthy_nodes: 1,
                resolution: AutoSchemeResolution {
                    tier1_replicas: 1,
                    tier2_scheme: None,
                    single_node_disk_ec: false,
                    upgrade_blocked_reason: None,
                    next_upgrade_hint: String::new(),
                },
                active_policy_id: "default".into(),
                parity_layout: "1-way".into(),
                node_tolerance: 0,
            })
        }
    }

    struct EventsOnlyStub;

    impl OpsEventsBackend for EventsOnlyStub {
        fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
            Ok(vec![])
        }
    }

    fn count_quotas(policy: &dyn OpsPolicyBackend) -> usize {
        policy.list_quotas().unwrap().len()
    }

    fn count_outbox(events: &impl OpsEventsBackend) -> usize {
        events.list_outbox(0, 10).unwrap().len()
    }

    #[test]
    fn sub_traits_compose_into_object_safe_ops_backend_and_arc_blanket() {
        let backend: Arc<dyn OpsBackend> = Arc::new(StubOpsBackend);
        let nested: Arc<Arc<dyn OpsBackend>> = Arc::new(backend.clone());

        assert_eq!(count_quotas(&*backend as &dyn OpsPolicyBackend), 0);
        assert_eq!(count_outbox(&nested), 0);
        assert!(
            (&*backend as &dyn OpsTelemetryBackend)
                .preflight()
                .unwrap()
                .ready
        );

        assert_eq!(count_outbox(&EventsOnlyStub), 0);
    }
}
