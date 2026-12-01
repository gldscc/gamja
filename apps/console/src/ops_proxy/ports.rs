//! Segregated ISP backend ports for [`super::OpsProxyService`].
//!
//! Splits the console control-plane backend into four cohesive capability boundaries:
//! - [`OpsPolicyBackend`]: tenant quotas, ILM lifecycle policies, and snapshot schedules.
//! - [`OpsEventsBackend`]: outbox event listing and synthetic test event recording.
//! - [`OpsHooksBackend`]: webhook configuration CRUD, test resolution, and DLQ replay.
//! - [`OpsTelemetryBackend`]: cluster telemetry rollups, doctor, preflight, and erasure summaries.
//!
//! [`OpsBackend`] composes all four sub-traits via a blanket implementation so callers can
//! depend on the narrowest capability they need while services inject a single
//! `Arc<dyn OpsBackend>`.

use super::ErasureSummaryReply;
use contracts::{
    events::{
        CloudEvent, HookConfig, HookDeliveryRecord, HookDlqEntry, HookUpsertRequest,
        OutboxEventRecord,
    },
    ops::{
        ClusterTelemetrySummary, DoctorReport, IlmPolicy, PreflightReport, RollupWindow,
        SnapshotSchedule, TenantQuota,
    },
};
use model::Result;
use std::{future::Future, pin::Pin, sync::Arc};

/// Boxed `Send` future returned by asynchronous ops-backend methods.
pub type OpsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Control-plane governance policy capability: tenant quotas, ILM policies, and backup schedules.
pub trait OpsPolicyBackend: Send + Sync {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>>;
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota>;
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>>;
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy>;
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>>;
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule>;
}

/// Event-stream capability: outbox pagination and synthetic test event recording.
pub trait OpsEventsBackend: Send + Sync {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>>;
    fn record_synthetic_event(&self, event: CloudEvent);
}

/// Native webhook and dead-letter queue capability: CRUD, test lookup, and DLQ replay.
pub trait OpsHooksBackend: Send + Sync {
    fn list_hooks(&self) -> Result<Vec<HookConfig>>;
    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig>;
    fn delete_hook(&self, hook_id: &str) -> Result<()>;
    fn resolve_hook_for_test(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>>;
    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>>;
    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord>;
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
/// [`OpsEventsBackend`], [`OpsHooksBackend`], and [`OpsTelemetryBackend`].
pub trait OpsBackend:
    OpsPolicyBackend + OpsEventsBackend + OpsHooksBackend + OpsTelemetryBackend
{
}

impl<T> OpsBackend for T where
    T: OpsPolicyBackend + OpsEventsBackend + OpsHooksBackend + OpsTelemetryBackend + ?Sized
{
}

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
    fn record_synthetic_event(&self, event: CloudEvent) {
        (**self).record_synthetic_event(event);
    }
}

impl<T: OpsHooksBackend + ?Sized> OpsHooksBackend for Arc<T> {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        (**self).list_hooks()
    }
    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        (**self).upsert_hook(req)
    }
    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        (**self).delete_hook(hook_id)
    }
    fn resolve_hook_for_test(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        (**self).resolve_hook_for_test(hook_id)
    }
    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        (**self).list_hook_dlq()
    }
    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
        (**self).replay_hook_dlq(entry_id)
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
    use model::Error;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StubOpsBackend {
        synthetic_recorded: AtomicUsize,
    }

    impl StubOpsBackend {
        fn new() -> Self {
            Self {
                synthetic_recorded: AtomicUsize::new(0),
            }
        }
    }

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
        fn record_synthetic_event(&self, _event: CloudEvent) {
            self.synthetic_recorded.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl OpsHooksBackend for StubOpsBackend {
        fn list_hooks(&self) -> Result<Vec<HookConfig>> {
            Ok(vec![])
        }
        fn upsert_hook(&self, _req: &HookUpsertRequest) -> Result<HookConfig> {
            Err(Error::NotFound)
        }
        fn delete_hook(&self, _hook_id: &str) -> Result<()> {
            Ok(())
        }
        fn resolve_hook_for_test(&self, _hook_id: &str) -> Result<Option<HookUpsertRequest>> {
            Ok(None)
        }
        fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
            Ok(vec![])
        }
        fn replay_hook_dlq<'a>(&'a self, _entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
            Box::pin(async { Err(Error::NotFound) })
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

    struct EventsOnlyStub(AtomicUsize);

    impl OpsEventsBackend for EventsOnlyStub {
        fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
            Ok(vec![])
        }
        fn record_synthetic_event(&self, _event: CloudEvent) {
            self.0.fetch_add(1, Ordering::Relaxed);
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
        let stub = Arc::new(StubOpsBackend::new());
        let backend: Arc<dyn OpsBackend> = stub.clone();
        let nested: Arc<Arc<dyn OpsBackend>> = Arc::new(backend.clone());

        assert_eq!(count_quotas(&*backend as &dyn OpsPolicyBackend), 0);
        assert_eq!(count_outbox(&nested), 0);
        assert!(
            (&*backend as &dyn OpsHooksBackend)
                .list_hooks()
                .unwrap()
                .is_empty()
        );
        assert!(
            (&*backend as &dyn OpsTelemetryBackend)
                .preflight()
                .unwrap()
                .ready
        );

        let evt = CloudEvent::new(
            "id-1",
            "test",
            "io.gamja.test",
            1,
            "subj",
            contracts::events::EventSeverity::Info,
            serde_json::json!({}),
        );
        (&*backend as &dyn OpsEventsBackend).record_synthetic_event(evt.clone());
        assert_eq!(stub.synthetic_recorded.load(Ordering::Relaxed), 1);

        let events_only = EventsOnlyStub(AtomicUsize::new(0));
        assert_eq!(count_outbox(&events_only), 0);
        events_only.record_synthetic_event(evt);
        assert_eq!(events_only.0.load(Ordering::Relaxed), 1);
    }
}
