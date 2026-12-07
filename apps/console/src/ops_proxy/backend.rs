//! Controller and fail-closed unavailable implementations of the segregated [`OpsBackend`] sub-traits.

use super::ports::{
    OpsEventsBackend, OpsFuture, OpsHooksBackend, OpsPolicyBackend, OpsTelemetryBackend,
};

use super::{
    ErasureSummaryReply,
    telemetry::{
        build_erasure_reply, derive_doctor_from_provider, derive_erasure_from_provider,
        derive_preflight_from_provider, derive_telemetry_from_provider,
    },
};
use crate::{
    provider::ClusterProvider,
    shared::{controller_unavailable, proxy_transport::ProxyTransport},
};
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
use std::sync::Arc;
use transport::ControllerClient;

/// Controller-backed ops strategy forwarding control-plane ops to `ControllerClient`.
pub struct ControllerOpsBackend {
    controller: ControllerClient,
    provider: Arc<ClusterProvider>,
    allow_loopback_hooks: bool,
}

impl ControllerOpsBackend {
    pub fn new(
        controller: ControllerClient,
        provider: Arc<ClusterProvider>,
        allow_loopback_hooks: bool,
    ) -> Self {
        Self {
            controller,
            provider,
            allow_loopback_hooks,
        }
    }
}

impl OpsPolicyBackend for ControllerOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        self.controller.list_tenant_quotas()
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.controller.upsert_tenant_quota(&quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        self.controller.list_ilm_policies()
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.controller.upsert_ilm_policy(&policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        self.controller.list_snapshot_schedules()
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.controller.upsert_snapshot_schedule(&schedule)
    }
}

impl OpsEventsBackend for ControllerOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.controller.list_outbox_events(since_seq, limit)
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

impl OpsHooksBackend for ControllerOpsBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.controller.list_hooks()
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.controller
            .upsert_hook_with_loopback(req, self.allow_loopback_hooks)
    }

    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        self.controller.delete_hook(hook_id)
    }

    fn resolve_hook_upsert(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        let Ok(list) = self.controller.list_hooks() else {
            return Ok(None);
        };
        Ok(list
            .into_iter()
            .find(|h| h.id == hook_id)
            .map(|found| HookUpsertRequest {
                id: found.id,
                name: found.name,
                preset: found.preset,
                url: found.url,
                secret: None,
                enabled: found.enabled,
                dedup_window_secs: 0,
                filter: found.filter,
            }))
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        self.controller.list_hook_dlq()
    }

    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
        let ctrl = self.controller.clone();
        let entry_id = entry_id.to_owned();
        Box::pin(async move {
            ProxyTransport::run_blocking("replay hook dlq worker failed", move || {
                ctrl.replay_hook_dlq(&entry_id)
            })
            .await
        })
    }
}

impl OpsTelemetryBackend for ControllerOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        let view = self.provider.cluster_view().ok();
        if let Ok(mut summary) = self.controller.cluster_telemetry(window) {
            if let Some(v) = view {
                summary.apply_overview_bands(v.telemetry_bands);
            }
            return Ok(summary);
        }
        derive_telemetry_from_provider(&self.provider, window, view)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        if let Ok(rep) = self.controller.doctor_report() {
            return Ok(rep);
        }
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        if let Ok(rep) = self.controller.preflight_report() {
            return Ok(rep);
        }
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        if let Ok(status) = self.controller.get_erasure_status() {
            return Ok(build_erasure_reply(
                status.policy,
                status.healthy_nodes,
                status.resolution,
                status.active_policy_id,
            ));
        }
        derive_erasure_from_provider(&self.provider)
    }
}

/// Fail-closed ops backend used when no cluster controller is configured.
///
/// Control-plane policy, outbox, and webhook operations fail closed with `503 Service Unavailable`;
/// read-only diagnostics still derive live snapshots from `ClusterProvider`.
pub struct UnavailableOpsBackend {
    provider: Arc<ClusterProvider>,
}

impl UnavailableOpsBackend {
    pub fn new(provider: Arc<ClusterProvider>) -> Self {
        Self { provider }
    }
}

impl OpsPolicyBackend for UnavailableOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Err(controller_unavailable())
    }

    fn upsert_quota(&self, _quota: TenantQuota) -> Result<TenantQuota> {
        Err(controller_unavailable())
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Err(controller_unavailable())
    }

    fn upsert_ilm(&self, _policy: IlmPolicy) -> Result<IlmPolicy> {
        Err(controller_unavailable())
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Err(controller_unavailable())
    }

    fn upsert_backup_schedule(&self, _schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        Err(controller_unavailable())
    }
}

impl OpsEventsBackend for UnavailableOpsBackend {
    fn list_outbox(&self, _since_seq: u64, _limit: usize) -> Result<Vec<OutboxEventRecord>> {
        Err(controller_unavailable())
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

impl OpsHooksBackend for UnavailableOpsBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Err(controller_unavailable())
    }

    fn upsert_hook(&self, _req: &HookUpsertRequest) -> Result<HookConfig> {
        Err(controller_unavailable())
    }

    fn delete_hook(&self, _hook_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn resolve_hook_upsert(&self, _hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        Err(controller_unavailable())
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        Err(controller_unavailable())
    }

    fn replay_hook_dlq<'a>(&'a self, _entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
        Box::pin(async { Err(controller_unavailable()) })
    }
}

impl OpsTelemetryBackend for UnavailableOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        derive_telemetry_from_provider(&self.provider, window, None)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        derive_erasure_from_provider(&self.provider)
    }
}

#[cfg(test)]
const MAX_INMEMORY_OUTBOX: usize = 512;

#[cfg(test)]
#[derive(Default)]
struct InMemoryOpsState {
    next_seq: u64,
    outbox: std::collections::VecDeque<OutboxEventRecord>,
    dlq: Vec<HookDlqEntry>,
    quotas: std::collections::BTreeMap<String, TenantQuota>,
    ilm: std::collections::BTreeMap<String, IlmPolicy>,
    schedules: std::collections::BTreeMap<String, SnapshotSchedule>,
}

/// Test-only in-memory ops strategy backed by local `HookEngine` and `ClusterProvider`.
#[cfg(test)]
pub struct InMemoryOpsBackend {
    provider: Arc<ClusterProvider>,
    hook_engine: Arc<::hooks::HookEngine>,
    state: parking_lot::Mutex<InMemoryOpsState>,
}

#[cfg(test)]
impl InMemoryOpsBackend {
    pub fn new(provider: Arc<ClusterProvider>, hook_engine: Arc<::hooks::HookEngine>) -> Self {
        Self {
            provider,
            hook_engine,
            state: parking_lot::Mutex::new(InMemoryOpsState::default()),
        }
    }
}

#[cfg(test)]
impl OpsPolicyBackend for InMemoryOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Ok(self.state.lock().quotas.values().cloned().collect())
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.state
            .lock()
            .quotas
            .insert(quota.tenant_id.clone(), quota.clone());
        Ok(quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Ok(self.state.lock().ilm.values().cloned().collect())
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.state
            .lock()
            .ilm
            .insert(policy.policy_id.clone(), policy.clone());
        Ok(policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Ok(self.state.lock().schedules.values().cloned().collect())
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.state
            .lock()
            .schedules
            .insert(schedule.schedule_id.clone(), schedule.clone());
        Ok(schedule)
    }
}

#[cfg(test)]
impl OpsEventsBackend for InMemoryOpsBackend {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        let guard = self.state.lock();
        Ok(guard
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    fn record_synthetic_event(&self, event: CloudEvent) {
        let mut guard = self.state.lock();
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        guard.outbox.push_back(OutboxEventRecord {
            seq,
            created_at_ms: event.time_ms,
            event,
        });
        while guard.outbox.len() > MAX_INMEMORY_OUTBOX {
            guard.outbox.pop_front();
        }
    }
}

#[cfg(test)]
impl OpsHooksBackend for InMemoryOpsBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Ok(self.hook_engine.list_hooks())
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.hook_engine.upsert_hook(req)?;
        self.hook_engine
            .get_hook(&req.id)
            .ok_or_else(|| model::Error::backend_message("hook store error"))
    }

    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        let _ = self.hook_engine.remove_hook(hook_id);
        Ok(())
    }

    fn resolve_hook_upsert(&self, _hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        Ok(None)
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        Ok(self.state.lock().dlq.clone())
    }

    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
        let engine = Arc::clone(&self.hook_engine);
        let entry = self
            .state
            .lock()
            .dlq
            .iter()
            .find(|e| e.entry_id == entry_id)
            .cloned();
        Box::pin(async move {
            let entry = entry.ok_or(model::Error::NotFound)?;
            let report = engine
                .replay_dlq_entry(&entry)
                .await
                .map_err(|_| model::Error::NotFound)?;
            report.record.ok_or(model::Error::NotFound)
        })
    }
}

#[cfg(test)]
impl OpsTelemetryBackend for InMemoryOpsBackend {
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        derive_telemetry_from_provider(&self.provider, window, None)
    }

    fn doctor(&self) -> Result<DoctorReport> {
        derive_doctor_from_provider(&self.provider)
    }

    fn preflight(&self) -> Result<PreflightReport> {
        derive_preflight_from_provider(&self.provider)
    }

    fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        derive_erasure_from_provider(&self.provider)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ops_proxy::OpsProxyService, shared::error_mapper::ConsoleErrorMapper};
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    fn test_provider() -> Arc<ClusterProvider> {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        Arc::new(ClusterProvider::new(pool, None))
    }

    #[tokio::test]
    async fn ops_proxy_without_controller_fails_closed_with_503() -> Result<()> {
        let svc = OpsProxyService::new(test_provider(), None, true)?;
        let is_503 = |e: model::Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let quota: TenantQuota = serde_json::from_str(
            r#"{"tenant_id":"bucket-a","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}"#,
        )
        .unwrap();
        let ilm: IlmPolicy = serde_json::from_str(
            r#"{"policy_id":"ilm-1","dataset":"bucket-a","rules":[{"id":"r1","prefix":"logs/","action":{"action":"expire","after_days":7},"enabled":true}],"updated_at_ms":1}"#,
        )
        .unwrap();
        let sched: SnapshotSchedule = serde_json::from_str(
            r#"{"schedule_id":"sched-1","dataset":"bucket-a","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true}"#,
        )
        .unwrap();
        let hook: HookUpsertRequest = serde_json::from_str(
            r#"{"id":"h1","name":"H1","preset":"webhook","url":"http://127.0.0.1:9999/hook","enabled":true,"dedup_window_secs":0,"filter":{"event_types":[],"min_severity":"info","subjects":[]}}"#,
        )
        .unwrap();

        assert!(is_503(svc.list_quotas().unwrap_err()));
        assert!(is_503(svc.upsert_quota(quota.clone()).unwrap_err()));
        assert!(is_503(svc.list_ilm().unwrap_err()));
        assert!(is_503(svc.upsert_ilm(ilm.clone()).unwrap_err()));
        assert!(is_503(svc.list_backup_schedules().unwrap_err()));
        assert!(is_503(
            svc.upsert_backup_schedule(sched.clone()).unwrap_err()
        ));
        assert!(is_503(svc.list_outbox(0, 10).unwrap_err()));
        assert!(is_503(svc.list_hooks().unwrap_err()));
        assert!(is_503(svc.upsert_hook(hook.clone()).unwrap_err()));
        assert!(is_503(svc.delete_hook("h1").unwrap_err()));
        assert!(is_503(svc.list_hook_dlq().unwrap_err()));
        assert!(is_503(svc.replay_hook_dlq("e1").await.unwrap_err()));

        // Test-only InMemoryOpsBackend round-trips cleanly when wired explicitly.
        let engine = Arc::new(::hooks::HookEngine::new(::hooks::HookDispatcherConfig {
            max_retries: 0,
            allow_loopback: true,
            ..::hooks::HookDispatcherConfig::default()
        })?);
        let mem = Arc::new(InMemoryOpsBackend::new(
            test_provider(),
            Arc::clone(&engine),
        ));
        let mem_svc = OpsProxyService::with_backend(test_provider(), engine, mem, true);
        mem_svc.upsert_quota(quota)?;
        mem_svc.upsert_ilm(ilm)?;
        mem_svc.upsert_backup_schedule(sched)?;
        mem_svc.upsert_hook(hook)?;
        assert_eq!(mem_svc.list_quotas()?.len(), 1);
        assert_eq!(mem_svc.list_ilm()?.len(), 1);
        assert_eq!(mem_svc.list_backup_schedules()?.len(), 1);
        assert_eq!(mem_svc.list_hooks()?.len(), 1);
        assert!(mem_svc.list_outbox(0, 10)?.is_empty());
        assert!(mem_svc.list_hook_dlq()?.is_empty());
        mem_svc.delete_hook("h1")?;
        assert!(mem_svc.list_hooks()?.is_empty());
        Ok(())
    }
}
