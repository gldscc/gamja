//! Backend port trait and Controller / InMemory strategies for `OpsProxyService`.

use super::{
    ErasureSummaryReply,
    telemetry::{
        build_erasure_reply, derive_doctor_from_provider, derive_erasure_from_provider,
        derive_preflight_from_provider, derive_telemetry_from_provider,
    },
};
use crate::{provider::ClusterProvider, shared::proxy_transport::ProxyTransport};
use ::hooks::HookEngine;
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
use model::{Error, Result};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use transport::ControllerClient;

const MAX_INMEMORY_OUTBOX: usize = 512;

pub type OpsFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting cluster Controller RPCs vs standalone in-memory ops state.
pub trait OpsBackend: Send + Sync {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>>;
    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota>;
    fn list_ilm(&self) -> Result<Vec<IlmPolicy>>;
    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy>;
    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>>;
    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule>;
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>>;
    fn record_synthetic_event(&self, event: CloudEvent);
    fn list_hooks(&self) -> Result<Vec<HookConfig>>;
    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig>;
    fn delete_hook(&self, hook_id: &str) -> Result<()>;
    fn resolve_hook_for_test(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>>;
    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>>;
    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord>;
    fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary>;
    fn doctor(&self) -> Result<DoctorReport>;
    fn preflight(&self) -> Result<PreflightReport>;
    fn erasure_summary(&self) -> Result<ErasureSummaryReply>;
}

/// Controller-backed ops strategy forwarding control-plane ops to `ControllerClient`.
pub struct ControllerOpsBackend {
    controller: ControllerClient,
    provider: Arc<ClusterProvider>,
}

impl ControllerOpsBackend {
    pub fn new(controller: ControllerClient, provider: Arc<ClusterProvider>) -> Self {
        Self {
            controller,
            provider,
        }
    }
}

impl OpsBackend for ControllerOpsBackend {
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

    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.controller.list_outbox_events(since_seq, limit)
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}

    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.controller.list_hooks()
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.controller.upsert_hook(req)
    }

    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        self.controller.delete_hook(hook_id)
    }

    fn resolve_hook_for_test(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>> {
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

#[derive(Default)]
struct InMemoryOpsState {
    next_seq: u64,
    outbox: VecDeque<OutboxEventRecord>,
    quotas: BTreeMap<String, TenantQuota>,
    ilm: BTreeMap<String, IlmPolicy>,
    schedules: BTreeMap<String, SnapshotSchedule>,
}

/// Standalone / test in-memory ops strategy backed by local `HookEngine` and `ClusterProvider`.
pub struct InMemoryOpsBackend {
    provider: Arc<ClusterProvider>,
    hook_engine: Arc<HookEngine>,
    state: Mutex<InMemoryOpsState>,
}

impl InMemoryOpsBackend {
    pub fn new(provider: Arc<ClusterProvider>, hook_engine: Arc<HookEngine>) -> Self {
        Self {
            provider,
            hook_engine,
            state: Mutex::new(InMemoryOpsState::default()),
        }
    }

    fn lock_state(&self, msg: &'static str) -> Result<std::sync::MutexGuard<'_, InMemoryOpsState>> {
        self.state
            .lock()
            .map_err(|_| Error::ResourceExhausted(msg.into()))
    }
}

impl OpsBackend for InMemoryOpsBackend {
    fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        Ok(self
            .lock_state("quota lock poisoned")?
            .quotas
            .values()
            .cloned()
            .collect())
    }

    fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        self.lock_state("quota lock poisoned")?
            .quotas
            .insert(quota.tenant_id.clone(), quota.clone());
        Ok(quota)
    }

    fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        Ok(self
            .lock_state("ilm lock poisoned")?
            .ilm
            .values()
            .cloned()
            .collect())
    }

    fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        self.lock_state("ilm lock poisoned")?
            .ilm
            .insert(policy.policy_id.clone(), policy.clone());
        Ok(policy)
    }

    fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        Ok(self
            .lock_state("schedules lock poisoned")?
            .schedules
            .values()
            .cloned()
            .collect())
    }

    fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        self.lock_state("schedules lock poisoned")?
            .schedules
            .insert(schedule.schedule_id.clone(), schedule.clone());
        Ok(schedule)
    }

    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        let guard = self.lock_state("outbox lock poisoned")?;
        Ok(guard
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    fn record_synthetic_event(&self, event: CloudEvent) {
        if let Ok(mut guard) = self.state.lock() {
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

    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Ok(self.hook_engine.list_hooks())
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.hook_engine
            .get_hook(&req.id)
            .ok_or_else(|| Error::Backend(Box::new(std::io::Error::other("hook store error"))))
    }

    fn delete_hook(&self, _hook_id: &str) -> Result<()> {
        Ok(())
    }

    fn resolve_hook_for_test(&self, _hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        Ok(None)
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        Ok(self.hook_engine.list_dlq())
    }

    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> OpsFuture<'a, HookDeliveryRecord> {
        let engine = Arc::clone(&self.hook_engine);
        let entry_id = entry_id.to_owned();
        Box::pin(async move {
            engine
                .replay_dlq(&entry_id)
                .await
                .map_err(|_| Error::NotFound)
        })
    }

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
