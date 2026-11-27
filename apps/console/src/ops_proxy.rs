#![forbid(unsafe_code)]
//! Console API proxies for Events/SSE, Native Hooks + DLQ, Telemetry rollups,
//! Doctor/Preflight, Quotas, ILM, Backup Schedules, and `ErasurePolicy::Auto` summary.

use crate::provider::ClusterProvider;
use contracts::{
    agent::NodeState,
    events::{
        CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDlqEntry, HookUpsertRequest,
        OutboxEventRecord,
    },
    ops::{
        ClusterTelemetrySummary, DoctorCheckItem, DoctorCheckStatus, DoctorReport, IlmPolicy,
        NodeTelemetrySnapshot, PreflightReport, RollupWindow, SnapshotSchedule, TenantQuota,
        compute_zero_knob_limits,
    },
    replication::{
        AutoSchemeResolution, ErasurePolicy, ErasureScheme, resolve_auto_erasure_scheme,
    },
};
use hooks::{HookDispatcherConfig, HookEngine};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use transport::ControllerClient;

const MAX_FALLBACK_OUTBOX: usize = 512;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookTestRequest {
    #[serde(default)]
    pub hook_id: Option<String>,
    #[serde(default)]
    pub hook: Option<HookUpsertRequest>,
    #[serde(default)]
    pub summary: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ErasureSummaryReply {
    pub policy: ErasurePolicy,
    pub healthy_nodes: usize,
    pub resolution: AutoSchemeResolution,
    pub active_policy_id: String,
    pub parity_layout: String,
    pub node_tolerance: usize,
}

#[derive(Default)]
struct DirectFallbackState {
    next_seq: u64,
    outbox: VecDeque<OutboxEventRecord>,
    quotas: BTreeMap<String, TenantQuota>,
    ilm: BTreeMap<String, IlmPolicy>,
    schedules: BTreeMap<String, SnapshotSchedule>,
}

/// Proxy service backed by `ControllerClient` when available, with clean
/// metadata-derived fallback in direct single-agent mode.
pub struct OpsProxyService {
    provider: std::sync::Arc<ClusterProvider>,
    controller: Option<ControllerClient>,
    hook_engine: HookEngine,
    fallback: Mutex<DirectFallbackState>,
}

impl OpsProxyService {
    pub fn new(
        provider: std::sync::Arc<ClusterProvider>,
        controller: Option<ControllerClient>,
    ) -> Result<Self> {
        let hook_engine = HookEngine::new(HookDispatcherConfig {
            max_retries: 0,
            ..HookDispatcherConfig::default()
        })
        .map_err(|e| Error::Backend(Box::new(std::io::Error::other(e.to_string()))))?;
        Ok(Self {
            provider,
            controller,
            hook_engine,
            fallback: Mutex::new(DirectFallbackState::default()),
        })
    }

    pub(crate) fn provider(&self) -> &std::sync::Arc<ClusterProvider> {
        &self.provider
    }

    pub fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        let bounded = limit.clamp(1, 512);
        if let Some(ctrl) = &self.controller {
            return ctrl.list_outbox_events(since_seq, bounded);
        }
        let guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("outbox lock poisoned".into()))?;
        Ok(guard
            .outbox
            .iter()
            .filter(|rec| rec.seq > since_seq)
            .take(bounded)
            .cloned()
            .collect())
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        if let Some(ctrl) = &self.controller {
            return ctrl.list_hooks();
        }
        Ok(self.hook_engine.list_hooks())
    }

    pub fn upsert_hook(&self, req: HookUpsertRequest) -> Result<HookConfig> {
        req.validate()?;
        let _ = self.hook_engine.upsert_hook(&req);
        if let Some(ctrl) = &self.controller {
            return ctrl.upsert_hook(&req);
        }
        self.hook_engine
            .get_hook(&req.id)
            .ok_or_else(|| Error::Backend(Box::new(std::io::Error::other("hook store error"))))
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<serde_json::Value> {
        let _ = self.hook_engine.remove_hook(hook_id);
        if let Some(ctrl) = &self.controller {
            ctrl.delete_hook(hook_id)?;
            return Ok(serde_json::json!({ "deleted": true, "hook_id": hook_id }));
        }
        Ok(serde_json::json!({ "deleted": true, "hook_id": hook_id }))
    }

    pub async fn test_hook(&self, req: HookTestRequest) -> Result<serde_json::Value> {
        let target_id = if let Some(hook) = req.hook {
            hook.validate()?;
            let id = hook.id.clone();
            self.hook_engine
                .upsert_hook(&hook)
                .map_err(|e| Error::InvalidArgument(leak_static_msg(e.to_string())))?;
            id
        } else if let Some(id) = req.hook_id {
            if self.hook_engine.get_hook(&id).is_none()
                && let Some(ctrl) = &self.controller
                && let Ok(list) = ctrl.list_hooks()
                && let Some(found) = list.into_iter().find(|h| h.id == id)
            {
                let upsert = HookUpsertRequest {
                    id: found.id,
                    name: found.name,
                    preset: found.preset,
                    url: found.url,
                    secret: None,
                    enabled: found.enabled,
                    dedup_window_secs: 0,
                    filter: found.filter,
                };
                let _ = self.hook_engine.upsert_hook(&upsert);
            }
            id
        } else {
            return Err(Error::InvalidArgument("test_hook requires hook_id or hook"));
        };

        if self.hook_engine.get_hook(&target_id).is_none() {
            return Err(Error::NotFound);
        }
        let now = now_ms();
        let evt = CloudEvent::new(
            format!("test-hook-{now}"),
            "gamja-console",
            "io.gamja.hook.test",
            now,
            target_id.clone(),
            EventSeverity::Info,
            serde_json::json!({
                "summary": req.summary.unwrap_or_else(|| "Gamja Console synthetic webhook test".to_owned()),
                "hook_id": target_id,
            }),
        );
        self.record_fallback_event(evt.clone());
        let report = self
            .hook_engine
            .send_test_event(&target_id, &evt)
            .await
            .map_err(|e| Error::Backend(Box::new(std::io::Error::other(e.to_string()))))?;
        let ok = report
            .record
            .as_ref()
            .is_some_and(|r| r.status == contracts::events::HookDeliveryStatus::Delivered);
        Ok(serde_json::json!({
            "ok": ok,
            "hook_id": report.hook_id,
            "suppressed_dedup": report.suppressed_dedup,
            "skipped_filter": report.skipped_filter,
            "skipped_circuit_open": report.skipped_circuit_open,
            "record": report.record,
            "dlq_entry": report.dlq_entry,
        }))
    }

    pub fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        if let Some(ctrl) = &self.controller {
            return ctrl.list_hook_dlq();
        }
        Ok(self.hook_engine.list_dlq())
    }

    pub async fn replay_hook_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        if let Some(ctrl) = &self.controller {
            return ctrl.replay_hook_dlq(entry_id);
        }
        self.hook_engine
            .replay_dlq(entry_id)
            .await
            .map_err(|_| Error::NotFound)
    }

    pub fn telemetry(&self, window: RollupWindow) -> Result<ClusterTelemetrySummary> {
        let view = self.provider.cluster_view().ok();
        if let Some(ctrl) = &self.controller
            && let Ok(mut summary) = ctrl.cluster_telemetry(window)
        {
            if let Some(v) = view {
                summary.apply_overview_bands(v.telemetry_bands);
            }
            return Ok(summary);
        }
        let view = match view {
            Some(v) => v,
            None => self.provider.cluster_view()?,
        };
        let now = now_ms();
        let mut total_cap = 0u64;
        let mut used_cap = 0u64;
        let mut healthy = 0usize;
        let mut degraded = 0usize;
        let mut nodes = Vec::with_capacity(view.agents.len());
        for a in &view.agents {
            total_cap = total_cap.saturating_add(a.disk.capacity_bytes);
            used_cap = used_cap.saturating_add(a.disk.committed_bytes);
            if matches!(a.node_state, NodeState::Active | NodeState::Cordoned) {
                healthy += 1;
            } else {
                degraded += 1;
            }
            nodes.push(NodeTelemetrySnapshot {
                node_id: a.node_id.clone(),
                captured_at_ms: now,
                window,
                cpu_usage_pct: 0.0,
                memory_used_bytes: a.memory.used_bytes,
                memory_total_bytes: a.memory.budget_bytes,
                disk_used_bytes: a.disk.committed_bytes,
                disk_total_bytes: a.disk.capacity_bytes,
                iops_read: 0,
                iops_write: 0,
                throughput_read_bps: 0,
                throughput_write_bps: 0,
                p99_latency_us: 0,
                samples: Vec::new(),
            });
        }
        let mut summary = ClusterTelemetrySummary {
            captured_at_ms: now,
            window,
            total_nodes: view.agents.len(),
            healthy_nodes: healthy,
            degraded_nodes: degraded,
            total_capacity_bytes: total_cap,
            used_capacity_bytes: used_cap,
            total_iops: 0,
            total_bandwidth_bps: 0,
            p99_latency_us: (view.telemetry_bands.p99_ms * 1000.0) as u64,
            nodes,
            ..ClusterTelemetrySummary::default()
        };
        summary.apply_overview_bands(view.telemetry_bands);
        Ok(summary)
    }

    pub fn doctor(&self) -> Result<DoctorReport> {
        if let Some(ctrl) = &self.controller
            && let Ok(rep) = ctrl.doctor_report()
        {
            return Ok(rep);
        }
        let view = self.provider.cluster_view()?;
        let checks = vec![
            DoctorCheckItem {
                id: "nodes.reachable".into(),
                category: "cluster".into(),
                status: if view.agents.is_empty() {
                    DoctorCheckStatus::Warn
                } else {
                    DoctorCheckStatus::Pass
                },
                summary: format!("{} storage agent(s) visible", view.agents.len()),
                remediation: None,
            },
            DoctorCheckItem {
                id: "quorum.safety".into(),
                category: "replication".into(),
                status: if view.replica_groups.iter().any(|g| g.sub_quorum_fail_closed) {
                    DoctorCheckStatus::Fail
                } else {
                    DoctorCheckStatus::Pass
                },
                summary: format!("{} replica group(s) checked", view.replica_groups.len()),
                remediation: None,
            },
        ];
        Ok(DoctorReport::from_checks(now_ms(), checks))
    }

    pub fn preflight(&self) -> Result<PreflightReport> {
        if let Some(ctrl) = &self.controller
            && let Ok(rep) = ctrl.preflight_report()
        {
            return Ok(rep);
        }
        let view = self.provider.cluster_view()?;
        let total_ram = view.agents.first().map_or(4 * 1024 * 1024 * 1024, |a| {
            a.memory.budget_bytes.max(1024 * 1024)
        });
        let disks = view.agents.first().map_or(1, |a| a.devices.len().max(1));
        let limits = compute_zero_knob_limits(total_ram, 4, disks, None);
        Ok(PreflightReport {
            generated_at_ms: now_ms(),
            ready: !view.agents.is_empty(),
            checks: self.doctor()?.checks,
            limits: Some(limits),
        })
    }

    pub fn list_quotas(&self) -> Result<Vec<TenantQuota>> {
        if let Some(ctrl) = &self.controller {
            return ctrl.list_tenant_quotas();
        }
        Ok(self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("quota lock poisoned".into()))?
            .quotas
            .values()
            .cloned()
            .collect())
    }

    pub fn upsert_quota(&self, quota: TenantQuota) -> Result<TenantQuota> {
        quota.validate()?;
        if let Some(ctrl) = &self.controller {
            return ctrl.upsert_tenant_quota(&quota);
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("quota lock poisoned".into()))?;
        guard.quotas.insert(quota.tenant_id.clone(), quota.clone());
        Ok(quota)
    }

    pub fn list_ilm(&self) -> Result<Vec<IlmPolicy>> {
        if let Some(ctrl) = &self.controller {
            return ctrl.list_ilm_policies();
        }
        Ok(self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("ilm lock poisoned".into()))?
            .ilm
            .values()
            .cloned()
            .collect())
    }

    pub fn upsert_ilm(&self, policy: IlmPolicy) -> Result<IlmPolicy> {
        policy.validate()?;
        if let Some(ctrl) = &self.controller {
            return ctrl.upsert_ilm_policy(&policy);
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("ilm lock poisoned".into()))?;
        guard.ilm.insert(policy.policy_id.clone(), policy.clone());
        Ok(policy)
    }

    pub fn list_backup_schedules(&self) -> Result<Vec<SnapshotSchedule>> {
        if let Some(ctrl) = &self.controller {
            return ctrl.list_snapshot_schedules();
        }
        Ok(self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("schedules lock poisoned".into()))?
            .schedules
            .values()
            .cloned()
            .collect())
    }

    pub fn upsert_backup_schedule(&self, schedule: SnapshotSchedule) -> Result<SnapshotSchedule> {
        schedule.validate()?;
        if let Some(ctrl) = &self.controller {
            return ctrl.upsert_snapshot_schedule(&schedule);
        }
        let mut guard = self
            .fallback
            .lock()
            .map_err(|_| Error::ResourceExhausted("schedules lock poisoned".into()))?;
        guard
            .schedules
            .insert(schedule.schedule_id.clone(), schedule.clone());
        Ok(schedule)
    }

    pub fn erasure_summary(&self) -> Result<ErasureSummaryReply> {
        if let Some(ctrl) = &self.controller
            && let Ok(status) = ctrl.get_erasure_status()
        {
            return Ok(build_erasure_reply(
                status.policy,
                status.healthy_nodes,
                status.resolution,
                status.active_policy_id,
            ));
        }
        let view = self.provider.cluster_view()?;
        let healthy_nodes = view
            .agents
            .iter()
            .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
            .count();
        let single_devices = view.agents.first().map_or(0, |a| a.devices.len());
        let resolution = resolve_auto_erasure_scheme(
            ErasurePolicy::Auto,
            healthy_nodes,
            single_devices,
            single_devices >= 4,
            None,
        );
        Ok(build_erasure_reply(
            ErasurePolicy::Auto,
            healthy_nodes,
            resolution,
            "default".to_owned(),
        ))
    }

    fn record_fallback_event(&self, event: CloudEvent) {
        if let Ok(mut guard) = self.fallback.lock() {
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            guard.outbox.push_back(OutboxEventRecord {
                seq,
                created_at_ms: event.time_ms,
                event,
            });
            while guard.outbox.len() > MAX_FALLBACK_OUTBOX {
                guard.outbox.pop_front();
            }
        }
    }
}

fn build_erasure_reply(
    policy: ErasurePolicy,
    healthy_nodes: usize,
    resolution: AutoSchemeResolution,
    active_policy_id: String,
) -> ErasureSummaryReply {
    let (parity_layout, node_tolerance) = match resolution.tier2_scheme {
        Some(scheme) => (format_scheme(scheme), scheme.guaranteed_tolerable_losses()),
        None => {
            let tol = resolution.tier1_replicas.saturating_sub(1) / 2;
            let layout = if resolution.tier1_replicas <= 1 {
                "1-way single-node (no parity)".to_owned()
            } else {
                format!("{}-way synchronous mirror", resolution.tier1_replicas)
            };
            (layout, tol)
        }
    };
    ErasureSummaryReply {
        policy,
        healthy_nodes,
        resolution,
        active_policy_id,
        parity_layout,
        node_tolerance,
    }
}

fn format_scheme(scheme: ErasureScheme) -> String {
    match scheme {
        ErasureScheme::Rs {
            data_shards,
            parity_shards,
        } => format!(
            "RS({data_shards}+{parity_shards}) · {data_shards} data + {parity_shards} parity"
        ),
        ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => format!(
            "LRC({data_shards}+{local_parities}+{global_parities}) · {data_shards} data + {local_parities} local + {global_parities} global"
        ),
    }
}

fn leak_static_msg(msg: String) -> &'static str {
    if msg.contains("url") {
        "invalid hook url"
    } else if msg.contains("secret") {
        "invalid hook secret"
    } else {
        "invalid hook request"
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
