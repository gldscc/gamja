//! Telemetry rollup, doctor, preflight, and erasure-policy summary proxies.

use super::{ErasureSummaryReply, OpsProxyService};
use crate::shared::now_ms;
use contracts::{
    agent::NodeState,
    ops::{
        ClusterTelemetrySummary, DoctorCheckItem, DoctorCheckStatus, DoctorReport,
        NodeTelemetrySnapshot, PreflightReport, RollupWindow, compute_zero_knob_limits,
    },
    replication::{
        AutoSchemeResolution, ErasurePolicy, ErasureScheme, resolve_auto_erasure_scheme,
    },
};
use model::Result;

impl OpsProxyService {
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
