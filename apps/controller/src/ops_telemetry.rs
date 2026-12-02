//! Cluster-wide telemetry rollup + 3-band overview aggregation for `gamja-controller`.

use crate::{
    consensus::ConsensusEngine,
    planes::{DurableControlPlane, EphemeralControlPlane},
};
use contracts::{
    agent::NodeState,
    ops::{
        CapacityWaterfall, ClusterTelemetrySummary, ElasticMemorySummary, MAX_MICRO_STORE_CELLS,
        MetricSample, MicroStoreCell, NodeTelemetrySnapshot, OverviewTelemetryBands, QosPipeStats,
        ReadWritePoint, ReadWriteSeries, RollupWindow, WorkloadMix, default_latency_histogram,
    },
};
use model::Result;
use pki::unix_now_ms;
use std::collections::BTreeMap;

pub(crate) fn build_cluster_telemetry(
    consensus: &ConsensusEngine,
    window: RollupWindow,
) -> Result<ClusterTelemetrySummary> {
    consensus.ephemeral().cluster_telemetry(consensus, window)
}

pub(crate) fn build_cluster_telemetry_from_planes(
    durable: &dyn DurableControlPlane,
    ephemeral: &dyn EphemeralControlPlane,
    window: RollupWindow,
) -> Result<ClusterTelemetrySummary> {
    let store = durable.store();
    let agents = ephemeral.merge_agents(store.list_agents()?);
    let now_ms = unix_now_ms();

    let mut healthy_nodes = 0usize;
    let mut degraded_nodes = 0usize;
    let mut total_capacity_bytes = 0u64;
    let mut used_capacity_bytes = 0u64;
    let mut mem_used_sum = 0u64;
    let mut mem_budget_sum = 0u64;
    let mut p0_total = 0u64;
    let mut p1_total = 0u64;
    let mut credit_stalls = 0u64;
    let mut scrub_healthy = 0u64;
    let mut scrub_total = 0u64;
    let mut nodes = Vec::with_capacity(agents.len());
    let mut micro_stores = Vec::with_capacity(agents.len().min(MAX_MICRO_STORE_CELLS));

    for agent in &agents {
        if matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            healthy_nodes += 1;
        } else {
            degraded_nodes += 1;
        }
        let (mem_used, mem_total, disk_used, disk_total, tx_count, cache_hits) = if let Some(st) =
            &agent.last_status
        {
            mem_used_sum = mem_used_sum.saturating_add(st.memory.used_bytes);
            mem_budget_sum = mem_budget_sum.saturating_add(st.memory.budget_bytes);
            p0_total = p0_total.saturating_add(st.activity.transactions as u64);
            p1_total = p1_total.saturating_add(st.activity.read_views as u64);
            credit_stalls = credit_stalls
                .saturating_add((st.activity.write_waiters + st.activity.journal_waiters) as u64);
            if let Some(rec) = st
                .replication
                .as_ref()
                .and_then(|r| r.last_reconcile.as_ref())
            {
                scrub_healthy = scrub_healthy.saturating_add(rec.stripes_healthy);
                scrub_total = scrub_total
                    .saturating_add(rec.stripes_healthy)
                    .saturating_add(rec.stripes_degraded);
            }
            if micro_stores.len() < MAX_MICRO_STORE_CELLS {
                let pressure_pct = if st.memory.budget_bytes > 0 {
                    (st.memory.used_bytes as f64 / st.memory.budget_bytes as f64 * 100.0)
                        .clamp(0.0, 100.0)
                } else {
                    0.0
                };
                micro_stores.push(MicroStoreCell {
                    id: agent.node_id.clone(),
                    latency_ms: 0.0,
                    pressure_pct,
                    in_flight_maintenance: st
                        .in_flight_maintenance
                        .iter()
                        .map(|k| k.as_str().to_owned())
                        .collect(),
                    memory_lease_bytes: st.memory.used_bytes,
                });
            }
            (
                st.memory.used_bytes,
                st.memory.budget_bytes,
                st.disk.committed_bytes,
                st.disk.capacity_bytes,
                st.activity.transactions as u64,
                st.memory.s3_fifo_hits_total,
            )
        } else {
            if micro_stores.len() < MAX_MICRO_STORE_CELLS {
                micro_stores.push(MicroStoreCell {
                    id: agent.node_id.clone(),
                    latency_ms: 0.0,
                    pressure_pct: 0.0,
                    in_flight_maintenance: Vec::new(),
                    memory_lease_bytes: 0,
                });
            }
            (0, 0, 0, 0, 0, 0)
        };
        total_capacity_bytes = total_capacity_bytes.saturating_add(disk_total);
        used_capacity_bytes = used_capacity_bytes.saturating_add(disk_used);
        nodes.push(NodeTelemetrySnapshot {
            node_id: agent.node_id.clone(),
            captured_at_ms: agent.last_heartbeat_ms.max(now_ms),
            window,
            cpu_usage_pct: 0.0,
            memory_used_bytes: mem_used,
            memory_total_bytes: mem_total,
            disk_used_bytes: disk_used,
            disk_total_bytes: disk_total,
            iops_read: 0,
            iops_write: tx_count,
            throughput_read_bps: 0,
            throughput_write_bps: 0,
            p99_latency_us: 0,
            samples: vec![
                MetricSample {
                    name: "agent.activity.transactions".into(),
                    timestamp_ms: now_ms,
                    value: tx_count as f64,
                    p50: None,
                    p95: None,
                    p99: None,
                    labels: BTreeMap::from([("window".into(), window.as_str().into())]),
                },
                MetricSample {
                    name: "agent.cache.s3_fifo_hits_total".into(),
                    timestamp_ms: now_ms,
                    value: cache_hits as f64,
                    p50: None,
                    p95: None,
                    p99: None,
                    labels: BTreeMap::from([("window".into(), window.as_str().into())]),
                },
            ],
        });
    }

    let total_iops: u64 = nodes.iter().map(|n| n.iops_read + n.iops_write).sum();
    let total_bandwidth_bps: u64 = nodes
        .iter()
        .map(|n| n.throughput_read_bps + n.throughput_write_bps)
        .sum();
    let delta_overlay_pressure_pct = if mem_budget_sum > 0 {
        (mem_used_sum as f64 / mem_budget_sum as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let scrub_pct = if scrub_total > 0 {
        (scrub_healthy as f64 / scrub_total as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let quic_pct = if healthy_nodes > 0 { 100.0 } else { 0.0 };
    let series_point = ReadWritePoint {
        ts_ms: now_ms,
        read_bps: 0.0,
        write_bps: 0.0,
        read_iops: 0.0,
        write_iops: total_iops as f64,
    };
    let bands = OverviewTelemetryBands {
        read_write_series: ReadWriteSeries {
            m15: vec![series_point],
            h1: vec![series_point],
            h6: vec![series_point],
        },
        latency_histogram: default_latency_histogram(),
        p50_ms: 0.0,
        p99_ms: 0.0,
        qos_pipe: QosPipeStats {
            p0: p0_total,
            p1: p1_total,
            p2: scrub_total,
            credit_stalls,
            quic_pct,
        },
        micro_stores,
        capacity_waterfall: CapacityWaterfall {
            logical: used_capacity_bytes,
            fastcdc: used_capacity_bytes,
            zstd: used_capacity_bytes,
            physical: used_capacity_bytes,
        },
        elastic_memory: ElasticMemorySummary {
            used: mem_used_sum,
            budget: mem_budget_sum,
        },
        delta_overlay_pressure_pct,
        scrub_pct,
        workload_mix: WorkloadMix::default(),
    };

    let mut summary = ClusterTelemetrySummary {
        captured_at_ms: now_ms,
        window,
        total_nodes: agents.len(),
        healthy_nodes,
        degraded_nodes,
        total_capacity_bytes,
        used_capacity_bytes,
        total_iops,
        total_bandwidth_bps,
        p99_latency_us: nodes.iter().map(|n| n.p99_latency_us).max().unwrap_or(0),
        nodes,
        ..ClusterTelemetrySummary::default()
    };
    summary.apply_overview_bands(bands);
    Ok(summary)
}
