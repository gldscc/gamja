//! Overview 3-band telemetry builder shared by `/console/api/cluster/snapshot`
//! and `/console/api/ops/telemetry`, with zero-panic defaults when metrics have not arrived yet.

use crate::provider::AgentCardView;
use crate::table_view::TableClusterTelemetry;
use contracts::{
    agent::{AgentTelemetry, NodeState},
    ops::{
        CapacityWaterfall, ElasticMemorySummary, LATENCY_HISTOGRAM_BUCKETS, MAX_MICRO_STORE_CELLS,
        MicroStoreCell, OverviewTelemetryBands, QosPipeStats, ReadWritePoint, ReadWriteSeries,
        WorkloadMix, compute_latency_percentiles_ms, default_latency_histogram,
    },
    usage::StorageUsageSummary,
};
use dashboard::model::{CapacityAnalysis, Sample};

pub(crate) struct TelemetryInputs<'a> {
    pub agents: &'a [AgentCardView],
    pub live_io: &'a [AgentTelemetry],
    pub analysis: Option<&'a CapacityAnalysis>,
    pub table_telemetry: Option<&'a TableClusterTelemetry>,
    pub usage: Option<&'a StorageUsageSummary>,
    pub history_15m: &'a [Sample],
    pub history_1h: &'a [Sample],
    pub history_6h: &'a [Sample],
    pub now_ms: u64,
}

pub(crate) fn build_overview_telemetry_bands(inp: TelemetryInputs<'_>) -> OverviewTelemetryBands {
    let mut latency_histogram = default_latency_histogram();
    let mut total_reads = 0u64;
    let mut total_writes = 0u64;
    let mut total_read_bytes = 0u64;
    let mut total_write_bytes = 0u64;
    let mut p0_total = 0u64;
    let mut p1_total = 0u64;
    let mut credit_stalls = 0u64;

    for tel in inp.live_io {
        total_reads = total_reads.saturating_add(tel.io.reads);
        total_writes = total_writes.saturating_add(tel.io.writes);
        total_read_bytes = total_read_bytes.saturating_add(tel.io.read_bytes);
        total_write_bytes = total_write_bytes.saturating_add(tel.io.write_bytes);
        for (dst, &src) in latency_histogram
            .iter_mut()
            .zip(tel.io.latency.iter().take(LATENCY_HISTOGRAM_BUCKETS))
        {
            *dst = dst.saturating_add(src);
        }
        p0_total = p0_total.saturating_add(tel.status.activity.transactions as u64);
        p1_total = p1_total.saturating_add(tel.status.activity.read_views as u64);
        credit_stalls = credit_stalls.saturating_add(
            (tel.status.activity.write_waiters + tel.status.activity.journal_waiters) as u64,
        );
    }

    let (p50_ms, p99_ms) = compute_latency_percentiles_ms(&latency_histogram);
    let mut mem_used = 0u64;
    let mut mem_budget = 0u64;
    let mut disk_committed = 0u64;
    let mut scrub_healthy = 0u64;
    let mut scrub_total = 0u64;
    let mut healthy_agents = 0usize;
    let mut micro_stores = Vec::new();

    for agent in inp.agents {
        if matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            healthy_agents += 1;
        }
        mem_used = mem_used.saturating_add(agent.memory.used_bytes);
        mem_budget = mem_budget.saturating_add(agent.memory.budget_bytes);
        disk_committed = disk_committed.saturating_add(agent.disk.committed_bytes);

        if let Some(rec) = agent
            .replication
            .as_ref()
            .and_then(|r| r.last_reconcile.as_ref())
        {
            scrub_healthy = scrub_healthy.saturating_add(rec.stripes_healthy);
            scrub_total = scrub_total
                .saturating_add(rec.stripes_healthy)
                .saturating_add(rec.stripes_degraded);
        }

        let agent_live_p99 = inp
            .live_io
            .iter()
            .find(|t| t.status.node_id == agent.node_id)
            .map(|t| compute_latency_percentiles_ms(&t.io.latency).1)
            .unwrap_or(p99_ms);
        let agent_maint: Vec<String> = inp
            .live_io
            .iter()
            .find(|t| t.status.node_id == agent.node_id)
            .map(|t| {
                t.status
                    .in_flight_maintenance
                    .iter()
                    .map(|k| k.as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        let pressure_pct = if agent.memory.budget_bytes > 0 {
            (agent.memory.used_bytes as f64 / agent.memory.budget_bytes as f64 * 100.0)
                .clamp(0.0, 100.0)
        } else {
            0.0
        };

        if agent.devices.is_empty() {
            if micro_stores.len() < MAX_MICRO_STORE_CELLS {
                micro_stores.push(MicroStoreCell {
                    id: agent.node_id.clone(),
                    latency_ms: agent_live_p99,
                    pressure_pct,
                    in_flight_maintenance: agent_maint,
                    memory_lease_bytes: agent.memory.used_bytes,
                });
            }
        } else {
            let per_dev_mem = agent.memory.used_bytes / agent.devices.len().max(1) as u64;
            for dev in &agent.devices {
                if micro_stores.len() >= MAX_MICRO_STORE_CELLS {
                    break;
                }
                micro_stores.push(MicroStoreCell {
                    id: format!("{}:disk-{}", agent.node_id, dev.id),
                    latency_ms: agent_live_p99,
                    pressure_pct,
                    in_flight_maintenance: agent_maint.clone(),
                    memory_lease_bytes: per_dev_mem,
                });
            }
        }
    }

    let fallback_pt = (!inp.agents.is_empty()).then_some(ReadWritePoint {
        ts_ms: inp.now_ms,
        read_bps: total_read_bytes as f64,
        write_bps: total_write_bytes as f64,
        read_iops: total_reads as f64,
        write_iops: total_writes as f64,
    });
    let read_write_series = ReadWriteSeries {
        m15: map_history_points(inp.history_15m, fallback_pt),
        h1: map_history_points(inp.history_1h, fallback_pt),
        h6: map_history_points(inp.history_6h, fallback_pt),
    };

    let capacity_waterfall = if let Some(an) = inp.analysis {
        CapacityWaterfall {
            logical: an.referenced_logical_bytes.max(an.unique_logical_bytes),
            fastcdc: an.unique_logical_bytes,
            zstd: an.stored_payload_bytes,
            physical: an.allocated_extent_bytes,
        }
    } else if let Some(u) = inp.usage {
        let logical = u.total_logical_bytes.unwrap_or(disk_committed);
        let stored = u.total_stored_bytes.unwrap_or(disk_committed);
        CapacityWaterfall {
            logical,
            fastcdc: logical.min(stored.max(disk_committed)),
            zstd: stored,
            physical: disk_committed.max(stored),
        }
    } else {
        CapacityWaterfall {
            logical: disk_committed,
            fastcdc: disk_committed,
            zstd: disk_committed,
            physical: disk_committed,
        }
    };

    let delta_overlay_pressure_pct = if mem_budget > 0 {
        (mem_used as f64 / mem_budget as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let scrub_pct = if scrub_total > 0 {
        (scrub_healthy as f64 / scrub_total as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let quic_pct = if healthy_agents > 0 { 100.0 } else { 0.0 };

    let table_ops = inp
        .table_telemetry
        .map(|t| {
            t.read_ops_total
                .unwrap_or(0)
                .saturating_add(t.write_ops_total.unwrap_or(0))
                .saturating_add(t.vector_queries_total.unwrap_or(0))
        })
        .unwrap_or(0);
    let s3_ops = inp
        .usage
        .and_then(|u| u.bucket_logical_bytes)
        .unwrap_or(0)
        .max(total_reads.saturating_add(total_writes));
    let oci_nfs_ops = inp
        .usage
        .map(|u| {
            u.share_logical_bytes
                .unwrap_or(0)
                .saturating_add(u.registry_logical_bytes.unwrap_or(0))
        })
        .unwrap_or(0);
    let csi_ops = inp.agents.iter().map(|a| a.disk.gc_runs_total).sum::<u64>();

    OverviewTelemetryBands {
        read_write_series,
        latency_histogram,
        p50_ms,
        p99_ms,
        qos_pipe: QosPipeStats {
            p0: p0_total.max(total_reads.saturating_add(total_writes)),
            p1: p1_total,
            p2: scrub_total,
            credit_stalls,
            quic_pct,
        },
        micro_stores,
        capacity_waterfall,
        elastic_memory: ElasticMemorySummary {
            used: mem_used,
            budget: mem_budget,
        },
        delta_overlay_pressure_pct,
        scrub_pct,
        workload_mix: WorkloadMix {
            s3: s3_ops,
            table: table_ops,
            csi: csi_ops,
            oci_nfs: oci_nfs_ops,
        },
    }
}

fn map_history_points(samples: &[Sample], fallback: Option<ReadWritePoint>) -> Vec<ReadWritePoint> {
    if samples.is_empty() {
        return fallback.into_iter().collect();
    }
    samples
        .iter()
        .map(|s| ReadWritePoint {
            ts_ms: s.at_ms,
            read_bps: s.read_iops.unwrap_or(0.0) * 4096.0,
            write_bps: s.write_iops.unwrap_or(0.0) * 4096.0,
            read_iops: s.read_iops.unwrap_or(0.0),
            write_iops: s.write_iops.unwrap_or(0.0),
        })
        .collect()
}
