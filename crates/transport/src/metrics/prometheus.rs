use super::{
    MetricsSnapshot, RpcMetricsSnapshot, prometheus_repl::render_replication_metrics,
    prometheus_table::render_table_metrics,
};
use contracts::{agent::AgentTelemetry, replication::ReplicaRole};
use std::fmt::Write as _;

pub(super) fn escape_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn role_str(role: ReplicaRole) -> &'static str {
    match role {
        ReplicaRole::Primary => "primary",
        ReplicaRole::Follower => "follower",
        ReplicaRole::Standalone => "standalone",
    }
}

/// Render all Slice 5A OpenMetrics / Prometheus series into plain text (bounded to 256 KiB).
pub fn render_prometheus(snapshot: &MetricsSnapshot) -> String {
    let mut out = String::with_capacity(8192);

    let _ = writeln!(
        out,
        "# HELP gamja_node_ready Whether this Gamja node is ready to serve requests (1=ready, 0=not ready)."
    );
    let _ = writeln!(out, "# TYPE gamja_node_ready gauge");
    let _ = writeln!(
        out,
        "gamja_node_ready {}",
        if snapshot.is_ready() { 1 } else { 0 }
    );
    let _ = writeln!(
        out,
        "# HELP gamja_node_state Current node lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced)."
    );
    let _ = writeln!(out, "# TYPE gamja_node_state gauge");
    let _ = writeln!(
        out,
        "gamja_node_state{{state=\"{}\"}} {}",
        snapshot.node_state.as_str(),
        snapshot.node_state.code()
    );

    if let Some(telemetry) = &snapshot.telemetry {
        render_agent_telemetry(&mut out, telemetry, snapshot.fenced);
    }

    if let Some(rpc) = &snapshot.rpc {
        render_rpc_metrics(&mut out, rpc);
    }

    if let Some(table) = &snapshot.table {
        render_table_metrics(&mut out, table);
    }

    out
}

fn render_agent_telemetry(out: &mut String, telemetry: &AgentTelemetry, snapshot_fenced: bool) {
    let st = &telemetry.status;
    let _ = writeln!(
        out,
        "# HELP gamja_agent_info Static identity metadata for this Gamja agent."
    );
    let _ = writeln!(out, "# TYPE gamja_agent_info gauge");
    let _ = writeln!(
        out,
        "gamja_agent_info{{node_id=\"{}\",pool_id=\"{}\",replica_id=\"{}\",role=\"{}\",version=\"{}\"}} 1",
        escape_label(&st.node_id),
        escape_label(&st.pool_id),
        st.replica_id,
        role_str(st.role),
        escape_label(&st.version),
    );

    let _ = writeln!(
        out,
        "# HELP gamja_agent_node_state Current agent lifecycle state (0=active,1=cordoned,2=draining,3=maintenance,4=fenced)."
    );
    let _ = writeln!(out, "# TYPE gamja_agent_node_state gauge");
    let _ = writeln!(
        out,
        "gamja_agent_node_state{{state=\"{}\"}} {}",
        st.node_state.as_str(),
        st.node_state.code()
    );

    let _ = writeln!(
        out,
        "# HELP gamja_agent_uptime_seconds Process uptime in seconds."
    );
    let _ = writeln!(out, "# TYPE gamja_agent_uptime_seconds gauge");
    let _ = writeln!(out, "gamja_agent_uptime_seconds {}", st.uptime_secs);

    // Store activity & I/O counters
    let _ = writeln!(
        out,
        "# HELP gamja_store_generation Current committed storage root generation."
    );
    let _ = writeln!(out, "# TYPE gamja_store_generation gauge");
    let _ = writeln!(out, "gamja_store_generation {}", st.generation);

    let _ = writeln!(
        out,
        "# HELP gamja_store_read_views Active pinned read snapshot views."
    );
    let _ = writeln!(out, "# TYPE gamja_store_read_views gauge");
    let _ = writeln!(out, "gamja_store_read_views {}", st.activity.read_views);

    let _ = writeln!(
        out,
        "# HELP gamja_store_write_waiters Requests currently waiting for the storage writer."
    );
    let _ = writeln!(out, "# TYPE gamja_store_write_waiters gauge");
    let _ = writeln!(
        out,
        "gamja_store_write_waiters {}",
        st.activity.write_waiters
    );

    let io = &telemetry.io;
    let _ = writeln!(
        out,
        "# HELP gamja_store_ops_total Total storage operations by kind."
    );
    let _ = writeln!(out, "# TYPE gamja_store_ops_total counter");
    let _ = writeln!(out, "gamja_store_ops_total{{op=\"read\"}} {}", io.reads);
    let _ = writeln!(out, "gamja_store_ops_total{{op=\"write\"}} {}", io.writes);
    let _ = writeln!(out, "gamja_store_ops_total{{op=\"error\"}} {}", io.errors);

    let _ = writeln!(
        out,
        "# HELP gamja_store_bytes_total Total storage I/O bytes by direction."
    );
    let _ = writeln!(out, "# TYPE gamja_store_bytes_total counter");
    let _ = writeln!(
        out,
        "gamja_store_bytes_total{{op=\"read\"}} {}",
        io.read_bytes
    );
    let _ = writeln!(
        out,
        "gamja_store_bytes_total{{op=\"write\"}} {}",
        io.write_bytes
    );

    // Power-of-two nanosecond latency histogram exported as cumulative Prometheus seconds buckets.
    // Emit concise representative upper bounds from 1us to ~17s plus +Inf.
    let _ = writeln!(
        out,
        "# HELP gamja_store_op_latency_seconds Storage operation latency histogram in seconds."
    );
    let _ = writeln!(out, "# TYPE gamja_store_op_latency_seconds histogram");
    const BUCKET_SHIFTS: [usize; 12] = [10, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32, 34];
    let mut cumulative = 0u64;
    let mut idx = 0usize;
    for &shift in &BUCKET_SHIFTS {
        while idx <= shift && idx < io.latency.len() {
            cumulative = cumulative.saturating_add(io.latency[idx]);
            idx += 1;
        }
        let bound_secs = (1u64 << shift) as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "gamja_store_op_latency_seconds_bucket{{le=\"{bound_secs:.6}\"}} {cumulative}"
        );
    }
    while idx < io.latency.len() {
        cumulative = cumulative.saturating_add(io.latency[idx]);
        idx += 1;
    }
    let _ = writeln!(
        out,
        "gamja_store_op_latency_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
    );
    let _ = writeln!(out, "gamja_store_op_latency_seconds_count {cumulative}");

    // Disk & GC metrics
    let disk = &st.disk;
    let _ = writeln!(
        out,
        "# HELP gamja_disk_bytes Storage disk capacity and space usage in bytes."
    );
    let _ = writeln!(out, "# TYPE gamja_disk_bytes gauge");
    let _ = writeln!(
        out,
        "gamja_disk_bytes{{kind=\"capacity\"}} {}",
        disk.capacity_bytes
    );
    let _ = writeln!(
        out,
        "gamja_disk_bytes{{kind=\"committed\"}} {}",
        disk.committed_bytes
    );
    let _ = writeln!(
        out,
        "gamja_disk_bytes{{kind=\"reusable\"}} {}",
        disk.reusable_bytes
    );
    let _ = writeln!(
        out,
        "gamja_disk_bytes{{kind=\"unallocated\"}} {}",
        disk.unallocated_bytes
    );

    let _ = writeln!(
        out,
        "# HELP gamja_gc_oldest_pinned_snapshot_age_seconds Age in seconds of the oldest active read snapshot view."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_gc_oldest_pinned_snapshot_age_seconds gauge"
    );
    let _ = writeln!(
        out,
        "gamja_gc_oldest_pinned_snapshot_age_seconds {}",
        disk.oldest_pinned_snapshot_age_secs
    );

    let _ = writeln!(
        out,
        "# HELP gamja_gc_pending_free_segments Free segments awaiting physical reclamation."
    );
    let _ = writeln!(out, "# TYPE gamja_gc_pending_free_segments gauge");
    let _ = writeln!(
        out,
        "gamja_gc_pending_free_segments {}",
        disk.pending_free_segments
    );

    let _ = writeln!(
        out,
        "# HELP gamja_gc_runs_total Total online segment GC sweeps executed."
    );
    let _ = writeln!(out, "# TYPE gamja_gc_runs_total counter");
    let _ = writeln!(out, "gamja_gc_runs_total {}", disk.gc_runs_total);

    let _ = writeln!(
        out,
        "# HELP gamja_gc_reclaimed_bytes_total Total bytes reclaimed by segment GC."
    );
    let _ = writeln!(out, "# TYPE gamja_gc_reclaimed_bytes_total counter");
    let _ = writeln!(
        out,
        "gamja_gc_reclaimed_bytes_total {}",
        disk.gc_reclaimed_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_gc_adaptive_threshold_percent Active adaptive live-ratio compaction threshold percent (50/70/85)."
    );
    let _ = writeln!(out, "# TYPE gamja_gc_adaptive_threshold_percent gauge");
    let _ = writeln!(
        out,
        "gamja_gc_adaptive_threshold_percent {}",
        disk.gc_adaptive_threshold_percent
    );

    // Memory, S3-FIFO cache, and elastic reclaim metrics
    let mem = &st.memory;
    let _ = writeln!(
        out,
        "# HELP gamja_memory_bytes Storage memory budget, usage, cache, and RSS in bytes."
    );
    let _ = writeln!(out, "# TYPE gamja_memory_bytes gauge");
    let _ = writeln!(
        out,
        "gamja_memory_bytes{{kind=\"budget\"}} {}",
        mem.budget_bytes
    );
    let _ = writeln!(
        out,
        "gamja_memory_bytes{{kind=\"used\"}} {}",
        mem.used_bytes
    );
    let _ = writeln!(
        out,
        "gamja_memory_bytes{{kind=\"peak\"}} {}",
        mem.peak_bytes
    );
    let _ = writeln!(
        out,
        "gamja_memory_bytes{{kind=\"cache\"}} {}",
        mem.cache_bytes
    );
    if let Some(rss) = mem.rss_bytes {
        let _ = writeln!(out, "gamja_memory_bytes{{kind=\"rss\"}} {rss}");
    }

    let _ = writeln!(
        out,
        "# HELP gamja_cache_s3fifo_entries Current S3-FIFO page cache entry counts by queue."
    );
    let _ = writeln!(out, "# TYPE gamja_cache_s3fifo_entries gauge");
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_entries{{queue=\"small\"}} {}",
        mem.s3_fifo_small_entries
    );
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_entries{{queue=\"main\"}} {}",
        mem.s3_fifo_main_entries
    );
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_entries{{queue=\"ghost\"}} {}",
        mem.s3_fifo_ghost_entries
    );

    let _ = writeln!(
        out,
        "# HELP gamja_cache_s3fifo_events_total Total S3-FIFO page cache lookup and promotion events."
    );
    let _ = writeln!(out, "# TYPE gamja_cache_s3fifo_events_total counter");
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_events_total{{event=\"hit\"}} {}",
        mem.s3_fifo_hits_total
    );
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_events_total{{event=\"miss\"}} {}",
        mem.s3_fifo_misses_total
    );
    let _ = writeln!(
        out,
        "gamja_cache_s3fifo_events_total{{event=\"promotion\"}} {}",
        mem.s3_fifo_promotions_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_memory_elastic_reclaims_total Total elastic cache reclaim cycles."
    );
    let _ = writeln!(out, "# TYPE gamja_memory_elastic_reclaims_total counter");
    let _ = writeln!(
        out,
        "gamja_memory_elastic_reclaims_total {}",
        mem.elastic_reclaims_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_memory_elastic_reclaimed_bytes_total Total bytes freed by elastic cache reclaim."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_memory_elastic_reclaimed_bytes_total counter"
    );
    let _ = writeln!(
        out,
        "gamja_memory_elastic_reclaimed_bytes_total {}",
        mem.elastic_reclaimed_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_memory_denials_total Total memory budget admission denials."
    );
    let _ = writeln!(out, "# TYPE gamja_memory_denials_total counter");
    let _ = writeln!(
        out,
        "gamja_memory_denials_total {}",
        mem.memory_denials_total
    );

    render_replication_metrics(out, st, snapshot_fenced);
}

fn render_rpc_metrics(out: &mut String, rpc: &RpcMetricsSnapshot) {
    let _ = writeln!(
        out,
        "# HELP gamja_rpc_requests_total Total multiplexed :7000 RPC requests by route and status."
    );
    let _ = writeln!(out, "# TYPE gamja_rpc_requests_total counter");
    for row in &rpc.routes {
        let _ = writeln!(
            out,
            "gamja_rpc_requests_total{{route=\"{}\",status=\"ok\"}} {}",
            row.route, row.ok
        );
        let _ = writeln!(
            out,
            "gamja_rpc_requests_total{{route=\"{}\",status=\"error\"}} {}",
            row.route, row.error
        );
        let _ = writeln!(
            out,
            "gamja_rpc_requests_total{{route=\"{}\",status=\"unauthorized\"}} {}",
            row.route, row.unauthorized
        );
    }

    let _ = writeln!(
        out,
        "# HELP gamja_rpc_inflight Current in-flight multiplexed :7000 RPC requests by route."
    );
    let _ = writeln!(out, "# TYPE gamja_rpc_inflight gauge");
    for row in &rpc.routes {
        let _ = writeln!(
            out,
            "gamja_rpc_inflight{{route=\"{}\"}} {}",
            row.route, row.inflight
        );
    }
}
