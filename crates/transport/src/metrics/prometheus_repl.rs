use super::prometheus::escape_label;
use contracts::agent::AgentStatus;
use std::fmt::Write as _;

pub(super) fn render_replication_metrics(
    out: &mut String,
    st: &AgentStatus,
    snapshot_fenced: bool,
) {
    // Tier 1 Replication & Tier 2 Erasure Coding metrics
    let repl_term = st
        .replication
        .as_ref()
        .map_or(st.last_term.get(), |r| r.term.get());
    let repl_committed = st
        .replication
        .as_ref()
        .map_or(st.committed_order, |r| r.committed_order);
    let repl_applied = st
        .replication
        .as_ref()
        .map_or(st.applied_order, |r| r.applied_order);
    let repl_fenced = st
        .replication
        .as_ref()
        .map_or(snapshot_fenced, |r| r.fenced);

    let _ = writeln!(
        out,
        "# HELP gamja_repl_term Current Tier 1 quorum replication authority term."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_term gauge");
    let _ = writeln!(out, "gamja_repl_term {repl_term}");

    let _ = writeln!(
        out,
        "# HELP gamja_repl_committed_order Highest quorum-committed log order."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_committed_order gauge");
    let _ = writeln!(out, "gamja_repl_committed_order {repl_committed}");

    let _ = writeln!(
        out,
        "# HELP gamja_repl_applied_order Highest locally applied log order."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_applied_order gauge");
    let _ = writeln!(out, "gamja_repl_applied_order {repl_applied}");

    let _ = writeln!(
        out,
        "# HELP gamja_repl_fenced Whether this replica is currently authority-fenced (1=fenced, 0=active)."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_fenced gauge");
    let _ = writeln!(out, "gamja_repl_fenced {}", u8::from(repl_fenced));

    let Some(repl) = &st.replication else {
        return;
    };

    let _ = writeln!(
        out,
        "# HELP gamja_repl_peer_reachable Whether each replication peer is reachable (1=yes, 0=no)."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_peer_reachable gauge");
    for peer in &repl.peers {
        let _ = writeln!(
            out,
            "gamja_repl_peer_reachable{{peer_node=\"{}\",peer_replica=\"{}\"}} {}",
            escape_label(&peer.node),
            peer.replica,
            u8::from(peer.reachable),
        );
    }

    let _ = writeln!(
        out,
        "# HELP gamja_repl_peer_durable_order Highest durable log order acknowledged by each peer."
    );
    let _ = writeln!(out, "# TYPE gamja_repl_peer_durable_order gauge");
    for peer in &repl.peers {
        let _ = writeln!(
            out,
            "gamja_repl_peer_durable_order{{peer_node=\"{}\",peer_replica=\"{}\"}} {}",
            escape_label(&peer.node),
            peer.replica,
            peer.durable_order,
        );
    }

    let _ = writeln!(
        out,
        "# HELP gamja_ec_local_shards Number of Tier 2 erasure-coded shards stored locally."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_local_shards gauge");
    let _ = writeln!(out, "gamja_ec_local_shards {}", repl.local_shards);

    let _ = writeln!(
        out,
        "# HELP gamja_ec_local_shard_bytes Total bytes occupied by local Tier 2 shards."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_local_shard_bytes gauge");
    let _ = writeln!(out, "gamja_ec_local_shard_bytes {}", repl.local_shard_bytes);

    let _ = writeln!(
        out,
        "# HELP gamja_ec_stripe_manifests Number of committed Tier 2 stripe manifests."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_stripe_manifests gauge");
    let _ = writeln!(out, "gamja_ec_stripe_manifests {}", repl.stripe_manifests);

    let report = repl.last_reconcile.clone().unwrap_or_default();
    let _ = writeln!(
        out,
        "# HELP gamja_ec_reconcile_stripes Stripe counts from the latest self-healing sweep."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_reconcile_stripes gauge");
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_stripes{{state=\"scanned\"}} {}",
        report.stripes_scanned
    );
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_stripes{{state=\"healthy\"}} {}",
        report.stripes_healthy
    );
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_stripes{{state=\"degraded\"}} {}",
        report.stripes_degraded
    );
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_stripes{{state=\"unrecoverable\"}} {}",
        report.stripes_unrecoverable
    );
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_stripes{{state=\"repaired\"}} {}",
        report.stripes_repaired
    );

    let _ = writeln!(
        out,
        "# HELP gamja_ec_reconcile_bytes_repaired_total Bytes repaired during self-healing."
    );
    let _ = writeln!(
        out,
        "# TYPE gamja_ec_reconcile_bytes_repaired_total counter"
    );
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_bytes_repaired_total {}",
        report.bytes_repaired
    );

    let _ = writeln!(
        out,
        "# HELP gamja_ec_reconcile_brake_active Whether a reconciler safety brake tripped (1=active, 0=clear)."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_reconcile_brake_active gauge");
    let _ = writeln!(
        out,
        "gamja_ec_reconcile_brake_active {}",
        u8::from(report.brake_triggered.is_some())
    );

    let _ = writeln!(
        out,
        "# HELP gamja_ec_auto_sealed_segments_total Total closed segments asynchronously auto-sealed into Tier 2 EC."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_auto_sealed_segments_total counter");
    let _ = writeln!(
        out,
        "gamja_ec_auto_sealed_segments_total {}",
        repl.auto_seal.sealed_segments_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_ec_auto_sealed_bytes_total Total segment bytes asynchronously auto-sealed into Tier 2 EC."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_auto_sealed_bytes_total counter");
    let _ = writeln!(
        out,
        "gamja_ec_auto_sealed_bytes_total {}",
        repl.auto_seal.sealed_bytes_total
    );

    let _ = writeln!(
        out,
        "# HELP gamja_ec_orphan_pending_deletes Pending obsolete Tier 2 shards awaiting grace-window deletion."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_orphan_pending_deletes gauge");
    let _ = writeln!(
        out,
        "gamja_ec_orphan_pending_deletes {}",
        repl.orphan_gc.pending_deletes
    );

    let orphan_deleted_total = repl
        .orphan_gc
        .deleted_remote_shards_total
        .saturating_add(repl.orphan_gc.deleted_local_orphans_total);
    let _ = writeln!(
        out,
        "# HELP gamja_ec_orphan_deleted_total Total obsolete Tier 2 shards deleted via grace-window sweep and local reverse-scrub."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_orphan_deleted_total counter");
    let _ = writeln!(out, "gamja_ec_orphan_deleted_total {orphan_deleted_total}");

    let _ = writeln!(
        out,
        "# HELP gamja_ec_orphan_reclaimed_bytes_total Total Tier 2 shard payload bytes reclaimed by orphan shard GC."
    );
    let _ = writeln!(out, "# TYPE gamja_ec_orphan_reclaimed_bytes_total counter");
    let _ = writeln!(
        out,
        "gamja_ec_orphan_reclaimed_bytes_total {}",
        repl.orphan_gc.reclaimed_shard_bytes_total
    );
}
