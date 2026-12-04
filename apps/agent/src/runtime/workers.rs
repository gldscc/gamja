use super::{
    admin::AgentAdminService,
    maintenance::ActiveMaintenanceTracker,
    quota::AgentQuotaRuntime,
    shield::AgentShieldRuntime,
    telemetry::AgentTelemetryEngine,
    tree::{HeartbeatTarget, TreeSyncState},
};
use crate::{
    AgentConfig,
    catalog::Catalog,
    lifecycle::{
        AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster, ilm_worker_loop,
        snapshot_worker_loop,
    },
};
use contracts::{
    agent::{AgentAdmin, MaintenanceKind, OnlineGcRequest},
    containers::{Directory, Kind as ContainerKind},
    controller::{DiscoverRequest, WatchTopologyDeltaRequest},
};
use gateway_kit::{ShutdownSignal, TaskSupervisor};
use model::{DatasetId, Result};
use pki::now_ms;
use pool::BitRotScrubber;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{ControllerClient, control::GroupPromotionResult, control::PromotionAuditRequest};

pub(super) fn epoch_watch_loop(
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
    replication: Option<Arc<ReplicationCluster>>,
    signal: ShutdownSignal,
) {
    let mut last_revision = 0u64;
    let mut last_handled_epoch = 0u64;
    while !signal.is_stopped() {
        let req = WatchTopologyDeltaRequest {
            since_revision: last_revision,
            wait_timeout_ms: 1_000,
            max_delta_entries: None,
        };
        let Ok(reply) = controller.watch_topology_delta(&req) else {
            if !signal.wait_interval(Duration::from_millis(250)) {
                break;
            }
            continue;
        };
        if signal.is_stopped() {
            break;
        }
        last_revision = reply.revision;

        let epoch_map = if let Some(full) = reply.full_snapshot {
            tree_state.sync_from_epoch(&full);
            Some(full)
        } else if let Some(delta) = reply.delta {
            let needs_epoch = delta.requires_full_resync
                || reply.epoch > last_handled_epoch
                || !delta.unavailable_replicas.is_empty();
            if needs_epoch {
                controller
                    .tree_position(Some(admin.node_id()))
                    .ok()
                    .map(|tp| {
                        tree_state.sync_from_epoch(&tp.cluster_map_epoch);
                        tp.cluster_map_epoch
                    })
            } else {
                None
            }
        } else {
            None
        };

        let Some(epoch_map) = epoch_map else {
            continue;
        };
        if epoch_map.epoch <= last_handled_epoch {
            continue;
        }
        let Some(repl) = &replication else {
            last_handled_epoch = epoch_map.epoch;
            continue;
        };

        match repl.promote_from_cluster_epoch(&epoch_map) {
            Ok(Some(outcome))
                if outcome.promoted_locally
                    && outcome.new_term
                        == contracts::replication::AuthorityTerm(epoch_map.min_term) =>
            {
                let audit_req = PromotionAuditRequest {
                    epoch: outcome.epoch,
                    reporter_node_id: admin.node_id().to_owned(),
                    promotions: vec![GroupPromotionResult {
                        group_id: outcome.group_id,
                        new_leader: outcome.winner_replica,
                        term: outcome.new_term,
                        durable_order: outcome.durable_order,
                        surviving_members: repl.surviving_members(&outcome.fenced_replicas),
                    }],
                    reported_at_ms: now_ms(),
                };
                if controller.report_promotion_audit(&audit_req).is_ok() {
                    last_handled_epoch = epoch_map.epoch;
                }
                admin.wake_heartbeat();
            }
            Ok(Some(_)) | Ok(None) => {
                last_handled_epoch = epoch_map.epoch;
                admin.wake_heartbeat();
            }
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "quorum self-promotion failed closed",
                    &[
                        model::log::Field::u64("epoch", epoch_map.epoch),
                        model::log::Field::display("error", &err),
                    ],
                );
                last_handled_epoch = epoch_map.epoch;
                admin.wake_heartbeat();
            }
        }
    }
}

struct HeartbeatSyncState {
    last_limits_revision: u64,
    last_policy_revision: u64,
    last_quota_revision: u64,
    quota_synced_once: bool,
    last_shield_revision: u64,
    shield_synced_once: bool,
}

struct HeartbeatLoopContext {
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
    quota: Arc<AgentQuotaRuntime>,
    shield: Arc<AgentShieldRuntime>,
    interval: Duration,
    initial_quota_synced: bool,
    initial_shield_synced: bool,
}

fn heartbeat_loop(ctx: HeartbeatLoopContext, signal: ShutdownSignal) {
    let mut last_revision = 0u64;
    let mut sync_state = HeartbeatSyncState {
        last_limits_revision: 0,
        last_policy_revision: 0,
        last_quota_revision: 0,
        quota_synced_once: ctx.initial_quota_synced,
        last_shield_revision: 0,
        shield_synced_once: ctx.initial_shield_synced,
    };
    while signal.wait_interval(ctx.interval) {
        if let Ok(reply) = ctx.controller.discover(&DiscoverRequest {
            since_revision: last_revision,
            wait_timeout_ms: 0,
        }) && (reply.revision > last_revision || ctx.tree_state.live_node_count() == 0)
        {
            last_revision = reply.revision;
            ctx.tree_state.sync_from_agents(&reply.agents);
        }

        if signal.is_stopped() {
            break;
        }
        if let Ok(status) = ctx.admin.status() {
            let req = ctx.admin.build_heartbeat_request(status);
            match ctx.tree_state.select_heartbeat_target() {
                HeartbeatTarget::DirectController => {
                    sync_heartbeat_reply(&ctx, &req, &mut sync_state);
                }
                HeartbeatTarget::TreeParent { node_id, rpc_addr } => {
                    if !probe_parent_reachable(&rpc_addr) {
                        ctx.tree_state.mark_parent_failed(&node_id);
                    }
                    if signal.is_stopped() {
                        break;
                    }
                    sync_heartbeat_reply(&ctx, &req, &mut sync_state);
                }
                HeartbeatTarget::FallbackParent { node_id, rpc_addr } => {
                    if !probe_parent_reachable(&rpc_addr) {
                        ctx.tree_state.mark_parent_failed(&node_id);
                    }
                    if signal.is_stopped() {
                        break;
                    }
                    sync_heartbeat_reply(&ctx, &req, &mut sync_state);
                }
            }
        }
    }
}

fn sync_heartbeat_reply(
    ctx: &HeartbeatLoopContext,
    req: &contracts::controller::HeartbeatRequest,
    state: &mut HeartbeatSyncState,
) {
    let Ok(reply) = ctx.controller.heartbeat(req) else {
        return;
    };
    if let Some(desired) = reply.desired_state {
        ctx.admin.sync_desired_state(desired);
    }
    if reply.revision > state.last_limits_revision
        && let Ok(limits) = ctx.controller.get_runtime_limits()
    {
        state.last_limits_revision = reply.revision;
        let scrub_limit = limits
            .scrub_iops_limits
            .iter()
            .find(|r| r.target_node_id == ctx.admin.node_id())
            .map(|r| r.iops_limit);
        ctx.admin.set_scrub_iops_limit(scrub_limit);

        let throttle_mbps =
            resolve_rebalance_throttle_mbps(&limits.rebalance_throttles, ctx.admin.node_id());
        ctx.admin.set_rebalance_throttle_mbps(throttle_mbps);
    }
    if reply.revision > state.last_policy_revision
        && sync_placement_policy(&ctx.controller, &ctx.admin)
    {
        state.last_policy_revision = reply.revision;
    }
    if (reply.revision > state.last_quota_revision || !state.quota_synced_once)
        && ctx.quota.sync_from_controller(&ctx.controller)
    {
        state.last_quota_revision = reply.revision;
        state.quota_synced_once = true;
    }
    if (reply.revision > state.last_shield_revision || !state.shield_synced_once)
        && ctx.shield.sync_from_controller(&ctx.controller)
    {
        state.last_shield_revision = reply.revision;
        state.shield_synced_once = true;
    }
}

fn resolve_rebalance_throttle_mbps(
    throttles: &[transport::control::RebalanceThrottleRecord],
    node_id: &str,
) -> Option<u32> {
    throttles
        .iter()
        .find(|r| r.target == node_id)
        .or_else(|| throttles.iter().find(|r| r.target == "cluster"))
        .map(|r| r.mbps)
}

fn sync_placement_policy(controller: &ControllerClient, admin: &AgentAdminService) -> bool {
    let Ok(record) = controller.get_placement_policy(Some("default")) else {
        return false;
    };
    match replication::placement_policy_from_record(&record) {
        Ok(policy) => {
            admin.set_placement_policy(policy);
            true
        }
        Err(err) => {
            model::log::warn(
                "gamja-agent",
                "ignoring invalid controller placement policy record; preserving last-known-good",
                &[
                    model::log::Field::str("policy_id", &record.policy_id),
                    model::log::Field::display("error", &err),
                ],
            );
            false
        }
    }
}

/// Bounded TCP reachability probe invoked exclusively from the dedicated `gamja-agent-hb` OS thread.
fn probe_parent_reachable(rpc_addr: &str) -> bool {
    let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

pub(super) fn maintenance_loop(
    catalog: Arc<Catalog>,
    root_files: Option<Arc<pool::Files>>,
    signal: ShutdownSignal,
) {
    let mut share_cursors: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut root_cursor: Option<u64> = None;
    let mut idx = 0usize;
    while signal.wait_interval(Duration::from_secs(1)) {
        let _ = catalog.retire_step();
        if let Ok(shares) = catalog.containers(ContainerKind::Share) {
            share_cursors.retain(|slot, _| shares.iter().any(|c| c.slot == *slot));
            let managed: Vec<_> = shares.into_iter().filter(|c| c.slot != 0).collect();
            if !managed.is_empty() {
                let c = &managed[idx % managed.len()];
                idx = idx.wrapping_add(1);
                if let Ok(_lease) = catalog.enter(DatasetId(c.dataset))
                    && let Ok(fs) = catalog.filesystem(c)
                {
                    let cursor = share_cursors.get(&c.slot).copied().flatten();
                    let _ = fs.reconcile();
                    fs.resume_reclamation();
                    if let Ok(next) = fs.reap_orphans(cursor, 32) {
                        share_cursors.insert(c.slot, next);
                    }
                }
            }
        }
        if signal.is_stopped() {
            break;
        }
        if let Some(root) = &root_files {
            let _ = root.reconcile();
            root.resume_reclamation();
            if let Ok(next) = root.reap_orphans(root_cursor, 32) {
                root_cursor = next;
            }
        }
    }
    catalog.suspend_reclamation();
    if let Some(root) = &root_files {
        root.suspend_reclamation();
    }
}

pub(super) fn online_gc_loop(
    engine: Arc<pool::gc::OnlineGcEngine>,
    maintenance: Arc<ActiveMaintenanceTracker>,
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
) {
    while signal.wait_interval(interval) {
        let _guard = maintenance.enter(MaintenanceKind::OnlineGc);
        if let Err(err) = engine.try_run_once(OnlineGcRequest::default()) {
            model::log::warn(
                "gamja-agent",
                "background online GC sweep skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
}

pub(super) fn scrubber_loop(
    scrubber: Arc<BitRotScrubber>,
    replication: Option<Arc<ReplicationCluster>>,
    maintenance: Arc<ActiveMaintenanceTracker>,
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
) {
    while signal.wait_interval(interval) {
        let _guard = maintenance.enter(MaintenanceKind::Scrub);
        let res = if let Some(repl) = &replication {
            let stores = repl.shard_store_map();
            scrubber.scrub_once(Some(repl.runtime().as_ref()), Some(&stores))
        } else {
            scrubber.scrub_once(None, None)
        };
        if let Err(err) = res {
            model::log::warn(
                "gamja-agent",
                "background P2 bit-rot scrub tick skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
}

pub(super) fn telemetry_loop(
    engine: Arc<AgentTelemetryEngine>,
    signal: ShutdownSignal,
    interval: Duration,
) {
    while signal.wait_interval(interval) {
        if let Err(err) = engine.sample_once() {
            model::log::warn(
                "gamja-agent",
                "background P2 telemetry sampling skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
}

pub(super) struct ControllerLoopContext<'a> {
    pub(super) controller: ControllerClient,
    pub(super) admin: &'a Arc<AgentAdminService>,
    pub(super) tree_state: &'a Arc<TreeSyncState>,
    pub(super) replication: &'a Option<Arc<ReplicationCluster>>,
    pub(super) quota: &'a Arc<AgentQuotaRuntime>,
    pub(super) shield: &'a Arc<AgentShieldRuntime>,
    pub(super) ilm: &'a Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: &'a Arc<AgentSnapshotRuntime>,
    pub(super) workers: &'a TaskSupervisor,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) config: &'a AgentConfig,
}

pub(super) fn spawn_controller_loops(ctx: ControllerLoopContext<'_>) -> Result<()> {
    let hb_admin = ctx.admin.clone();
    let hb_tree = ctx.tree_state.clone();
    let hb_quota = ctx.quota.clone();
    let hb_shield = ctx.shield.clone();
    let interval = Duration::from_millis(ctx.config.network.heartbeat_interval_ms);
    if let Ok(reply) = ctx.controller.discover(&DiscoverRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
    }) {
        hb_tree.sync_from_agents(&reply.agents);
    }
    if let Ok(status) = hb_admin.status() {
        let req = hb_admin.build_heartbeat_request(status);
        let _ = ctx.controller.heartbeat(&req);
    }
    let initial_quota_synced = hb_quota.sync_from_controller(&ctx.controller);
    let initial_shield_synced = hb_shield.sync_from_controller(&ctx.controller);
    let _ = sync_placement_policy(&ctx.controller, &hb_admin);
    let _ = ctx.ilm.sync_from_controller(&ctx.controller);
    let _ = ctx.snapshot_scheduler.sync_from_controller(&ctx.controller);
    let epoch_ctrl = ctx.controller.clone();
    let epoch_admin = ctx.admin.clone();
    let epoch_tree = ctx.tree_state.clone();
    let epoch_repl = ctx.replication.clone();
    ctx.workers.spawn("gamja-agent-epoch", move |signal| {
        epoch_watch_loop(epoch_ctrl, epoch_admin, epoch_tree, epoch_repl, signal);
        Ok(())
    })?;
    if ctx.config.lifecycle.ilm_interval_secs > 0 {
        let ilm_ctrl = ctx.controller.clone();
        let ilm_rt = ctx.ilm.clone();
        let ilm_interval = Duration::from_secs(ctx.config.lifecycle.ilm_interval_secs);
        ctx.workers.spawn("gamja-ilm-worker", move |signal| {
            ilm_worker_loop(ilm_ctrl, ilm_rt, ilm_interval, signal);
            Ok(())
        })?;
    }
    if ctx.config.lifecycle.snapshot_interval_secs > 0 {
        let snap_ctrl = ctx.controller.clone();
        let snap_rt = ctx.snapshot_scheduler.clone();
        let snap_interval = Duration::from_secs(ctx.config.lifecycle.snapshot_interval_secs);
        ctx.workers.spawn("gamja-snapshot-worker", move |signal| {
            snapshot_worker_loop(snap_ctrl, snap_rt, snap_interval, signal);
            Ok(())
        })?;
    }
    let hb_ctx = HeartbeatLoopContext {
        controller: ctx.controller,
        admin: hb_admin,
        tree_state: hb_tree,
        quota: hb_quota,
        shield: hb_shield,
        interval,
        initial_quota_synced,
        initial_shield_synced,
    };
    ctx.workers
        .spawn_with_signal("gamja-agent-hb", ctx.heartbeat_wake, move |signal| {
            heartbeat_loop(hb_ctx, signal);
            Ok(())
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::resolve_rebalance_throttle_mbps;
    use transport::control::RebalanceThrottleRecord;

    #[test]
    fn resolve_rebalance_throttle_prefers_node_over_cluster_fallback() {
        let records = vec![
            RebalanceThrottleRecord {
                target: "cluster".to_owned(),
                mbps: 50,
                updated_at_ms: 1,
            },
            RebalanceThrottleRecord {
                target: "node-a".to_owned(),
                mbps: 12,
                updated_at_ms: 2,
            },
        ];
        assert_eq!(
            resolve_rebalance_throttle_mbps(&records, "node-a"),
            Some(12)
        );
        assert_eq!(
            resolve_rebalance_throttle_mbps(&records, "node-b"),
            Some(50)
        );
        assert_eq!(resolve_rebalance_throttle_mbps(&[], "node-a"), None);
    }
}
