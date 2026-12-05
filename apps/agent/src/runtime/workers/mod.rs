mod control_sync;

use self::control_sync::{
    ControlSyncInit, ControlSyncLoopContext, ControlSyncMailbox, LiveControlSyncBackend,
    control_sync_loop, sync_placement_policy, sync_runtime_limits,
};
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
    agent::{AgentAdmin, MaintenanceKind, NodeState, OnlineGcRequest},
    containers::{Directory, Kind as ContainerKind},
    controller::{
        ControlDomainRevisions, DiscoverRequest, HeartbeatReply, WatchTopologyDeltaRequest,
    },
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

trait HeartbeatClient: Send + 'static {
    fn send_heartbeat(&self, signal: &ShutdownSignal) -> Option<HeartbeatReply>;
    fn apply_desired_state(&self, desired: NodeState);
}

struct LiveHeartbeatClient {
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
}

impl HeartbeatClient for LiveHeartbeatClient {
    fn send_heartbeat(&self, signal: &ShutdownSignal) -> Option<HeartbeatReply> {
        let status = self.admin.status().ok()?;
        let req = self.admin.build_heartbeat_request(status);
        match self.tree_state.select_heartbeat_target() {
            HeartbeatTarget::DirectController => {}
            HeartbeatTarget::TreeParent { node_id, rpc_addr }
            | HeartbeatTarget::FallbackParent { node_id, rpc_addr } => {
                if !probe_parent_reachable(&rpc_addr) {
                    self.tree_state.mark_parent_failed(&node_id);
                }
                if signal.is_stopped() {
                    return None;
                }
            }
        }
        self.controller.heartbeat(&req).ok()
    }

    fn apply_desired_state(&self, desired: NodeState) {
        self.admin.sync_desired_state(desired);
    }
}

struct HeartbeatLoopContext<C: HeartbeatClient> {
    client: C,
    mailbox: Arc<ControlSyncMailbox>,
    sync_signal: ShutdownSignal,
    interval: Duration,
}

/// Pure-liveness heartbeat loop: sends heartbeats, applies in-memory `desired_state`,
/// and publishes domain revisions to `ControlSyncMailbox` without ever blocking on sync RPCs.
fn heartbeat_loop<C: HeartbeatClient>(ctx: HeartbeatLoopContext<C>, signal: ShutdownSignal) {
    while signal.wait_interval(ctx.interval) {
        if signal.is_stopped() {
            break;
        }
        let Some(reply) = ctx.client.send_heartbeat(&signal) else {
            continue;
        };
        if let Some(desired) = reply.desired_state {
            ctx.client.apply_desired_state(desired);
        }
        if ctx.mailbox.publish(reply.domain_revisions) {
            ctx.sync_signal.wake();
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

    let (initial_topology_synced, initial_discover_revision) =
        match ctx.controller.discover(&DiscoverRequest {
            since_revision: 0,
            wait_timeout_ms: 0,
        }) {
            Ok(reply) => {
                hb_tree.sync_from_agents(&reply.agents);
                (true, reply.revision)
            }
            Err(_) => (false, 0),
        };
    let initial_revs = if let Ok(status) = hb_admin.status() {
        let req = hb_admin.build_heartbeat_request(status);
        match ctx.controller.heartbeat(&req) {
            Ok(reply) => {
                if let Some(desired) = reply.desired_state {
                    hb_admin.sync_desired_state(desired);
                }
                reply.domain_revisions
            }
            Err(_) => ControlDomainRevisions::default(),
        }
    } else {
        ControlDomainRevisions::default()
    };
    let initial_quota_synced = hb_quota.sync_from_controller(&ctx.controller);
    let initial_shield_synced = hb_shield.sync_from_controller(&ctx.controller);
    let initial_policy_synced = sync_placement_policy(&ctx.controller, &hb_admin);
    let initial_limits_synced = sync_runtime_limits(&ctx.controller, &hb_admin);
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

    let sync_init = ControlSyncInit {
        topology: initial_topology_synced,
        limits: initial_limits_synced,
        policy: initial_policy_synced,
        quota: initial_quota_synced,
        shield: initial_shield_synced,
    };
    let initial_applied = ControlDomainRevisions {
        topology: if initial_topology_synced {
            initial_revs.topology
        } else {
            0
        },
        limits: if initial_limits_synced {
            initial_revs.limits
        } else {
            0
        },
        policy: if initial_policy_synced {
            initial_revs.policy
        } else {
            0
        },
        quota: if initial_quota_synced {
            initial_revs.quota
        } else {
            0
        },
        shield: if initial_shield_synced {
            initial_revs.shield
        } else {
            0
        },
        hooks: 0,
    };
    let mailbox = Arc::new(ControlSyncMailbox::new(initial_revs, sync_init));
    let sync_signal = ShutdownSignal::new();

    let sync_ctx = ControlSyncLoopContext {
        backend: LiveControlSyncBackend {
            controller: ctx.controller.clone(),
            admin: hb_admin.clone(),
            tree_state: hb_tree.clone(),
            quota: hb_quota,
            shield: hb_shield,
            last_discover_revision: initial_discover_revision,
        },
        mailbox: Arc::clone(&mailbox),
        initial_applied,
        retry_interval: interval,
        fallback_interval: interval.max(Duration::from_secs(5)),
    };
    ctx.workers.spawn_with_signal(
        "gamja-agent-ctrl-sync",
        sync_signal.clone(),
        move |signal| {
            control_sync_loop(sync_ctx, signal);
            Ok(())
        },
    )?;

    let hb_ctx = HeartbeatLoopContext {
        client: LiveHeartbeatClient {
            controller: ctx.controller,
            admin: hb_admin,
            tree_state: hb_tree,
        },
        mailbox,
        sync_signal,
        interval,
    };
    ctx.workers
        .spawn_with_signal("gamja-agent-hb", ctx.heartbeat_wake, move |signal| {
            heartbeat_loop(hb_ctx, signal);
            Ok(())
        })?;
    Ok(())
}
