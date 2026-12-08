mod control_sync;
mod controller_bootstrap;

use self::control_sync::ControlSyncMailbox;
use self::controller_bootstrap::{
    perform_initial_controller_sync, spawn_control_sync_and_heartbeat_workers,
    spawn_epoch_and_lifecycle_workers,
};
use super::{
    admin::AgentAdminService,
    slab::SlabPlane,
    tree::{HeartbeatTarget, TreeSyncState},
};
use crate::{
    AgentConfig,
    catalog::Catalog,
    lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster},
};
use contracts::{
    agent::NodeState,
    containers::{Directory, Kind as ContainerKind},
    controller::{HeartbeatReply, WatchTopologyDeltaRequest},
};
use gateway_kit::{ShutdownSignal, TaskSupervisor};
use model::{DatasetId, JitterSchedule, Result};
use pki::now_ms;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{ControllerClient, control::GroupPromotionResult, control::PromotionAuditRequest};

pub(super) fn epoch_watch_loop(
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
    slab_plane: Arc<SlabPlane>,
    replication: Option<Arc<ReplicationCluster>>,
    signal: ShutdownSignal,
) {
    let mut last_revision = 0u64;
    let mut last_handled_epoch = 0u64;
    let mut retry_schedule = JitterSchedule::new_default(Duration::from_millis(250));
    while !signal.is_stopped() {
        let req = WatchTopologyDeltaRequest {
            since_revision: last_revision,
            wait_timeout_ms: 1_000,
            max_delta_entries: None,
            snapshot_cursor: None,
        };
        let Ok(reply) = controller.watch_topology_delta(&req) else {
            if !signal.wait_interval(retry_schedule.next_interval()) {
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
                || !delta.unavailable_replicas.is_empty()
                || (!delta.upserted_agents.is_empty()
                    && !slab_plane.fabric.unhealthy_replicas_snapshot().is_empty());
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
            slab_plane.sync_from_agents(
                &epoch_map.agents,
                Some(&epoch_map.unavailable_replicas),
                epoch_map.revision,
            );
            continue;
        }
        let Some(repl) = &replication else {
            last_handled_epoch = epoch_map.epoch;
            slab_plane.sync_from_agents(
                &epoch_map.agents,
                Some(&epoch_map.unavailable_replicas),
                epoch_map.revision,
            );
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
        slab_plane.sync_from_agents(
            &epoch_map.agents,
            Some(&epoch_map.unavailable_replicas),
            epoch_map.revision,
        );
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
        let status = self.admin.heartbeat_status().ok()?;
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
    let schedule = JitterSchedule::new_default(ctx.interval);
    heartbeat_loop_with_schedule(ctx, schedule, signal);
}

fn heartbeat_loop_with_schedule<C: HeartbeatClient>(
    ctx: HeartbeatLoopContext<C>,
    mut schedule: JitterSchedule,
    signal: ShutdownSignal,
) {
    let mut first_wait = true;
    let mut next_wait = next_heartbeat_wait(&mut schedule, &mut first_wait);
    while signal.wait_interval(next_wait) {
        next_wait = next_heartbeat_wait(&mut schedule, &mut first_wait);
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

pub(super) fn next_heartbeat_wait(
    schedule: &mut JitterSchedule,
    first_wait: &mut bool,
) -> Duration {
    if *first_wait {
        *first_wait = false;
        schedule.initial_phase()
    } else {
        schedule.next_bounded_interval()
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
    let mut schedule = JitterSchedule::new_default(Duration::from_secs(1));
    let mut next_wait = schedule.initial_phase();
    while signal.wait_interval(next_wait) {
        next_wait = schedule.next_interval();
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

pub(super) struct ControllerLoopContext<'a> {
    pub(super) controller: ControllerClient,
    pub(super) admin: &'a Arc<AgentAdminService>,
    pub(super) tree_state: &'a Arc<TreeSyncState>,
    pub(super) slab_plane: &'a Arc<SlabPlane>,
    pub(super) replication: &'a Option<Arc<ReplicationCluster>>,
    pub(super) quota: &'a Arc<super::quota::AgentQuotaRuntime>,
    pub(super) shield: &'a Arc<super::shield::AgentShieldRuntime>,
    pub(super) ilm: &'a Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: &'a Arc<AgentSnapshotRuntime>,
    pub(super) workers: &'a TaskSupervisor,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) config: &'a AgentConfig,
}

pub(super) fn spawn_controller_loops(ctx: ControllerLoopContext<'_>) -> Result<()> {
    let interval = Duration::from_millis(ctx.config.network.heartbeat_interval_ms);
    let initial = perform_initial_controller_sync(&ctx);
    spawn_epoch_and_lifecycle_workers(&ctx)?;
    spawn_control_sync_and_heartbeat_workers(ctx, initial, interval)
}
