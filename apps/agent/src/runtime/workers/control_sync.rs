use super::super::{
    admin::AgentAdminService, microstore_routing::MicroStoreTableRouter, quota::AgentQuotaRuntime,
    shield::AgentShieldRuntime, slab::SlabPlane, tree::TreeSyncState,
};
use contracts::controller::ControlDomainRevisions;
use gateway_kit::{ShutdownSignal, WaitOutcome};
use model::JitterSchedule;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{ControllerClient, DescribeTableRequest, SharedClusterMap, TableSplitPort};

/// Initial per-domain sync completion flags seeded from agent startup bootstrap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ControlSyncInit {
    pub(super) topology: bool,
    pub(super) limits: bool,
    pub(super) policy: bool,
    pub(super) quota: bool,
    pub(super) shield: bool,
}

/// Lock-free mailbox connecting pure-liveness `heartbeat-loop` to isolated `control-sync-loop`.
pub(super) struct ControlSyncMailbox {
    desired_topology: AtomicU64,
    desired_limits: AtomicU64,
    desired_policy: AtomicU64,
    desired_quota: AtomicU64,
    desired_shield: AtomicU64,
    topology_synced_once: AtomicBool,
    limits_synced_once: AtomicBool,
    policy_synced_once: AtomicBool,
    quota_synced_once: AtomicBool,
    shield_synced_once: AtomicBool,
}

impl ControlSyncMailbox {
    pub(super) fn new(initial: ControlDomainRevisions, init: ControlSyncInit) -> Self {
        Self {
            desired_topology: AtomicU64::new(initial.topology),
            desired_limits: AtomicU64::new(initial.limits),
            desired_policy: AtomicU64::new(initial.policy),
            desired_quota: AtomicU64::new(initial.quota),
            desired_shield: AtomicU64::new(initial.shield),
            topology_synced_once: AtomicBool::new(init.topology),
            limits_synced_once: AtomicBool::new(init.limits),
            policy_synced_once: AtomicBool::new(init.policy),
            quota_synced_once: AtomicBool::new(init.quota),
            shield_synced_once: AtomicBool::new(init.shield),
        }
    }

    /// Publish controller-advertised domain revisions without blocking.
    ///
    /// Returns `true` if and only if at least one agent-tracked domain revision advanced.
    pub(super) fn publish(&self, revs: ControlDomainRevisions) -> bool {
        let mut advanced = false;
        advanced |= self
            .desired_topology
            .fetch_max(revs.topology, Ordering::AcqRel)
            < revs.topology;
        advanced |= self.desired_limits.fetch_max(revs.limits, Ordering::AcqRel) < revs.limits;
        advanced |= self.desired_policy.fetch_max(revs.policy, Ordering::AcqRel) < revs.policy;
        advanced |= self.desired_quota.fetch_max(revs.quota, Ordering::AcqRel) < revs.quota;
        advanced |= self.desired_shield.fetch_max(revs.shield, Ordering::AcqRel) < revs.shield;
        advanced
    }

    pub(super) fn desired(&self) -> ControlDomainRevisions {
        ControlDomainRevisions {
            topology: self.desired_topology.load(Ordering::Acquire),
            limits: self.desired_limits.load(Ordering::Acquire),
            policy: self.desired_policy.load(Ordering::Acquire),
            quota: self.desired_quota.load(Ordering::Acquire),
            shield: self.desired_shield.load(Ordering::Acquire),
            hooks: 0,
        }
    }

    pub(super) fn synced_flags(&self) -> ControlSyncInit {
        ControlSyncInit {
            topology: self.topology_synced_once.load(Ordering::Acquire),
            limits: self.limits_synced_once.load(Ordering::Acquire),
            policy: self.policy_synced_once.load(Ordering::Acquire),
            quota: self.quota_synced_once.load(Ordering::Acquire),
            shield: self.shield_synced_once.load(Ordering::Acquire),
        }
    }

    pub(super) fn mark_topology_synced(&self) {
        self.topology_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_limits_synced(&self) {
        self.limits_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_policy_synced(&self) {
        self.policy_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_quota_synced(&self) {
        self.quota_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_shield_synced(&self) {
        self.shield_synced_once.store(true, Ordering::Release);
    }
}

pub(super) trait ControlSyncBackend: Send + 'static {
    fn sync_topology(&mut self) -> bool;
    fn sync_limits(&mut self) -> bool;
    fn sync_policy(&mut self) -> bool;
    fn sync_quota(&mut self) -> bool;
    fn sync_shield(&mut self) -> bool;
}

pub(super) struct LiveControlSyncBackend {
    pub(super) controller: ControllerClient,
    pub(super) admin: Arc<AgentAdminService>,
    pub(super) tree_state: Arc<TreeSyncState>,
    pub(super) slab_plane: Arc<SlabPlane>,
    pub(super) table_router: Arc<MicroStoreTableRouter>,
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) cluster_map: SharedClusterMap,
}

impl ControlSyncBackend for LiveControlSyncBackend {
    fn sync_topology(&mut self) -> bool {
        sync_topology_from_cluster_map(
            &self.controller,
            &self.cluster_map,
            &self.tree_state,
            &self.slab_plane,
            &self.table_router,
        )
    }

    fn sync_limits(&mut self) -> bool {
        sync_runtime_limits(&self.controller, &self.admin)
    }

    fn sync_policy(&mut self) -> bool {
        sync_placement_policy(&self.controller, &self.admin)
    }

    fn sync_quota(&mut self) -> bool {
        self.quota.sync_from_controller(&self.controller)
    }

    fn sync_shield(&mut self) -> bool {
        self.shield.sync_from_controller(&self.controller)
    }
}

/// One non-blocking incremental `/v1/ctrl/watch-delta` sync of the shared [`SharedClusterMap`],
/// then apply the locally materialized topology and reconcile any lagging local user table schemas.
pub(super) fn sync_topology_from_cluster_map(
    controller: &ControllerClient,
    cluster_map: &SharedClusterMap,
    tree_state: &TreeSyncState,
    slab_plane: &SlabPlane,
    table_router: &MicroStoreTableRouter,
) -> bool {
    if cluster_map.sync(controller, 0).is_err() {
        return false;
    }
    let Some(view) = cluster_map.snapshot() else {
        return false;
    };
    tree_state.sync_from_agents(&view.agents);
    slab_plane.sync_from_agents(
        &view.agents,
        Some(&view.unavailable_replicas),
        view.revision,
    );
    sync_local_table_schemas(controller, table_router)
}

/// Reconcile locally hosted writable user tables against the controller's committed catalog so
/// a newly promoted primary or restarted agent converges even if a push RPC was missed.
pub(super) fn sync_local_table_schemas(
    controller: &ControllerClient,
    table_router: &MicroStoreTableRouter,
) -> bool {
    let local_tables = match table_router.list_writable_user_tables() {
        Ok(tables) => tables,
        Err(_) => return false,
    };
    if local_tables.is_empty() {
        return true;
    }
    let mut all_ok = true;
    for local in local_tables {
        let req = DescribeTableRequest {
            table_id: Some(local.id),
            table_name: None,
        };
        match controller.describe_table(&req) {
            Ok(reply)
                if reply.schema.incarnation == local.incarnation
                    && reply.schema.schema_version > local.schema_version =>
            {
                if let Err(err) = table_router.sync_table_schema(&reply.schema) {
                    model::log::warn(
                        "gamja-agent",
                        "failed to reconcile local table schema revision",
                        &[
                            model::log::Field::display("table_id", &local.id),
                            model::log::Field::u64("local_version", local.schema_version),
                            model::log::Field::u64("remote_version", reply.schema.schema_version),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    all_ok = false;
                }
            }
            Ok(_) | Err(model::Error::NotFound) => {}
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "failed to fetch authoritative table schema from controller",
                    &[
                        model::log::Field::display("table_id", &local.id),
                        model::log::Field::display("error", &err),
                    ],
                );
                all_ok = false;
            }
        }
    }
    all_ok
}

pub(super) struct ControlSyncLoopContext<B: ControlSyncBackend> {
    pub(super) backend: B,
    pub(super) mailbox: Arc<ControlSyncMailbox>,
    pub(super) initial_applied: ControlDomainRevisions,
    pub(super) retry_interval: Duration,
    pub(super) fallback_interval: Duration,
}

pub(super) fn control_sync_loop<B: ControlSyncBackend>(
    ctx: ControlSyncLoopContext<B>,
    signal: ShutdownSignal,
) {
    let retry_schedule = JitterSchedule::new_default(ctx.retry_interval);
    let fallback_schedule = JitterSchedule::new_default(ctx.fallback_interval);
    control_sync_loop_with_schedules(ctx, retry_schedule, fallback_schedule, signal);
}

fn control_sync_loop_with_schedules<B: ControlSyncBackend>(
    mut ctx: ControlSyncLoopContext<B>,
    mut retry_schedule: JitterSchedule,
    mut fallback_schedule: JitterSchedule,
    signal: ShutdownSignal,
) {
    let mut applied = ctx.initial_applied;
    let mut first_fallback = true;
    loop {
        if signal.is_stopped() {
            break;
        }
        let any_failed = sync_dirty_domains(&mut ctx.backend, &ctx.mailbox, &mut applied, &signal);
        if signal.is_stopped() {
            break;
        }
        if !any_failed && has_unapplied_advance(&ctx.mailbox, &applied) {
            continue;
        }
        let wait_dur = if any_failed {
            retry_schedule.next_interval()
        } else if first_fallback {
            first_fallback = false;
            fallback_schedule.initial_phase()
        } else {
            fallback_schedule.next_interval()
        };
        match signal.wait_timeout(wait_dur) {
            WaitOutcome::Shutdown => break,
            WaitOutcome::Woken | WaitOutcome::TimedOut => {}
        }
    }
}

fn has_unapplied_advance(mailbox: &ControlSyncMailbox, applied: &ControlDomainRevisions) -> bool {
    let desired = mailbox.desired();
    let synced = mailbox.synced_flags();
    (desired.topology > applied.topology || !synced.topology)
        || (desired.limits > applied.limits || !synced.limits)
        || (desired.policy > applied.policy || !synced.policy)
        || (desired.quota > applied.quota || !synced.quota)
        || (desired.shield > applied.shield || !synced.shield)
}

fn sync_dirty_domains<B: ControlSyncBackend>(
    backend: &mut B,
    mailbox: &ControlSyncMailbox,
    applied: &mut ControlDomainRevisions,
    signal: &ShutdownSignal,
) -> bool {
    let desired = mailbox.desired();
    let synced = mailbox.synced_flags();
    let mut any_failed = false;

    if (desired.topology > applied.topology || !synced.topology) && !signal.is_stopped() {
        if backend.sync_topology() {
            applied.topology = desired.topology;
            mailbox.mark_topology_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.limits > applied.limits || !synced.limits) && !signal.is_stopped() {
        if backend.sync_limits() {
            applied.limits = desired.limits;
            mailbox.mark_limits_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.policy > applied.policy || !synced.policy) && !signal.is_stopped() {
        if backend.sync_policy() {
            applied.policy = desired.policy;
            mailbox.mark_policy_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.quota > applied.quota || !synced.quota) && !signal.is_stopped() {
        if backend.sync_quota() {
            applied.quota = desired.quota;
            mailbox.mark_quota_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.shield > applied.shield || !synced.shield) && !signal.is_stopped() {
        if backend.sync_shield() {
            applied.shield = desired.shield;
            mailbox.mark_shield_synced();
        } else {
            any_failed = true;
        }
    }

    any_failed
}

pub(super) fn sync_runtime_limits(
    controller: &ControllerClient,
    admin: &AgentAdminService,
) -> bool {
    let Ok(limits) = controller.get_runtime_limits() else {
        return false;
    };
    let scrub_limit = limits
        .scrub_iops_limits
        .iter()
        .find(|r| r.target_node_id == admin.node_id())
        .map(|r| r.iops_limit);
    admin.set_scrub_iops_limit(scrub_limit);

    let throttle_mbps =
        resolve_rebalance_throttle_mbps(&limits.rebalance_throttles, admin.node_id());
    admin.set_rebalance_throttle_mbps(throttle_mbps);
    true
}

pub(super) fn resolve_rebalance_throttle_mbps(
    throttles: &[transport::control::RebalanceThrottleRecord],
    node_id: &str,
) -> Option<u32> {
    throttles
        .iter()
        .find(|r| r.target == node_id)
        .or_else(|| throttles.iter().find(|r| r.target == "cluster"))
        .map(|r| r.mbps)
}

pub(super) fn sync_placement_policy(
    controller: &ControllerClient,
    admin: &AgentAdminService,
) -> bool {
    let Ok(record) = controller.get_placement_policy(Some("default")) else {
        return false;
    };
    match replication::placement_policy_from_record(&record) {
        Ok(policy) => admin
            .set_placement_policy(policy)
            .inspect_err(|err| {
                model::log::warn(
                    "gamja-agent",
                    "failed to apply controller placement policy",
                    &[
                        model::log::Field::str("policy_id", &record.policy_id),
                        model::log::Field::display("error", err),
                    ],
                );
            })
            .is_ok(),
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

#[cfg(test)]
#[path = "control_sync_tests.rs"]
mod tests;
