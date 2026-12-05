use super::super::{
    admin::AgentAdminService, quota::AgentQuotaRuntime, shield::AgentShieldRuntime,
    tree::TreeSyncState,
};
use contracts::controller::{ControlDomainRevisions, DiscoverRequest};
use gateway_kit::{ShutdownSignal, WaitOutcome};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::ControllerClient;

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
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) last_discover_revision: u64,
}

impl ControlSyncBackend for LiveControlSyncBackend {
    fn sync_topology(&mut self) -> bool {
        let Ok(reply) = self.controller.discover(&DiscoverRequest {
            since_revision: self.last_discover_revision,
            wait_timeout_ms: 0,
        }) else {
            return false;
        };
        self.last_discover_revision = reply.revision;
        self.tree_state.sync_from_agents(&reply.agents);
        true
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

pub(super) struct ControlSyncLoopContext<B: ControlSyncBackend> {
    pub(super) backend: B,
    pub(super) mailbox: Arc<ControlSyncMailbox>,
    pub(super) initial_applied: ControlDomainRevisions,
    pub(super) retry_interval: Duration,
    pub(super) fallback_interval: Duration,
}

pub(super) fn control_sync_loop<B: ControlSyncBackend>(
    mut ctx: ControlSyncLoopContext<B>,
    signal: ShutdownSignal,
) {
    let mut applied = ctx.initial_applied;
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
            ctx.retry_interval
        } else {
            ctx.fallback_interval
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::workers::{HeartbeatClient, HeartbeatLoopContext, heartbeat_loop};
    use contracts::{agent::NodeState, controller::HeartbeatReply};
    use gateway_kit::TaskSupervisor;
    use parking_lot::{Condvar, Mutex};
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;
    use transport::control::RebalanceThrottleRecord;

    #[derive(Default)]
    struct Gate {
        state: Mutex<bool>,
        cv: Condvar,
    }

    impl Gate {
        fn open(&self) {
            *self.state.lock() = true;
            self.cv.notify_all();
        }

        fn wait(&self, timeout: Duration) -> bool {
            let mut open = self.state.lock();
            if *open {
                return true;
            }
            let _ = self.cv.wait_for(&mut open, timeout);
            *open
        }
    }

    #[derive(Default)]
    struct SyncCounts {
        topology: AtomicUsize,
        limits: AtomicUsize,
        policy: AtomicUsize,
        quota: AtomicUsize,
        shield: AtomicUsize,
    }

    struct MockSyncBackend {
        counts: Arc<SyncCounts>,
        block_policy_started: Option<Arc<Gate>>,
        block_policy_release: Option<Arc<Gate>>,
        fail_shield: Arc<AtomicBool>,
        done_gate: Arc<Gate>,
        expected_policy_calls: usize,
    }

    impl ControlSyncBackend for MockSyncBackend {
        fn sync_topology(&mut self) -> bool {
            self.counts.topology.fetch_add(1, Ordering::AcqRel);
            true
        }

        fn sync_limits(&mut self) -> bool {
            self.counts.limits.fetch_add(1, Ordering::AcqRel);
            true
        }

        fn sync_policy(&mut self) -> bool {
            if let Some(started) = &self.block_policy_started {
                started.open();
            }
            if let Some(release) = &self.block_policy_release {
                let _ = release.wait(Duration::from_secs(5));
            }
            let n = self.counts.policy.fetch_add(1, Ordering::AcqRel) + 1;
            if n >= self.expected_policy_calls {
                self.done_gate.open();
            }
            true
        }

        fn sync_quota(&mut self) -> bool {
            self.counts.quota.fetch_add(1, Ordering::AcqRel);
            true
        }

        fn sync_shield(&mut self) -> bool {
            self.counts.shield.fetch_add(1, Ordering::AcqRel);
            if self.fail_shield.load(Ordering::Acquire) {
                return false;
            }
            self.done_gate.open();
            true
        }
    }

    struct MockHeartbeatClient {
        revs: Arc<Mutex<ControlDomainRevisions>>,
        ticks: Arc<AtomicUsize>,
        reached_ticks: Arc<Gate>,
        target_ticks: usize,
    }

    impl HeartbeatClient for MockHeartbeatClient {
        fn send_heartbeat(&self, _signal: &ShutdownSignal) -> Option<HeartbeatReply> {
            let n = self.ticks.fetch_add(1, Ordering::AcqRel) + 1;
            if n >= self.target_ticks {
                self.reached_ticks.open();
            }
            Some(HeartbeatReply {
                revision: n as u64,
                server_time_ms: 1_700_000_000_000,
                desired_state: None,
                domain_revisions: *self.revs.lock(),
            })
        }

        fn apply_desired_state(&self, _desired: NodeState) {}
    }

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

    #[test]
    fn heartbeat_loop_never_blocks_on_slow_sync_and_sync_fetches_only_dirty_domain() {
        let all_synced = ControlSyncInit {
            topology: true,
            limits: true,
            policy: true,
            quota: true,
            shield: true,
        };
        let initial = ControlDomainRevisions::default();
        let mailbox = Arc::new(ControlSyncMailbox::new(initial, all_synced));
        let counts = Arc::new(SyncCounts::default());
        let policy_started = Arc::new(Gate::default());
        let policy_release = Arc::new(Gate::default());
        let done_gate = Arc::new(Gate::default());
        let hb_ticks = Arc::new(AtomicUsize::new(0));
        let hb_reached = Arc::new(Gate::default());
        let revs = Arc::new(Mutex::new(ControlDomainRevisions {
            policy: 1,
            ..Default::default()
        }));

        let supervisor = TaskSupervisor::new();
        let sync_signal = ShutdownSignal::new();
        let sync_ctx = ControlSyncLoopContext {
            backend: MockSyncBackend {
                counts: Arc::clone(&counts),
                block_policy_started: Some(Arc::clone(&policy_started)),
                block_policy_release: Some(Arc::clone(&policy_release)),
                fail_shield: Arc::new(AtomicBool::new(false)),
                done_gate: Arc::clone(&done_gate),
                expected_policy_calls: 1,
            },
            mailbox: Arc::clone(&mailbox),
            initial_applied: initial,
            retry_interval: Duration::from_millis(20),
            fallback_interval: Duration::from_secs(30),
        };
        supervisor
            .spawn_with_signal("test-ctrl-sync", sync_signal.clone(), move |sig| {
                control_sync_loop(sync_ctx, sig);
                Ok(())
            })
            .unwrap();

        let hb_ctx = HeartbeatLoopContext {
            client: MockHeartbeatClient {
                revs: Arc::clone(&revs),
                ticks: Arc::clone(&hb_ticks),
                reached_ticks: Arc::clone(&hb_reached),
                target_ticks: 5,
            },
            mailbox: Arc::clone(&mailbox),
            sync_signal: sync_signal.clone(),
            interval: Duration::from_millis(5),
        };
        let hb_signal = ShutdownSignal::new();
        supervisor
            .spawn_with_signal("test-hb", hb_signal, move |sig| {
                heartbeat_loop(hb_ctx, sig);
                Ok(())
            })
            .unwrap();

        // Wait until control-sync-loop enters the slow policy RPC and blocks on policy_release.
        assert!(
            policy_started.wait(Duration::from_secs(2)),
            "control-sync-loop should wake immediately when policy revision advances"
        );

        // Heartbeat loop must continue ticking rapidly even while control-sync-loop is blocked!
        let t0 = Instant::now();
        assert!(
            hb_reached.wait(Duration::from_secs(2)),
            "heartbeat-loop must not block on slow control-sync-loop RPCs"
        );
        assert!(t0.elapsed() < Duration::from_secs(1));
        assert!(hb_ticks.load(Ordering::Acquire) >= 5);

        // Release the blocked policy sync and wait for completion.
        policy_release.open();
        assert!(done_gate.wait(Duration::from_secs(2)));

        supervisor.shutdown().unwrap();

        // ONLY policy was fetched; all 4 clean domains had ZERO RPCs!
        assert_eq!(counts.policy.load(Ordering::Acquire), 1);
        assert_eq!(counts.topology.load(Ordering::Acquire), 0);
        assert_eq!(counts.limits.load(Ordering::Acquire), 0);
        assert_eq!(counts.quota.load(Ordering::Acquire), 0);
        assert_eq!(counts.shield.load(Ordering::Acquire), 0);
    }

    #[test]
    fn control_sync_retries_failed_dirty_domain_without_touching_clean_domains() {
        let all_synced = ControlSyncInit {
            topology: true,
            limits: true,
            policy: true,
            quota: true,
            shield: true,
        };
        let mailbox = Arc::new(ControlSyncMailbox::new(
            ControlDomainRevisions::default(),
            all_synced,
        ));
        let counts = Arc::new(SyncCounts::default());
        let fail_shield = Arc::new(AtomicBool::new(true));
        let done_gate = Arc::new(Gate::default());

        let supervisor = TaskSupervisor::new();
        let sync_signal = ShutdownSignal::new();
        let sync_ctx = ControlSyncLoopContext {
            backend: MockSyncBackend {
                counts: Arc::clone(&counts),
                block_policy_started: None,
                block_policy_release: None,
                fail_shield: Arc::clone(&fail_shield),
                done_gate: Arc::clone(&done_gate),
                expected_policy_calls: usize::MAX,
            },
            mailbox: Arc::clone(&mailbox),
            initial_applied: ControlDomainRevisions::default(),
            retry_interval: Duration::from_millis(10),
            fallback_interval: Duration::from_secs(30),
        };
        supervisor
            .spawn_with_signal("test-retry-sync", sync_signal.clone(), move |sig| {
                control_sync_loop(sync_ctx, sig);
                Ok(())
            })
            .unwrap();

        // Advance only shield revision; first attempts fail while fail_shield=true.
        assert!(mailbox.publish(ControlDomainRevisions {
            shield: 2,
            ..Default::default()
        }));
        sync_signal.wake();

        // Publishing the same revision again must report no advance.
        assert!(!mailbox.publish(ControlDomainRevisions {
            shield: 2,
            ..Default::default()
        }));

        // Wait until at least one failed attempt ran, then clear failure.
        let deadline = Instant::now() + Duration::from_secs(2);
        while counts.shield.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(counts.shield.load(Ordering::Acquire) >= 1);
        fail_shield.store(false, Ordering::Release);

        assert!(
            done_gate.wait(Duration::from_secs(2)),
            "shield sync should retry automatically and succeed once outage clears"
        );
        supervisor.shutdown().unwrap();

        assert!(counts.shield.load(Ordering::Acquire) >= 2);
        assert_eq!(counts.topology.load(Ordering::Acquire), 0);
        assert_eq!(counts.limits.load(Ordering::Acquire), 0);
        assert_eq!(counts.policy.load(Ordering::Acquire), 0);
        assert_eq!(counts.quota.load(Ordering::Acquire), 0);
    }
}
