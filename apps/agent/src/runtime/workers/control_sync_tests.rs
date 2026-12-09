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
    fail_first_policy_sync: bool,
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
        if self.fail_first_policy_sync && n == 1 {
            return false;
        }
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
            fail_first_policy_sync: false,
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
            fail_first_policy_sync: false,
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

#[test]
fn control_sync_retries_failed_policy_at_same_revision() {
    let desired = ControlDomainRevisions {
        policy: 1,
        ..Default::default()
    };
    let mut applied = ControlDomainRevisions::default();
    let mailbox = ControlSyncMailbox::new(
        desired,
        ControlSyncInit {
            topology: true,
            limits: true,
            policy: false,
            quota: true,
            shield: true,
        },
    );
    let counts = Arc::new(SyncCounts::default());
    let mut backend = MockSyncBackend {
        counts: Arc::clone(&counts),
        block_policy_started: None,
        block_policy_release: None,
        fail_first_policy_sync: true,
        fail_shield: Arc::new(AtomicBool::new(false)),
        done_gate: Arc::new(Gate::default()),
        expected_policy_calls: 2,
    };
    let signal = ShutdownSignal::new();

    assert!(sync_dirty_domains(
        &mut backend,
        &mailbox,
        &mut applied,
        &signal
    ));
    assert_eq!(applied.policy, 0);
    assert!(!mailbox.synced_flags().policy);
    assert_eq!(counts.policy.load(Ordering::Acquire), 1);

    assert!(!sync_dirty_domains(
        &mut backend,
        &mailbox,
        &mut applied,
        &signal
    ));
    assert_eq!(applied.policy, desired.policy);
    assert!(mailbox.synced_flags().policy);
    assert_eq!(counts.policy.load(Ordering::Acquire), 2);
}

#[test]
fn heartbeat_and_control_sync_deterministic_jitter_schedules_run_and_stop_cleanly() {
    use model::{DEFAULT_JITTER_BPS, JitterSchedule};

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
    let hb_ticks = Arc::new(AtomicUsize::new(0));
    let hb_reached = Arc::new(Gate::default());
    let revs = Arc::new(Mutex::new(ControlDomainRevisions {
        shield: 3,
        ..Default::default()
    }));

    let supervisor = TaskSupervisor::new();
    let sync_signal = ShutdownSignal::new();
    let sync_ctx = ControlSyncLoopContext {
        backend: MockSyncBackend {
            counts: Arc::clone(&counts),
            block_policy_started: None,
            block_policy_release: None,
            fail_first_policy_sync: false,
            fail_shield: Arc::clone(&fail_shield),
            done_gate: Arc::clone(&done_gate),
            expected_policy_calls: usize::MAX,
        },
        mailbox: Arc::clone(&mailbox),
        initial_applied: ControlDomainRevisions::default(),
        retry_interval: Duration::from_millis(10),
        fallback_interval: Duration::from_secs(30),
    };
    let retry_sched = JitterSchedule::from_seed(Duration::from_millis(10), DEFAULT_JITTER_BPS, 23);
    let fallback_sched = JitterSchedule::from_seed(Duration::from_secs(30), DEFAULT_JITTER_BPS, 29);
    supervisor
        .spawn_with_signal("test-jitter-sync", sync_signal.clone(), move |sig| {
            control_sync_loop_with_schedules(sync_ctx, retry_sched, fallback_sched, sig);
            Ok(())
        })
        .unwrap();

    let hb_ctx = HeartbeatLoopContext {
        client: MockHeartbeatClient {
            revs: Arc::clone(&revs),
            ticks: Arc::clone(&hb_ticks),
            reached_ticks: Arc::clone(&hb_reached),
            target_ticks: 3,
        },
        mailbox: Arc::clone(&mailbox),
        sync_signal: sync_signal.clone(),
        interval: Duration::from_millis(10),
    };
    let hb_sched = JitterSchedule::from_seed(Duration::from_millis(10), DEFAULT_JITTER_BPS, 19);
    supervisor
        .spawn_with_signal("test-jitter-hb", ShutdownSignal::new(), move |sig| {
            super::super::heartbeat_loop_with_schedule(hb_ctx, hb_sched, sig);
            Ok(())
        })
        .unwrap();

    assert!(hb_reached.wait(Duration::from_secs(2)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while counts.shield.load(Ordering::Acquire) == 0 && Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert!(counts.shield.load(Ordering::Acquire) >= 1);
    fail_shield.store(false, Ordering::Release);
    assert!(done_gate.wait(Duration::from_secs(2)));

    let t0 = Instant::now();
    supervisor.shutdown().unwrap();
    assert!(t0.elapsed() < Duration::from_secs(1));
    assert!(hb_ticks.load(Ordering::Acquire) >= 3);
}

#[test]
fn heartbeat_wait_stays_within_deadline_for_tight_controller_failover_grace() {
    use model::{DEFAULT_JITTER_BPS, JitterSchedule};

    let heartbeat_interval = Duration::from_millis(5_000);
    // Between the bounded max wait (5,000 ms) and the old +20% max wait (6,000 ms).
    let controller_failover_grace = Duration::from_millis(5_500);

    let mut unbounded = JitterSchedule::from_seed(heartbeat_interval, DEFAULT_JITTER_BPS, 77);
    assert!(
        (0..256).any(|_| unbounded.next_interval() > controller_failover_grace),
        "unbounded ±20% jitter exceeds the 5,500 ms controller failover grace"
    );

    let mut distinct = std::collections::BTreeSet::new();
    for seed in 1..=8 {
        let mut schedule = JitterSchedule::from_seed(heartbeat_interval, DEFAULT_JITTER_BPS, seed);
        let mut first_wait = true;
        let phase = super::super::next_heartbeat_wait(&mut schedule, &mut first_wait);
        assert!(!first_wait);
        assert!(phase < heartbeat_interval);
        assert!(phase < controller_failover_grace);

        for _ in 0..64 {
            let wait = super::super::next_heartbeat_wait(&mut schedule, &mut first_wait);
            assert!(
                (Duration::from_millis(4_000)..=heartbeat_interval).contains(&wait),
                "steady-state heartbeat wait {wait:?} escaped [4s, 5s]"
            );
            assert!(
                wait <= controller_failover_grace,
                "steady-state heartbeat wait {wait:?} exceeded controller grace {controller_failover_grace:?}"
            );
            distinct.insert(wait);
        }
    }
    assert!(distinct.len() > 32);
}
