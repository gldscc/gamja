use super::{
    ConsensusEngine, ConsensusRole, ProposeError, peers::PeerRpcTransport,
    propose::deliver_proposal_outcomes,
};
use crate::{
    ca::CaRootRecord,
    config::{
        ControllerConfig, ControllerPeerConfig, DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        DEFAULT_ELECTION_TIMEOUT_MIN_MS, DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        DEFAULT_FAILOVER_GRACE_MS, DEFAULT_HEARTBEAT_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES,
    },
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::{
    controller::{ConsensusHeartbeat, ConsensusHeartbeatReply, VoteReply, VoteRequest},
    replication::{
        AuthorityTerm, QuorumReplica, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use tempfile::tempdir;
use zeroize::Zeroizing;

#[test]
fn step_down_vote_and_heartbeat_fail_closed_on_persist_term_failure() {
    let dir = tempdir().unwrap();
    let (gid, rid, peer) = (
        ReplicaGroupId([7; 16]),
        ReplicaId([1; 16]),
        ReplicaId([2; 16]),
    );
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let cfg = ControllerConfig {
        cluster_id: "consensus-fail-closed-test".into(),
        group_id: gid,
        replica_id: rid,
        node_id: "ctrl-1".into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.path().to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let eng = ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![])).unwrap();
    let paddr: Arc<str> = Arc::from("https://127.0.0.1:7444");
    assert_eq!(
        (eng.role(), eng.store().raft_meta().current_term),
        (ConsensusRole::Leader, 1)
    );

    let assert_demoted_term1 = || {
        let st = eng.state.lock();
        assert_eq!(
            (st.role, st.leader_id, st.current_term),
            (ConsensusRole::Follower, None, 1)
        );
        assert!(st.leader_addr.is_none());
        assert_eq!(eng.store().raft_meta().current_term, 1);
    };

    eng.store().inject_persist_term_failure(true);
    assert!(
        eng.step_down_to_term(5, Some(peer), Some(Arc::clone(&paddr)))
            .is_err()
    );
    assert!(!eng.ephemeral().in_leader_grace_window());
    assert_demoted_term1();

    assert!(
        eng.handle_vote(VoteRequest {
            group: gid,
            term: AuthorityTerm(4),
            candidate: peer,
            last_order: 0,
            last_term: AuthorityTerm::ZERO
        })
        .is_err()
    );
    assert_demoted_term1();

    {
        let mut st = eng.state.lock();
        st.role = ConsensusRole::Leader;
        st.leader_id = Some(rid);
    }
    assert!(
        eng.handle_heartbeat(ConsensusHeartbeat {
            group: gid,
            term: AuthorityTerm(6),
            leader: peer,
            leader_commit: 0,
            leader_addr: paddr.to_string()
        })
        .is_err()
    );
    assert_demoted_term1();

    eng.store().inject_persist_term_failure(false);
    eng.step_down_to_term(5, Some(peer), Some(Arc::clone(&paddr)))
        .unwrap();
    let st = eng.state.lock();
    assert_eq!(
        (
            st.role,
            st.leader_id,
            st.leader_addr.as_deref(),
            st.current_term
        ),
        (ConsensusRole::Follower, Some(peer), Some(paddr.as_ref()), 5)
    );
    assert_eq!(eng.store().raft_meta().current_term, 5);
}

fn test_config(
    state_dir: &Path,
    gid: ReplicaGroupId,
    rid: ReplicaId,
    peers: Vec<ControllerPeerConfig>,
) -> ControllerConfig {
    ControllerConfig {
        cluster_id: "consensus-regression-test".into(),
        group_id: gid,
        replica_id: rid,
        node_id: "ctrl-1".into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: state_dir.to_path_buf(),
        peers,
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    }
}

fn peer_cfg(id: u8) -> ControllerPeerConfig {
    ControllerPeerConfig {
        replica_id: ReplicaId([id; 16]),
        node_id: format!("ctrl-{id}"),
        addr: format!("https://127.0.0.1:{}", 7440 + u16::from(id)),
    }
}

fn force_leader_for_test(eng: &ConsensusEngine, term: u64) {
    eng.store()
        .persist_term_and_vote(term, Some(eng.config().replica_id))
        .unwrap();
    let mut st = eng.state.lock();
    st.current_term = term;
    st.role = ConsensusRole::Leader;
    st.leader_id = Some(eng.config().replica_id);
    st.leader_addr = Some(Arc::clone(&eng.advertise_addr));
}

struct ScriptedPeerTransport {
    accept_peers: Mutex<HashMap<ReplicaId, bool>>,
    replicated_to: Mutex<Vec<(ReplicaId, ReplicatedBatch)>>,
}

impl ScriptedPeerTransport {
    fn new(peers: &[(ReplicaId, bool)]) -> Self {
        Self {
            accept_peers: Mutex::new(peers.iter().copied().collect()),
            replicated_to: Mutex::new(Vec::new()),
        }
    }

    fn set_accept(&self, peer_id: ReplicaId, accept: bool) {
        self.accept_peers.lock().insert(peer_id, accept);
    }
}

impl PeerRpcTransport for ScriptedPeerTransport {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        _timeout: Duration,
    ) -> Result<VoteReply> {
        let ok = self
            .accept_peers
            .lock()
            .get(&peer.replica_id)
            .copied()
            .unwrap_or(false);
        if ok {
            Ok(VoteReply {
                term: req.term,
                granted: true,
            })
        } else {
            Err(Error::ResourceExhausted("peer unreachable".into()))
        }
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        _timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        let ok = self
            .accept_peers
            .lock()
            .get(&peer.replica_id)
            .copied()
            .unwrap_or(false);
        if ok {
            Ok(ConsensusHeartbeatReply {
                term: hb.term,
                durable_order: hb.leader_commit,
            })
        } else {
            Err(Error::ResourceExhausted("peer unreachable".into()))
        }
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _timeout: Duration,
    ) -> Result<ReplicateReply> {
        let ok = self
            .accept_peers
            .lock()
            .get(&peer.replica_id)
            .copied()
            .unwrap_or(false);
        if ok {
            self.replicated_to
                .lock()
                .push((peer.replica_id, batch.clone()));
            Ok(ReplicateReply::Accepted {
                term: batch.term,
                durable_order: batch.last_order(),
            })
        } else {
            Err(Error::ResourceExhausted("peer unreachable".into()))
        }
    }
}

#[test]
fn failed_quorum_replication_steps_down_and_preserves_raft_log_matching() {
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([11; 16]), ReplicaId([1; 16]));
    // 5-node cluster (quorum = 3): self + peer 2 accept (2/3 < quorum), peers 3..5 fail.
    let peers = vec![peer_cfg(2), peer_cfg(3), peer_cfg(4), peer_cfg(5)];
    let transport = Arc::new(ScriptedPeerTransport::new(&[
        (ReplicaId([2; 16]), true),
        (ReplicaId([3; 16]), false),
        (ReplicaId([4; 16]), false),
        (ReplicaId([5; 16]), false),
    ]));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let eng = ConsensusEngine::with_test_transport(
        test_config(dir.path(), gid, rid, peers),
        store,
        transport.clone(),
    )
    .unwrap();
    force_leader_for_test(&eng, 3);

    let cmd_x = ControllerCommand::RemoveHookDlq {
        entry_id: "dlq-42".into(),
    };
    let err = eng.propose(cmd_x).unwrap_err();
    assert!(matches!(err, ProposeError::Other(Error::OutcomeUnknown(_))));

    // Leader MUST have stepped down immediately and MUST NOT remain Leader at term 3.
    assert_eq!(eng.role(), ConsensusRole::Follower);
    assert_eq!(eng.store().raft_meta().current_term, 3);
    assert_eq!(eng.store().raft_meta().committed_order, 0);

    // Uncommitted (term=3, order=1) MUST remain intact (never truncated while leader).
    assert_eq!(eng.store().last_log_cursor(), (1, AuthorityTerm(3)));
    let (_, batches, _) = eng.store().fetch_batches_after(0, 8, 1024 * 1024);
    assert_eq!(batches.len(), 1);
    let original_digest = batches[0].batch_digest();

    // A follow-up proposal cannot reuse (term=3, order=1) with a different command.
    let err2 = eng.propose(ControllerCommand::Noop).unwrap_err();
    assert!(matches!(err2, ProposeError::NotLeader(_)));
    let (_, batches_after, _) = eng.store().fetch_batches_after(0, 8, 1024 * 1024);
    assert_eq!(batches_after.len(), 1);
    assert_eq!(batches_after[0].batch_digest(), original_digest);

    // A subsequent leader at higher term T' = 4 safely overwrites uncommitted slot 1 per Raft §5.3.
    let higher_dir = tempdir().unwrap();
    let leader_store = ControllerStore::open(higher_dir.path(), gid, ReplicaId([2; 16])).unwrap();
    leader_store
        .persist_term_and_vote(4, Some(ReplicaId([2; 16])))
        .unwrap();
    let replacement = leader_store
        .stage_leader_batch(AuthorityTerm(4), &ControllerCommand::Noop)
        .unwrap();
    assert_eq!(replacement.last_order(), 1);
    assert_ne!(replacement.batch_digest(), original_digest);

    let reply = eng.replicate_batch(&replacement).unwrap();
    assert!(matches!(
        reply,
        ReplicateReply::Accepted {
            term: AuthorityTerm(4),
            durable_order: 1
        }
    ));
    assert_eq!(eng.store().last_log_cursor(), (1, AuthorityTerm(4)));
    eng.shutdown();
}

struct BlockingPeerTransport {
    healthy_peer: ReplicaId,
    stalled_peer: ReplicaId,
    gate: (Mutex<bool>, Condvar),
    stalled_entered: (Mutex<bool>, Condvar),
    stalled_in_flight: AtomicUsize,
    stalled_max_in_flight: AtomicUsize,
    stalled_total_calls: AtomicUsize,
}

impl BlockingPeerTransport {
    fn new(healthy_peer: ReplicaId, stalled_peer: ReplicaId) -> Self {
        Self {
            healthy_peer,
            stalled_peer,
            gate: (Mutex::new(false), Condvar::new()),
            stalled_entered: (Mutex::new(false), Condvar::new()),
            stalled_in_flight: AtomicUsize::new(0),
            stalled_max_in_flight: AtomicUsize::new(0),
            stalled_total_calls: AtomicUsize::new(0),
        }
    }

    fn wait_stalled_entered(&self) {
        let mut entered = self.stalled_entered.0.lock();
        while !*entered {
            self.stalled_entered.1.wait(&mut entered);
        }
    }

    fn release_stalled(&self) {
        *self.gate.0.lock() = true;
        self.gate.1.notify_all();
    }

    fn block_stalled_peer(&self) {
        self.stalled_total_calls.fetch_add(1, Ordering::AcqRel);
        let cur = self.stalled_in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.stalled_max_in_flight.fetch_max(cur, Ordering::AcqRel);
        {
            *self.stalled_entered.0.lock() = true;
            self.stalled_entered.1.notify_all();
        }
        let mut open = self.gate.0.lock();
        while !*open {
            self.gate.1.wait(&mut open);
        }
        self.stalled_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PeerRpcTransport for BlockingPeerTransport {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        _timeout: Duration,
    ) -> Result<VoteReply> {
        if peer.replica_id == self.stalled_peer {
            self.block_stalled_peer();
            return Err(Error::ResourceExhausted("stalled".into()));
        }
        Ok(VoteReply {
            term: req.term,
            granted: peer.replica_id == self.healthy_peer,
        })
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        _timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        if peer.replica_id == self.stalled_peer {
            self.block_stalled_peer();
            return Err(Error::ResourceExhausted("stalled".into()));
        }
        Ok(ConsensusHeartbeatReply {
            term: hb.term,
            durable_order: hb.leader_commit,
        })
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _timeout: Duration,
    ) -> Result<ReplicateReply> {
        if peer.replica_id == self.stalled_peer {
            self.block_stalled_peer();
            return Err(Error::ResourceExhausted("stalled".into()));
        }
        Ok(ReplicateReply::Accepted {
            term: batch.term,
            durable_order: batch.last_order(),
        })
    }
}

#[test]
fn stalled_peer_cannot_accumulate_concurrent_rpcs_or_threads() {
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([12; 16]), ReplicaId([1; 16]));
    let healthy = ReplicaId([2; 16]);
    let stalled = ReplicaId([3; 16]);
    let peers = vec![peer_cfg(2), peer_cfg(3)];
    let transport = Arc::new(BlockingPeerTransport::new(healthy, stalled));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let eng = ConsensusEngine::with_test_transport(
        test_config(dir.path(), gid, rid, peers),
        store,
        transport.clone(),
    )
    .unwrap();
    force_leader_for_test(&eng, 1);

    // First proposal commits via healthy peer (quorum 2/3) while stalled peer blocks on its single worker.
    eng.propose(ControllerCommand::Noop).unwrap();
    transport.wait_stalled_entered();

    // Flood proposals, commit heartbeats, leader heartbeats, and vote dispatches while peer 3 stays blackholed.
    for order in 2..=25u64 {
        eng.propose(ControllerCommand::Noop).unwrap();
        eng.fire_commit_heartbeat(AuthorityTerm(1), order);
    }
    let _vote_rx = eng.dispatcher.dispatch_vote(
        VoteRequest {
            group: gid,
            term: AuthorityTerm(2),
            candidate: rid,
            last_order: 25,
            last_term: AuthorityTerm(1),
        },
        Instant::now() + Duration::from_millis(50),
    );
    eng.send_leader_heartbeats(AuthorityTerm(1));

    // Stalled peer MUST have at most 1 in-flight RPC and must not spawn concurrent threads.
    assert_eq!(transport.stalled_max_in_flight.load(Ordering::Acquire), 1);
    assert_eq!(transport.stalled_total_calls.load(Ordering::Acquire), 1);

    // Release stalled peer and verify clean shutdown joins all per-peer workers.
    transport.release_stalled();
    eng.shutdown();
    assert_eq!(transport.stalled_max_in_flight.load(Ordering::Acquire), 1);
}

#[test]
fn leader_noop_barrier_and_ca_seed_track_commitment_and_retry_cleanly() {
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([13; 16]), ReplicaId([1; 16]));
    let peers = vec![peer_cfg(2), peer_cfg(3)];
    let transport = Arc::new(ScriptedPeerTransport::new(&[
        (ReplicaId([2; 16]), false),
        (ReplicaId([3; 16]), false),
    ]));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let eng = ConsensusEngine::with_test_transport(
        test_config(dir.path(), gid, rid, peers),
        store,
        transport.clone(),
    )
    .unwrap();

    // Write invalid ca-seed.json initially so CA seed fails first while Noop barrier succeeds later.
    let seed_path = eng.config().ca_seed_path();
    std::fs::create_dir_all(seed_path.parent().unwrap()).unwrap();
    model::fs::atomic_write(&seed_path, b"{not-valid-json", None).unwrap();

    // Case 1: promote_to_leader while peers reject replication -> barrier MUST NOT be marked committed,
    // and leader steps down cleanly instead of swallowing the failure.
    eng.store().persist_term_and_vote(1, Some(rid)).unwrap();
    {
        let mut st = eng.state.lock();
        st.current_term = 1;
        st.role = ConsensusRole::Candidate;
    }
    eng.promote_to_leader(1);
    assert_eq!(eng.barrier_committed_term(), None);
    assert_eq!(eng.role(), ConsensusRole::Follower);

    // Case 2: peer 2 recovers and node wins term 2 -> Noop barrier commits (`Some(2)`),
    // invalid ca-seed.json logs & leaves `ca_initialized == false` for retry.
    transport.set_accept(ReplicaId([2; 16]), true);
    eng.store().persist_term_and_vote(2, Some(rid)).unwrap();
    {
        let mut st = eng.state.lock();
        st.current_term = 2;
        st.role = ConsensusRole::Candidate;
    }
    eng.promote_to_leader(2);
    assert_eq!(eng.role(), ConsensusRole::Leader);
    assert_eq!(eng.barrier_committed_term(), Some(2));
    assert!(eng.store().get_ca_root().unwrap().is_none());
    let order_after_barrier = eng.store().raft_meta().committed_order;

    // Fix ca-seed.json and run the background retry helper -> skips duplicate Noop and commits CA seed!
    let valid_root = CaRootRecord {
        cluster_id: "consensus-regression-test".into(),
        root_cert_pem: "pem".into(),
        root_key_pkcs8_der: vec![1, 2, 3],
        ski: [4; 20],
        ca_sha256_pin: [5; 32],
        next_serial: 10,
    };
    model::fs::atomic_write(&seed_path, &serde_json::to_vec(&valid_root).unwrap(), None).unwrap();
    eng.ensure_leader_barrier_and_ca_seed(2);
    assert_eq!(eng.barrier_committed_term(), Some(2));
    assert!(eng.store().get_ca_root().unwrap().is_some());
    // Exactly 1 new entry (InitCa) was committed; Noop barrier was not duplicated.
    assert_eq!(
        eng.store().raft_meta().committed_order,
        order_after_barrier + 1
    );
    eng.shutdown();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn batch_waiters_fail_closed_on_outcome_count_mismatch() {
    let (tx1, rx1) = mpsc::sync_channel(1);
    let (tx2, rx2) = mpsc::sync_channel(1);
    let (tx3, rx3) = mpsc::sync_channel(1);

    let first_outcome = ApplyOutcome::Ok {
        revision: 7,
        audit: None,
    };
    deliver_proposal_outcomes(
        false,
        vec![tx1, tx2, tx3],
        Ok(ApplyOutcome::Batch(vec![first_outcome])),
    );

    assert!(matches!(
        rx1.recv().unwrap(),
        Ok(ApplyOutcome::Ok { revision: 7, .. })
    ));
    for rx in [rx2, rx3] {
        let err = rx.recv().unwrap().unwrap_err();
        assert!(
            matches!(&err, ProposeError::Other(Error::OutcomeUnknown(msg)) if msg == "batch outcome count mismatch"),
            "expected fail-closed OutcomeUnknown, got {err:?}"
        );
    }

    // Non-batch outcome for a multi-waiter batch must also fail closed for every waiter.
    let (tx_a, rx_a) = mpsc::sync_channel(1);
    let (tx_b, rx_b) = mpsc::sync_channel(1);
    deliver_proposal_outcomes(
        false,
        vec![tx_a, tx_b],
        Ok(ApplyOutcome::Ok {
            revision: 9,
            audit: None,
        }),
    );
    for rx in [rx_a, rx_b] {
        assert!(matches!(
            rx.recv().unwrap(),
            Err(ProposeError::Other(Error::OutcomeUnknown(msg))) if msg == "batch outcome count mismatch"
        ));
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn adaptive_group_commit_linger_skips_idle_and_batches_under_concurrency() {
    use super::types::{GROUP_COMMIT_CONCURRENCY_HOT_WINDOW, PendingProposal, ProposeQueue};

    let make_pending = || {
        let (tx, _rx) = mpsc::sync_channel(1);
        PendingProposal {
            command: ControllerCommand::Noop,
            tx,
        }
    };

    // 1. Pure queue policy checks: idle skips linger; recent concurrency or overlap lingers; >=2 flushes immediately.
    let now = Instant::now();
    let mut q = ProposeQueue::default();
    q.pending.push_back(make_pending());
    assert!(!q.should_linger(now, false));
    assert!(q.should_linger(now, true));

    q.last_multi_batch_at = Some(now);
    assert!(q.should_linger(now + Duration::from_millis(1), false));
    assert!(!q.should_linger(
        now + GROUP_COMMIT_CONCURRENCY_HOT_WINDOW + Duration::from_millis(1),
        false
    ));

    q.pending.push_back(make_pending());
    assert!(!q.should_linger(now, true));

    // 2. Live ConsensusEngine: idle single writer never marks multi-batch; concurrent burst coalesces into batches.
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([14; 16]), ReplicaId([1; 16]));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let eng = Arc::new(
        ConsensusEngine::new(
            test_config(dir.path(), gid, rid, vec![]),
            store,
            vec![],
            vec![],
            Zeroizing::new(vec![]),
        )
        .unwrap(),
    );

    eng.propose(ControllerCommand::Noop).unwrap();
    assert!(
        eng.propose_queue.lock().last_multi_batch_at.is_none(),
        "uncontended single writer should commit immediately without triggering concurrency mode"
    );

    let order_before = eng.store().raft_meta().committed_order;
    let workers = 16usize;
    let per_worker = 4usize;
    let total_proposals = (workers * per_worker) as u64;
    let barrier = Arc::new(std::sync::Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let eng_c = Arc::clone(&eng);
        let bar_c = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            bar_c.wait();
            for _ in 0..per_worker {
                let outcome = eng_c.propose(ControllerCommand::Noop).unwrap();
                assert!(matches!(outcome, ApplyOutcome::Ok { .. }));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let committed_batches = eng.store().raft_meta().committed_order - order_before;
    assert!(
        eng.propose_queue.lock().last_multi_batch_at.is_some(),
        "concurrent proposals should activate group-commit batching"
    );
    assert!(
        committed_batches < total_proposals,
        "expected concurrent proposals ({total_proposals}) to coalesce into fewer Raft batches ({committed_batches})"
    );
    eng.shutdown();
}
