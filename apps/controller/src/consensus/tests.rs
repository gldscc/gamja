use super::{
    ConsensusEngine, ConsensusRole, ProposeError, peers::PeerRpcTransport,
    propose::deliver_proposal_outcomes,
};
use crate::{
    ca::CaRootRecord,
    config::{
        ControllerConfig, ControllerPeerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        DEFAULT_FAILOVER_GRACE_MS, DEFAULT_STATE_CAPACITY_BYTES,
    },
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS, own_split_vote_retry,
    },
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, ReadIndexReply, ReadIndexRequest, VoteReply,
        VoteRequest,
    },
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
            leader_commit_term: AuthorityTerm::ZERO,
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

pub(super) fn test_config(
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

pub(super) fn peer_cfg(id: u8) -> ControllerPeerConfig {
    ControllerPeerConfig {
        replica_id: ReplicaId([id; 16]),
        node_id: format!("ctrl-{id}"),
        addr: format!("https://127.0.0.1:{}", 7440 + u16::from(id)),
    }
}

pub(super) fn force_leader_for_test(eng: &ConsensusEngine, term: u64) {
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
                durable_term: hb.leader_commit_term,
            })
        } else {
            Err(Error::ResourceExhausted("peer unreachable".into()))
        }
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(Error::resource_exhausted(
            "ReadIndex not routed in this test",
        ))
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
    let batches = eng.store().fetch_batches_after(0, 8, 1024 * 1024).unwrap();
    assert_eq!(batches.len(), 1);
    let original_digest = batches[0].batch_digest();

    // A follow-up proposal cannot reuse (term=3, order=1) with a different command.
    let err2 = eng.propose(ControllerCommand::Noop).unwrap_err();
    assert!(matches!(err2, ProposeError::NotLeader(_)));
    let batches_after = eng.store().fetch_batches_after(0, 8, 1024 * 1024).unwrap();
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
            durable_term: hb.leader_commit_term,
        })
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(Error::resource_exhausted(
            "ReadIndex not routed in this test",
        ))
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
        eng.fire_commit_heartbeat(AuthorityTerm(1), order, AuthorityTerm(1));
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

/// Routes leader replication straight into an in-process follower store.
struct StoreBackedTransport {
    follower: Arc<ControllerStore>,
}

impl PeerRpcTransport for StoreBackedTransport {
    fn request_vote(
        &self,
        _peer: &ControllerPeerConfig,
        _req: &VoteRequest,
        _timeout: Duration,
    ) -> Result<VoteReply> {
        Err(Error::ResourceExhausted(
            "vote not routed in this test".into(),
        ))
    }

    fn heartbeat(
        &self,
        _peer: &ControllerPeerConfig,
        _hb: &ConsensusHeartbeat,
        _timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        Err(Error::ResourceExhausted(
            "heartbeat not routed in this test".into(),
        ))
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(Error::resource_exhausted(
            "ReadIndex not routed in this test",
        ))
    }

    fn replicate_batch(
        &self,
        _peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.follower.handle_replicate_batch(batch)
    }
}

/// B1: a follower whose last entry has the leader's length but a deposed term (equal-length
/// divergent tail) is repaired by the leader's heartbeat-driven catch-up, durably across restart.
#[test]
fn heartbeat_repair_replaces_equal_length_divergent_tail_durably() {
    use super::peers::{CatchUpTask, LeaderEnvelope, catch_up_peer, repair_from};

    let gid = ReplicaGroupId([12; 16]);
    let (t1, t2) = (AuthorityTerm(1), AuthorityTerm(2));
    let (old_id, new_id) = (ReplicaId([1; 16]), ReplicaId([3; 16]));
    let (old_dir, follower_dir, new_dir) =
        (tempdir().unwrap(), tempdir().unwrap(), tempdir().unwrap());
    let old = ControllerStore::open(old_dir.path(), gid, old_id).unwrap();
    let follower =
        Arc::new(ControllerStore::open(follower_dir.path(), gid, ReplicaId([2; 16])).unwrap());
    let new = ControllerStore::open(new_dir.path(), gid, new_id).unwrap();

    // Term 1: the old leader ships orders 1 and 2; only order 1 commits.
    old.persist_term_and_vote(1, Some(old_id)).unwrap();
    let b1 = old
        .stage_leader_batch(t1, &ControllerCommand::Noop)
        .unwrap();
    old.apply_committed_up_to(1).unwrap();
    let b2 = old
        .stage_leader_batch(t1, &ControllerCommand::Noop)
        .unwrap();
    for b in [&b1, &b2] {
        follower.handle_replicate_batch(b).unwrap();
    }
    new.handle_replicate_batch(&b1).unwrap();

    // Term 2: the new leader commits its own order 2.
    new.persist_term_and_vote(2, Some(new_id)).unwrap();
    new.stage_leader_batch(t2, &ControllerCommand::Noop)
        .unwrap();
    new.apply_committed_up_to(2).unwrap();
    let (leader_last, _) = new.last_log_cursor();
    let (leader_commit, leader_commit_term) = new.commit_cursor().unwrap();
    assert_eq!((leader_last, leader_commit, leader_commit_term), (2, 2, t2));

    // The follower's heartbeat cursor (2, term 1) is as long as the leader log but diverges.
    let (durable_order, durable_term) = follower.last_log_cursor();
    assert_eq!((durable_order, durable_term), (2, t1));
    assert!(
        follower
            .commit_matching(leader_commit, leader_commit_term)
            .unwrap()
            .is_empty()
    );
    let from_order = repair_from(&new, leader_last, durable_order, durable_term)
        .expect("equal-length divergent follower must be repaired");
    assert_eq!(from_order, 1);

    let transport = StoreBackedTransport {
        follower: Arc::clone(&follower),
    };
    catch_up_peer(
        &peer_cfg(2),
        &transport,
        &new,
        &CatchUpTask {
            from_order,
            envelope: LeaderEnvelope {
                term: t2,
                leader: new_id,
                leader_commit,
            },
        },
        &|| false,
    );
    assert_eq!(follower.last_log_cursor(), (2, t2));
    assert_eq!(follower.raft_meta().committed_order, 2);

    // The repaired, committed log survives a crash/restart.
    drop(transport);
    drop(
        Arc::try_unwrap(follower)
            .ok()
            .expect("sole follower handle"),
    );
    let reopened = ControllerStore::open(follower_dir.path(), gid, ReplicaId([2; 16])).unwrap();
    assert_eq!(reopened.last_log_cursor(), (2, t2));
    assert_eq!(reopened.raft_meta().committed_order, 2);
    assert!(
        reopened
            .log_matches(leader_commit, leader_commit_term)
            .unwrap()
    );
}

/// Repair start points: behind-and-matching resumes at the cursor, in-sync needs nothing, and a
/// longer unverified tail is left for the leader's next entry to replace.
#[test]
fn repair_from_classifies_follower_cursor_against_leader_log() {
    use super::peers::repair_from;

    let dir = tempdir().unwrap();
    let id = ReplicaId([1; 16]);
    let leader = ControllerStore::open(dir.path(), ReplicaGroupId([13; 16]), id).unwrap();
    leader.persist_term_and_vote(1, Some(id)).unwrap();
    for _ in 0..3 {
        leader
            .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
            .unwrap();
    }
    let t1 = AuthorityTerm(1);
    assert_eq!(repair_from(&leader, 3, 1, t1), Some(1));
    assert_eq!(repair_from(&leader, 3, 0, AuthorityTerm::ZERO), Some(0));
    assert_eq!(repair_from(&leader, 3, 3, t1), None);
    assert_eq!(repair_from(&leader, 3, 3, AuthorityTerm(2)), Some(2));
    assert_eq!(repair_from(&leader, 3, 5, t1), None);
}

#[test]
fn post_stage_no_quorum_encodes_as_503_outcome_unknown() {
    let dir = tempdir().unwrap();
    let (gid, rid) = (ReplicaGroupId([14; 16]), ReplicaId([1; 16]));
    let peers = vec![peer_cfg(2), peer_cfg(3)];
    let transport = Arc::new(ScriptedPeerTransport::new(&[
        (ReplicaId([2; 16]), false),
        (ReplicaId([3; 16]), false),
    ]));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid).unwrap());
    let eng = ConsensusEngine::with_test_transport(
        test_config(dir.path(), gid, rid, peers),
        store,
        transport,
    )
    .unwrap();
    force_leader_for_test(&eng, 2);

    let err = eng
        .propose(ControllerCommand::RemoveHookDlq {
            entry_id: "dlq-no-quorum".into(),
        })
        .expect_err("post-stage NoQuorum must fail");
    assert!(matches!(err, ProposeError::Other(Error::OutcomeUnknown(_))));
    assert_eq!(eng.store().last_log_cursor(), (1, AuthorityTerm(2)));

    let resp = crate::api::propose_error_response(err);
    assert_eq!(resp.status, 503);
    let decoded = transport::http_json::decode_domain_error(resp.status, &resp.body);
    assert_eq!(decoded.kind(), model::ErrorKind::OutcomeUnknown);
    eng.shutdown();
}

/// Vote-round transport: either every peer rejects with a higher term, or every RequestVote
/// parks on a gate (a dead leader / unreachable peer) until the test releases it.
struct VoteRoundTransport {
    superseding_term: Option<u64>,
    gate: Mutex<(usize, bool)>,
    gate_cv: Condvar,
}

impl VoteRoundTransport {
    fn new(superseding_term: Option<u64>) -> Self {
        Self {
            superseding_term,
            gate: Mutex::new((0, false)),
            gate_cv: Condvar::new(),
        }
    }

    fn wait_entered(&self, peers: usize) {
        let mut gate = self.gate.lock();
        while gate.0 < peers {
            assert!(
                !self
                    .gate_cv
                    .wait_for(&mut gate, Duration::from_secs(5))
                    .timed_out()
            );
        }
    }

    fn release(&self) {
        self.gate.lock().1 = true;
        self.gate_cv.notify_all();
    }
}

impl PeerRpcTransport for VoteRoundTransport {
    fn request_vote(
        &self,
        _peer: &ControllerPeerConfig,
        _req: &VoteRequest,
        _timeout: Duration,
    ) -> Result<VoteReply> {
        if let Some(term) = self.superseding_term {
            return Ok(VoteReply {
                term: AuthorityTerm(term),
                granted: false,
            });
        }
        let mut gate = self.gate.lock();
        gate.0 += 1;
        self.gate_cv.notify_all();
        while !gate.1 {
            if self
                .gate_cv
                .wait_for(&mut gate, Duration::from_secs(5))
                .timed_out()
            {
                break;
            }
        }
        Err(Error::ResourceExhausted("peer unreachable".into()))
    }

    fn heartbeat(
        &self,
        _peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        _timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        Ok(ConsensusHeartbeatReply {
            term: hb.term,
            durable_order: hb.leader_commit,
            durable_term: hb.leader_commit_term,
        })
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(Error::resource_exhausted(
            "ReadIndex not routed in this test",
        ))
    }

    fn replicate_batch(
        &self,
        _peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _timeout: Duration,
    ) -> Result<ReplicateReply> {
        Ok(ReplicateReply::Accepted {
            term: batch.term,
            durable_order: batch.last_order(),
        })
    }
}

fn vote_round_engine(
    dir: &Path,
    gid: ReplicaGroupId,
    transport: Arc<VoteRoundTransport>,
) -> Arc<ConsensusEngine> {
    let rid = ReplicaId([1; 16]);
    let store = Arc::new(ControllerStore::open(dir, gid, rid).unwrap());
    ConsensusEngine::with_test_transport(
        test_config(dir, gid, rid, vec![peer_cfg(2), peer_cfg(3)]),
        store,
        transport,
    )
    .unwrap()
}

/// Leaderless step-down without a granted vote: role, term, no leader, no vote, and the
/// next round armed within the rank-ordered retry instead of a full election timeout.
fn assert_leaderless_retry_armed(eng: &ConsensusEngine, term: u64) {
    let retry = own_split_vote_retry(eng.config());
    assert!(retry < Duration::from_millis(DEFAULT_ELECTION_TIMEOUT_MIN_MS));
    let st = eng.state.lock();
    assert_eq!(
        (st.role, st.current_term, st.leader_id),
        (ConsensusRole::Follower, term, None)
    );
    assert_eq!(eng.store().raft_meta().voted_for, None);
    assert!(st.election_deadline <= Instant::now() + retry);
}

#[test]
fn superseded_vote_round_arms_rank_ordered_retry() {
    let dir = tempdir().unwrap();
    let transport = Arc::new(VoteRoundTransport::new(Some(4)));
    let eng = vote_round_engine(dir.path(), ReplicaGroupId([14; 16]), transport);
    let term = eng.store().raft_meta().current_term;
    assert!(term < 3);

    eng.run_election(&eng.shutdown_signal);

    assert_leaderless_retry_armed(&eng, 4);
    eng.shutdown();
}

#[test]
fn candidate_stepped_down_by_rejected_vote_request_arms_rank_ordered_retry() {
    let dir = tempdir().unwrap();
    let gid = ReplicaGroupId([15; 16]);
    let transport = Arc::new(VoteRoundTransport::new(None));
    let eng = vote_round_engine(dir.path(), gid, Arc::clone(&transport));
    // Commit one entry at term 1 so a RequestVote with an empty log is rejected.
    force_leader_for_test(&eng, 1);
    eng.propose(ControllerCommand::Noop).unwrap();
    {
        let mut st = eng.state.lock();
        st.role = ConsensusRole::Follower;
        st.leader_id = None;
        st.leader_addr = None;
    }

    let candidate = Arc::clone(&eng);
    let round = std::thread::spawn(move || candidate.run_election(&candidate.shutdown_signal));
    transport.wait_entered(2);
    assert_eq!(eng.role(), ConsensusRole::Candidate);
    let reply = eng
        .handle_vote(VoteRequest {
            group: gid,
            term: AuthorityTerm(5),
            candidate: ReplicaId([3; 16]),
            last_order: 0,
            last_term: AuthorityTerm::ZERO,
        })
        .unwrap();
    assert_eq!((reply.term, reply.granted), (AuthorityTerm(5), false));
    transport.release();
    round.join().unwrap();

    assert_leaderless_retry_armed(&eng, 5);
    eng.shutdown();
}
