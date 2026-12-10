//! Deterministic ReadIndex tests without election timing or network scheduling assumptions.
use super::{
    ConsensusEngine, ConsensusRole, ProposeError, ReadConsistency,
    peers::PeerRpcTransport,
    tests::{force_leader_for_test, peer_cfg, test_config},
};
use crate::{
    config::ControllerPeerConfig,
    store::{ControllerCommand, ControllerStore},
};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ConsensusHeartbeat, ConsensusHeartbeatReply, ReadIndexReply, ReadIndexRequest,
        VoteReply, VoteRequest,
    },
    replication::{
        AuthorityTerm, QuorumReplica, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicateReply,
        ReplicatedBatch,
    },
};
use gateway_kit::ShutdownSignal;
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const GID: ReplicaGroupId = ReplicaGroupId([42; 16]);

fn rid(id: u8) -> ReplicaId {
    ReplicaId([id; 16])
}

fn agent_cmd(id: u8) -> ControllerCommand {
    ControllerCommand::UpsertAgent {
        record: Box::new(AgentRecord {
            replica_id: rid(id),
            pool_id: "ab".repeat(16),
            node_id: format!("agent-{id}"),
            rack: "rack-a".into(),
            rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(id)),
            metrics_addr: None,
            role: ReplicaRole::Standalone,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
        }),
    }
}

#[derive(Default)]
struct Network {
    nodes: Mutex<HashMap<ReplicaId, Weak<ConsensusEngine>>>,
    blocked: Mutex<HashSet<(ReplicaId, ReplicaId)>>,
    suppressed_heartbeats: Mutex<HashSet<ReplicaId>>,
    suppressed_links: Mutex<HashSet<(ReplicaId, ReplicaId)>>,
    confirmed_indexes: AtomicUsize,
}

impl Network {
    fn peer(&self, from: ReplicaId, to: ReplicaId) -> Result<Arc<ConsensusEngine>> {
        if self.blocked.lock().contains(&(from, to)) {
            return Err(unreachable_peer());
        }
        self.nodes
            .lock()
            .get(&to)
            .and_then(Weak::upgrade)
            .ok_or_else(unreachable_peer)
    }

    fn isolate(&self, id: ReplicaId) {
        let mut blocked = self.blocked.lock();
        for peer in [rid(1), rid(2), rid(3)] {
            if peer != id {
                blocked.insert((id, peer));
                blocked.insert((peer, id));
            }
        }
    }
}

fn unreachable_peer() -> Error {
    Error::resource_exhausted("test peer unreachable")
}

struct NetworkPeer {
    id: ReplicaId,
    net: Arc<Network>,
}

impl PeerRpcTransport for NetworkPeer {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        self.net.peer(self.id, peer.replica_id)?.handle_vote(*req)
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        _: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        if self.net.suppressed_heartbeats.lock().contains(&self.id)
            || self
                .net
                .suppressed_links
                .lock()
                .contains(&(self.id, peer.replica_id))
        {
            return Err(unreachable_peer());
        }
        self.net
            .peer(self.id, peer.replica_id)?
            .handle_heartbeat(hb.clone())
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        self.net
            .peer(self.id, peer.replica_id)?
            .replicate_batch(batch)
    }

    fn read_index(
        &self,
        peer: &ControllerPeerConfig,
        req: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        let reply = self
            .net
            .peer(self.id, peer.replica_id)?
            .handle_read_index(*req)
            .map_err(Error::from)?;
        self.net.confirmed_indexes.fetch_add(1, Ordering::SeqCst);
        Ok(reply)
    }
}

pub(super) struct NetworkFixture {
    // The nodes must shut down before the backing directories are dropped.
    pub(super) nodes: [Arc<ConsensusEngine>; 3],
    net: Arc<Network>,
    _dirs: [TempDir; 3],
}

impl NetworkFixture {
    pub(super) fn new() -> Self {
        Self::build(false)
    }

    pub(super) fn with_loopback_hooks() -> Self {
        Self::build(true)
    }

    fn build(allow_loopback_hooks: bool) -> Self {
        let net = Arc::new(Network::default());
        let dirs = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let nodes = std::array::from_fn(|i| {
            let id = i as u8 + 1;
            let peers = (1..=3).filter(|p| *p != id).map(peer_cfg).collect();
            let mut cfg = test_config(dirs[i].path(), GID, rid(id), peers);
            cfg.node_id = format!("ctrl-{id}");
            cfg.advertise_addr = peer_cfg(id).addr;
            cfg.allow_loopback_hooks = allow_loopback_hooks;
            let store = Arc::new(ControllerStore::open(dirs[i].path(), GID, rid(id)).unwrap());
            store.set_allow_loopback_hooks(allow_loopback_hooks);
            let engine = ConsensusEngine::with_test_transport(
                cfg,
                store,
                Arc::new(NetworkPeer {
                    id: rid(id),
                    net: Arc::clone(&net),
                }),
            )
            .unwrap();
            net.nodes.lock().insert(rid(id), Arc::downgrade(&engine));
            engine
        });
        Self {
            nodes,
            net,
            _dirs: dirs,
        }
    }

    pub(super) fn elect(&self, i: usize) {
        self.nodes[i].run_election(&ShutdownSignal::new());
        assert_eq!(self.nodes[i].role(), ConsensusRole::Leader);
        let term = self.nodes[i].store().raft_meta().current_term;
        assert_eq!(self.nodes[i].barrier_committed_term(), Some(term));
    }

    fn shutdown(&self) {
        for node in &self.nodes {
            node.shutdown();
        }
    }
}

impl Drop for NetworkFixture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "test synchronization deadline exceeded"
        );
        thread::yield_now();
    }
}

fn has_agent(node: &ConsensusEngine, id: u8) -> bool {
    node.store()
        .find_agent_by_node_id(&format!("agent-{id}"))
        .unwrap()
        .is_some()
}

#[test]
fn acknowledged_write_without_commit_notification_cannot_be_read_stale_after_leader_loss() {
    let fixture = NetworkFixture::new();
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    // Permit durable replication but suppress every commit-index heartbeat from A.
    fixture.net.suppressed_heartbeats.lock().insert(rid(1));
    leader
        .propose(agent_cmd(11))
        .unwrap()
        .into_result()
        .unwrap();
    let committed = leader.store().raft_meta().committed_order;
    wait_until(|| follower.store().last_log_cursor().0 >= committed);
    assert!(has_agent(leader, 11));
    assert!(follower.store().raft_meta().applied_order < committed);
    assert!(!has_agent(follower, 11));

    fixture.net.isolate(rid(1));
    leader.shutdown();
    // The old gate was exactly this lease check: contact is fresh despite the
    // missing commit index, so it would serve a snapshot missing the acked write.
    assert!(follower.require_read(ReadConsistency::Lease).is_ok());
    assert!(!has_agent(follower, 11));
    assert!(matches!(
        follower.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));

    // The majority elects B. Its term-start entry commits the previous write,
    // and C can now obtain a fresh index from B before reading its snapshot.
    fixture.elect(1);
    let other = &fixture.nodes[2];
    wait_until(|| other.store().raft_meta().applied_order >= committed);
    other.require_read(ReadConsistency::Linearizable).unwrap();
    assert!(has_agent(other, 11));
}

#[test]
fn follower_waits_for_snapshot_application_after_receiving_confirmed_index() {
    let fixture = NetworkFixture::new();
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    fixture.net.suppressed_links.lock().insert((rid(1), rid(2)));
    leader
        .propose(agent_cmd(13))
        .unwrap()
        .into_result()
        .unwrap();
    let committed = leader.store().raft_meta().committed_order;
    wait_until(|| follower.store().last_log_cursor().0 >= committed);
    assert!(!has_agent(follower, 13));

    thread::scope(|scope| {
        let read = scope.spawn(|| follower.require_read(ReadConsistency::Linearizable));
        wait_until(|| fixture.net.confirmed_indexes.load(Ordering::SeqCst) == 1);
        assert!(
            !read.is_finished(),
            "follower returned before applying the confirmed index"
        );
        assert!(follower.store().raft_meta().applied_order < committed);
        fixture
            .net
            .suppressed_links
            .lock()
            .remove(&(rid(1), rid(2)));
        leader.send_leader_heartbeats(AuthorityTerm(1));
        read.join().unwrap().unwrap();
        assert!(has_agent(follower, 13));
    });
}

#[test]
fn cannot_confirm_before_term_start_entry_commits() {
    let fixture = NetworkFixture::new();
    let leader = &fixture.nodes[0];
    force_leader_for_test(leader, 1);
    assert_eq!(leader.barrier_committed_term(), None);
    let req = ReadIndexRequest {
        group: GID,
        timeout_ms: 10,
    };
    assert!(matches!(
        leader.handle_read_index(req),
        Err(ProposeError::NoQuorum(_))
    ));
    assert_eq!(leader.store().raft_meta().committed_order, 0);
    leader.ensure_leader_barrier_and_ca_seed(1);
    assert_eq!(leader.barrier_committed_term(), Some(1));
    leader.require_read(ReadConsistency::Linearizable).unwrap();
}

#[test]
fn partitioned_old_leader_with_fresh_lease_cannot_read_after_new_leader_write() {
    let fixture = NetworkFixture::new();
    fixture.elect(0);
    let old = &fixture.nodes[0];
    fixture.net.isolate(rid(1));
    // No background driver on A: it still believes it is leader, including
    // its former quorum lease. B and C form a majority in the next term.
    fixture.elect(1);
    let new = &fixture.nodes[1];
    new.propose(agent_cmd(12)).unwrap().into_result().unwrap();
    assert!(has_agent(new, 12));
    assert!(!has_agent(old, 12));
    assert_eq!(old.role(), ConsensusRole::Leader);
    assert!(old.require_read(ReadConsistency::Lease).is_ok());
    assert!(matches!(
        old.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));
}

#[derive(Default)]
struct RoundCounter {
    rounds: AtomicUsize,
    gate: Mutex<bool>,
    wake: Condvar,
}

impl PeerRpcTransport for RoundCounter {
    fn request_vote(
        &self,
        _: &ControllerPeerConfig,
        _: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        Err(unreachable_peer())
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        // Only one follower ever acknowledges, so its heartbeat count is exactly
        // the number of confirmation rounds (not a count of all peer RPCs).
        if peer.replica_id != rid(2) {
            return Err(unreachable_peer());
        }
        self.rounds.fetch_add(1, Ordering::SeqCst);
        let mut open = self.gate.lock();
        let deadline = Instant::now() + timeout;
        while !*open {
            if self.wake.wait_until(&mut open, deadline).timed_out() {
                return Err(unreachable_peer());
            }
        }
        Ok(ConsensusHeartbeatReply {
            term: hb.term,
            durable_order: hb.leader_commit,
            durable_term: hb.leader_commit_term,
        })
    }

    fn replicate_batch(
        &self,
        _: &ControllerPeerConfig,
        _: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        Err(unreachable_peer())
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(unreachable_peer())
    }
}

#[test]
fn lease_is_round_free_and_linearizable_reads_batch_into_two_rounds() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ControllerStore::open(dir.path(), GID, rid(1)).unwrap());
    let transport = Arc::new(RoundCounter::default());
    let leader = ConsensusEngine::with_test_transport(
        test_config(dir.path(), GID, rid(1), vec![peer_cfg(2), peer_cfg(3)]),
        store,
        transport.clone(),
    )
    .unwrap();
    force_leader_for_test(&leader, 1);
    // Seed a committed current-term barrier without any asynchronous
    // post-proposal heartbeats that could contaminate the round counter.
    let b = leader
        .store()
        .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
        .unwrap();
    leader
        .store()
        .apply_committed_up_to(b.last_order())
        .unwrap();
    leader.state.lock().barrier_committed_term = Some(1);

    for _ in 0..100 {
        let (_, _, addr) = leader.require_read(ReadConsistency::Lease).unwrap();
        assert!(Arc::ptr_eq(&addr, &leader.advertise_addr));
    }
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 0);

    *transport.gate.lock() = true;
    leader.require_read(ReadConsistency::Linearizable).unwrap();
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 1);

    *transport.gate.lock() = false;
    const N: usize = 8;
    thread::scope(|scope| {
        let first = scope.spawn(|| leader.require_read(ReadConsistency::Linearizable));
        wait_until(|| transport.rounds.load(Ordering::SeqCst) == 2);
        let readers: Vec<_> = (0..N)
            .map(|_| scope.spawn(|| leader.require_read(ReadConsistency::Linearizable)))
            .collect();
        wait_until(|| leader.pending_reads.waiting_count() == N);
        *transport.gate.lock() = true;
        transport.wake.notify_all();
        first.join().unwrap().unwrap();
        for reader in readers {
            reader.join().unwrap().unwrap();
        }
    });
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 3);
    leader.shutdown();
}
