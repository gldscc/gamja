//! Dual-mode controller consensus engine (`r=1/q=1` immediate leader, `r=3/5/7` Raft-lite
//! leader election + parallel quorum log replication over mTLS `:7443`).

use crate::{
    ca::CaRootRecord,
    config::{ControllerConfig, ControllerPeerConfig},
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, ControllerPeerStatus, LeaderRedirect,
        VoteReply, VoteRequest,
    },
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use transport::{ClientConfig, ControllerClient, ReplicationClient};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusRole {
    Follower,
    Candidate,
    Leader,
}

#[derive(Clone, Debug)]
struct PeerProgress {
    reachable: bool,
    durable_order: u64,
}

struct ConsensusState {
    role: ConsensusRole,
    current_term: u64,
    leader_id: Option<ReplicaId>,
    leader_addr: Option<String>,
    election_deadline: Instant,
    last_quorum_ack: Instant,
    last_leader_contact: Instant,
    peer_progress: BTreeMap<ReplicaId, PeerProgress>,
    ca_initialized: bool,
}

/// Error returned when a proposal cannot execute locally on this controller node.
#[derive(Debug)]
pub enum ProposeError {
    /// This node is not the leader; caller should follow `LeaderRedirect` (`421`) or fail closed (`503`).
    NotLeader(LeaderRedirect),
    /// Quorum is unavailable (`< q` replicas reachable) -> fail closed (`503`).
    NoQuorum(String),
    /// Domain or storage error.
    Other(Error),
}

impl From<Error> for ProposeError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

#[derive(Clone)]
pub(crate) struct ControllerTlsMaterial {
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
}

/// Thread-safe Raft-lite consensus & quorum replication coordinator for `gamja-controller`.
pub struct ConsensusEngine {
    config: ControllerConfig,
    store: Arc<ControllerStore>,
    tls: ControllerTlsMaterial,
    state: Mutex<ConsensusState>,
    propose_lock: Mutex<()>,
    revision_tx: watch::Sender<u64>,
    stop: Arc<AtomicBool>,
    loop_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl ConsensusEngine {
    pub fn new(
        config: ControllerConfig,
        store: Arc<ControllerStore>,
        ca_pem: Vec<u8>,
        cert_pem: Vec<u8>,
        key_pem: Zeroizing<Vec<u8>>,
    ) -> Result<Arc<Self>> {
        let mut meta = store.raft_meta();
        let now = Instant::now();
        let is_single = config.peers.is_empty();

        if is_single && meta.current_term == 0 {
            meta = store.persist_term_and_vote(1, Some(config.replica_id))?;
        }

        let mut peer_progress = BTreeMap::new();
        for peer in &config.peers {
            peer_progress.insert(
                peer.replica_id,
                PeerProgress {
                    reachable: false,
                    durable_order: 0,
                },
            );
        }

        let initial_role = if is_single {
            ConsensusRole::Leader
        } else {
            ConsensusRole::Follower
        };
        let (leader_id, leader_addr) = if is_single {
            (Some(config.replica_id), Some(config.advertise_addr.clone()))
        } else {
            (None, None)
        };
        let ca_initialized = store.get_ca_root()?.is_some();
        let (revision_tx, _) = watch::channel(meta.revision);
        let election_deadline = now + random_election_timeout(&config);

        let engine = Arc::new(Self {
            config,
            store,
            tls: ControllerTlsMaterial {
                ca_pem,
                cert_pem,
                key_pem,
            },
            state: Mutex::new(ConsensusState {
                role: initial_role,
                current_term: meta.current_term,
                leader_id,
                leader_addr,
                election_deadline,
                last_quorum_ack: now,
                last_leader_contact: now,
                peer_progress,
                ca_initialized,
            }),
            propose_lock: Mutex::new(()),
            revision_tx,
            stop: Arc::new(AtomicBool::new(false)),
            loop_thread: Mutex::new(None),
        });

        // For r=1 single-node mode, commit CA seed immediately so CA is ready before first request.
        if is_single {
            engine.ensure_ca_seed_committed()?;
        }

        Ok(engine)
    }

    /// Start the background election / heartbeat driver thread (no-op for `r=1`).
    pub fn start_background(self: &Arc<Self>) -> Result<()> {
        if self.config.peers.is_empty() {
            return Ok(());
        }
        let engine = self.clone();
        let handle = thread::Builder::new()
            .name(format!("gamja-ctrl-raft-{}", self.config.node_id))
            .spawn(move || engine.background_loop())?;
        let mut slot = self.loop_thread.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(handle);
        Ok(())
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self
            .loop_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
    }

    pub fn config(&self) -> &ControllerConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<ControllerStore> {
        &self.store
    }

    pub(crate) fn tls(&self) -> &ControllerTlsMaterial {
        &self.tls
    }

    pub fn subscribe_revision(&self) -> watch::Receiver<u64> {
        self.revision_tx.subscribe()
    }

    pub fn role(&self) -> ConsensusRole {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).role
    }

    pub fn is_leader(&self) -> bool {
        self.role() == ConsensusRole::Leader
    }

    /// Whether this controller is currently part of an active healthy quorum (for `/readyz`).
    pub fn has_active_quorum(&self) -> bool {
        if self.config.peers.is_empty() {
            return true;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let lease_window = Duration::from_millis(self.config.election_timeout_max_ms);
        match st.role {
            ConsensusRole::Leader => st.last_quorum_ack.elapsed() <= lease_window,
            ConsensusRole::Follower => {
                st.leader_id.is_some() && st.last_leader_contact.elapsed() <= lease_window
            }
            ConsensusRole::Candidate => false,
        }
    }

    pub fn leader_redirect(&self, message: &str) -> LeaderRedirect {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        LeaderRedirect {
            leader_id: st.leader_id,
            leader_addr: st.leader_addr.clone(),
            term: AuthorityTerm(st.current_term),
            message: message.to_owned(),
        }
    }

    /// Return current status of all controller replicas (self + peers) for `ClusterSnapshot`.
    pub fn controller_statuses(&self) -> Vec<ControllerPeerStatus> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (self_order, _) = self.store.last_log_cursor();
        let mut out = Vec::with_capacity(1 + self.config.peers.len());
        out.push(ControllerPeerStatus {
            replica_id: self.config.replica_id,
            node_id: self.config.node_id.clone(),
            addr: self.config.advertise_addr.clone(),
            is_leader: st.role == ConsensusRole::Leader,
            reachable: true,
            durable_order: self_order,
        });
        for peer in &self.config.peers {
            let progress = st.peer_progress.get(&peer.replica_id);
            out.push(ControllerPeerStatus {
                replica_id: peer.replica_id,
                node_id: peer.node_id.clone(),
                addr: peer.addr.clone(),
                is_leader: st.leader_id == Some(peer.replica_id),
                reachable: progress.is_some_and(|p| p.reachable),
                durable_order: progress.map_or(0, |p| p.durable_order),
            });
        }
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    /// Ensure this node is currently Leader (and CA is bootstrapped); else return `ProposeError::NotLeader`.
    pub fn require_leader(&self) -> std::result::Result<AuthorityTerm, ProposeError> {
        let (role, term, redirect, needs_ca) = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let redirect = LeaderRedirect {
                leader_id: st.leader_id,
                leader_addr: st.leader_addr.clone(),
                term: AuthorityTerm(st.current_term),
                message: if st.leader_addr.is_some() {
                    "redirecting to active controller leader".into()
                } else {
                    "controller quorum unavailable: no active leader".into()
                },
            };
            (st.role, st.current_term, redirect, !st.ca_initialized)
        };
        if role != ConsensusRole::Leader {
            return Err(ProposeError::NotLeader(redirect));
        }
        if !self.config.peers.is_empty() {
            let expired = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.last_quorum_ack.elapsed()
                    > Duration::from_millis(self.config.election_timeout_min_ms)
            };
            if expired {
                self.step_down_quorum_lost();
                return Err(ProposeError::NoQuorum(
                    "controller leader lost quorum lease".into(),
                ));
            }
        }
        if needs_ca {
            let _ = self.ensure_ca_seed_committed();
        }
        Ok(AuthorityTerm(term))
    }

    /// Propose a deterministic `ControllerCommand` through quorum replication (`>= q` durable fsyncs)
    /// before committing locally to `kv::Database` and returning its `ApplyOutcome`.
    pub fn propose(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        let _guard = self.propose_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.propose_locked(command)
    }

    fn propose_locked(
        &self,
        command: ControllerCommand,
    ) -> std::result::Result<ApplyOutcome, ProposeError> {
        let term = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.role != ConsensusRole::Leader {
                return Err(ProposeError::NotLeader(LeaderRedirect {
                    leader_id: st.leader_id,
                    leader_addr: st.leader_addr.clone(),
                    term: AuthorityTerm(st.current_term),
                    message: if st.leader_addr.is_some() {
                        "not leader; follow leader_addr".into()
                    } else {
                        "controller quorum unavailable".into()
                    },
                }));
            }
            AuthorityTerm(st.current_term)
        };

        let batch = self.store.stage_leader_batch(term, &command)?;
        let target_order = batch.last_order();

        if !self.config.peers.is_empty() {
            match self.replicate_batch_to_quorum(&batch) {
                Ok(()) => {}
                Err(err) => {
                    let _ = self.store.rollback_uncommitted_from(target_order);
                    return Err(err);
                }
            }
        }

        // Quorum (>= q replicas) has durably fsynced `batch` -> commit & apply locally!
        let outcomes = self.store.apply_committed_up_to(target_order)?;
        let meta = self.store.raft_meta();
        let _ = self.revision_tx.send(meta.revision);
        if matches!(command, ControllerCommand::InitCa { .. })
            && self.store.get_ca_root()?.is_some()
        {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ca_initialized = true;
        }

        // Push commit index to followers promptly (best-effort async fire-and-forget).
        if !self.config.peers.is_empty() {
            self.fire_commit_heartbeat(term, meta.committed_order);
        }

        let outcome = outcomes
            .into_iter()
            .find(|(ord, _)| *ord == target_order)
            .map(|(_, o)| o)
            .unwrap_or(ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            });
        Ok(outcome)
    }

    fn ensure_ca_seed_committed(&self) -> Result<()> {
        if self.store.get_ca_root()?.is_some() {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .ca_initialized = true;
            return Ok(());
        }
        let seed_path = self.config.ca_seed_path();
        if !seed_path.is_file() {
            return Ok(());
        }
        let raw = std::fs::read(&seed_path)?;
        let root: CaRootRecord = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid ca-seed.json"))?;
        match self.propose(ControllerCommand::InitCa { root }) {
            Ok(_) => Ok(()),
            Err(ProposeError::Other(e)) => Err(e),
            Err(_) => Ok(()),
        }
    }

    fn replicate_batch_to_quorum(
        &self,
        batch: &ReplicatedBatch,
    ) -> std::result::Result<(), ProposeError> {
        let quorum = self.config.quorum();
        let (tx, rx) = std::sync::mpsc::channel();
        let peers = self.config.peers.clone();
        let total_peers = peers.len();

        for peer in peers {
            let tx = tx.clone();
            let store = self.store.clone();
            let tls = self.tls.clone();
            let batch = batch.clone();
            let _ = thread::spawn(move || {
                let res = replicate_to_single_peer(&peer, &tls, &store, &batch);
                let _ = tx.send((peer.replica_id, res));
            });
        }
        drop(tx);

        let mut acks = 1usize; // self already fsynced locally
        let mut received = 0usize;
        let deadline = Instant::now() + Duration::from_millis(1_200);

        while received < total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer_id, PeerReplicateResult::Accepted { durable_order })) => {
                    received += 1;
                    acks += 1;
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.peer_progress.insert(
                        peer_id,
                        PeerProgress {
                            reachable: true,
                            durable_order,
                        },
                    );
                    if acks >= quorum {
                        st.last_quorum_ack = Instant::now();
                        return Ok(());
                    }
                }
                Ok((peer_id, PeerReplicateResult::StaleTerm { current_term })) => {
                    let _ = peer_id;
                    self.step_down_to_term(current_term.0, None, None);
                    return Err(ProposeError::NotLeader(
                        self.leader_redirect("stepped down on higher controller term"),
                    ));
                }
                Ok((peer_id, PeerReplicateResult::Unavailable)) => {
                    received += 1;
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(p) = st.peer_progress.get_mut(&peer_id) {
                        p.reachable = false;
                    }
                }
                Err(_) => break,
            }
        }

        if acks >= quorum {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last_quorum_ack = Instant::now();
            Ok(())
        } else {
            Err(ProposeError::NoQuorum(format!(
                "controller quorum unavailable ({acks}/{quorum} replicas acknowledged)"
            )))
        }
    }

    // -----------------------------------------------------------------------
    // Consensus RPC Handlers (invoked by `/v1/ctrl/consensus/{vote,heartbeat}`)
    // -----------------------------------------------------------------------

    pub fn handle_vote(&self, req: VoteRequest) -> Result<VoteReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("vote request group mismatch"));
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut meta = self.store.raft_meta();

        if req.term.0 < meta.current_term {
            return Ok(VoteReply {
                term: AuthorityTerm(meta.current_term),
                granted: false,
            });
        }
        if req.term.0 > meta.current_term {
            meta = self.store.persist_term_and_vote(req.term.0, None)?;
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Follower;
            st.leader_id = None;
            st.leader_addr = None;
        }

        let (my_last_order, my_last_term) = self.store.last_log_cursor();
        let log_up_to_date = (req.last_term, req.last_order) >= (my_last_term, my_last_order);
        let can_vote = meta.voted_for.is_none() || meta.voted_for == Some(req.candidate);

        if can_vote && log_up_to_date {
            meta = self
                .store
                .persist_term_and_vote(meta.current_term, Some(req.candidate))?;
            st.current_term = meta.current_term;
            st.election_deadline = Instant::now() + random_election_timeout(&self.config);
            return Ok(VoteReply {
                term: AuthorityTerm(meta.current_term),
                granted: true,
            });
        }

        Ok(VoteReply {
            term: AuthorityTerm(meta.current_term),
            granted: false,
        })
    }

    pub fn handle_heartbeat(&self, req: ConsensusHeartbeat) -> Result<ConsensusHeartbeatReply> {
        req.validate()?;
        if req.group != self.config.group_id {
            return Err(Error::InvalidArgument("heartbeat group mismatch"));
        }

        let current_term = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut meta = self.store.raft_meta();
            if req.term.0 < meta.current_term {
                let (durable_order, _) = self.store.last_log_cursor();
                return Ok(ConsensusHeartbeatReply {
                    term: AuthorityTerm(meta.current_term),
                    durable_order,
                });
            }
            if req.term.0 > meta.current_term {
                meta = self.store.persist_term_and_vote(req.term.0, None)?;
            }
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Follower;
            st.leader_id = Some(req.leader);
            st.leader_addr = Some(req.leader_addr);
            let now = Instant::now();
            st.last_leader_contact = now;
            st.election_deadline = now + random_election_timeout(&self.config);
            meta.current_term
        };

        let (durable_order, _) = self.store.last_log_cursor();
        let target_commit = req.leader_commit.min(durable_order);
        if target_commit > self.store.raft_meta().applied_order {
            let _ = self.store.apply_committed_up_to(target_commit)?;
            let meta = self.store.raft_meta();
            let _ = self.revision_tx.send(meta.revision);
            if self.store.get_ca_root()?.is_some() {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .ca_initialized = true;
            }
        }

        Ok(ConsensusHeartbeatReply {
            term: AuthorityTerm(current_term),
            durable_order,
        })
    }

    // -----------------------------------------------------------------------
    // Background Election & Heartbeat State Machine
    // -----------------------------------------------------------------------

    fn background_loop(self: Arc<Self>) {
        let tick = Duration::from_millis(25);
        let heartbeat_period = Duration::from_millis(self.config.heartbeat_interval_ms);
        let mut last_hb_sent = Instant::now() - heartbeat_period;

        while !self.stop.load(Ordering::Relaxed) {
            let (role, election_due, term) = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                (
                    st.role,
                    Instant::now() >= st.election_deadline,
                    st.current_term,
                )
            };

            match role {
                ConsensusRole::Leader => {
                    if last_hb_sent.elapsed() >= heartbeat_period {
                        last_hb_sent = Instant::now();
                        self.send_leader_heartbeats(AuthorityTerm(term));
                    }
                    // Step down if majority hasn't confirmed within election_timeout_min.
                    let lease_expired = {
                        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.role == ConsensusRole::Leader
                            && st.last_quorum_ack.elapsed()
                                > Duration::from_millis(self.config.election_timeout_min_ms)
                    };
                    if lease_expired {
                        self.step_down_quorum_lost();
                    }
                }
                ConsensusRole::Follower | ConsensusRole::Candidate => {
                    if election_due {
                        self.run_election();
                        last_hb_sent = Instant::now() - heartbeat_period;
                    }
                }
            }

            thread::sleep(tick);
        }
    }

    fn run_election(&self) {
        let (vote_req, new_term) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_term = st.current_term.saturating_add(1);
            let Ok(meta) = self
                .store
                .persist_term_and_vote(next_term, Some(self.config.replica_id))
            else {
                st.election_deadline = Instant::now() + random_election_timeout(&self.config);
                return;
            };
            st.current_term = meta.current_term;
            st.role = ConsensusRole::Candidate;
            st.leader_id = None;
            st.leader_addr = None;
            st.election_deadline = Instant::now() + random_election_timeout(&self.config);
            let (last_order, last_term) = self.store.last_log_cursor();
            (
                VoteRequest {
                    group: self.config.group_id,
                    term: AuthorityTerm(next_term),
                    candidate: self.config.replica_id,
                    last_order,
                    last_term,
                },
                next_term,
            )
        };

        let quorum = self.config.quorum();
        let peers = self.config.peers.clone();
        let total_peers = peers.len();
        let (tx, rx) = std::sync::mpsc::channel();

        for peer in peers {
            let tx = tx.clone();
            let tls = self.tls.clone();
            let req = vote_req;
            let _ = thread::spawn(move || {
                let reply = ControllerClient::request_vote_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &req,
                    Duration::from_millis(350),
                );
                let _ = tx.send((peer.replica_id, reply));
            });
        }
        drop(tx);

        let mut votes = 1usize; // self vote
        let mut received = 0usize;
        let mut any_responded = false;
        let deadline = Instant::now() + Duration::from_millis(450);

        while received < total_peers && !self.stop.load(Ordering::Relaxed) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((_, Ok(reply))) => {
                    received += 1;
                    any_responded = true;
                    if reply.term.0 > new_term {
                        self.step_down_to_term(reply.term.0, None, None);
                        return;
                    }
                    if reply.granted {
                        votes += 1;
                        if votes >= quorum {
                            self.promote_to_leader(new_term);
                            return;
                        }
                    }
                }
                Ok((_, Err(_))) => {
                    received += 1;
                }
                Err(_) => break,
            }
        }

        // Split vote or unreachable peers: pick quick retry backoff if another peer is alive.
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.role == ConsensusRole::Candidate && st.current_term == new_term {
            let retry = if any_responded {
                random_duration_ms(150, 450)
            } else {
                random_election_timeout(&self.config)
            };
            st.election_deadline = Instant::now() + retry;
        }
    }

    fn promote_to_leader(&self, term: u64) {
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.role != ConsensusRole::Candidate || st.current_term != term {
                return;
            }
            let now = Instant::now();
            st.role = ConsensusRole::Leader;
            st.leader_id = Some(self.config.replica_id);
            st.leader_addr = Some(self.config.advertise_addr.clone());
            st.last_quorum_ack = now;
            st.last_leader_contact = now;
        }
        // Immediately announce leadership and commit a Noop barrier + CA seed if needed.
        self.send_leader_heartbeats(AuthorityTerm(term));
        let _ = self.propose(ControllerCommand::Noop);
        let _ = self.ensure_ca_seed_committed();
    }

    fn send_leader_heartbeats(&self, term: AuthorityTerm) {
        let meta = self.store.raft_meta();
        let (my_last_order, _) = self.store.last_log_cursor();
        let hb = ConsensusHeartbeat {
            group: self.config.group_id,
            term,
            leader: self.config.replica_id,
            leader_commit: meta.committed_order,
            leader_addr: self.config.advertise_addr.clone(),
        };
        let peers = self.config.peers.clone();
        let total_peers = peers.len();
        let quorum = self.config.quorum();
        let (tx, rx) = std::sync::mpsc::channel();

        for peer in peers {
            let tx = tx.clone();
            let tls = self.tls.clone();
            let hb = hb.clone();
            let _ = thread::spawn(move || {
                let res = ControllerClient::consensus_heartbeat_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &hb,
                    Duration::from_millis(300),
                );
                let _ = tx.send((peer, res));
            });
        }
        drop(tx);

        let mut acks = 1usize;
        let mut lagging_peers = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(350);

        for _ in 0..total_peers {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok((peer, Ok(reply))) => {
                    if reply.term.0 > term.0 {
                        self.step_down_to_term(reply.term.0, None, None);
                        return;
                    }
                    acks += 1;
                    {
                        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.peer_progress.insert(
                            peer.replica_id,
                            PeerProgress {
                                reachable: true,
                                durable_order: reply.durable_order,
                            },
                        );
                    }
                    if reply.durable_order < my_last_order {
                        lagging_peers.push((peer, reply.durable_order));
                    }
                }
                Ok((peer, Err(_))) => {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(p) = st.peer_progress.get_mut(&peer.replica_id) {
                        p.reachable = false;
                    }
                }
                Err(_) => break,
            }
        }

        if acks >= quorum {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.role == ConsensusRole::Leader && st.current_term == term.0 {
                st.last_quorum_ack = Instant::now();
            }
        }

        // Catch up any lagging follower in background without blocking heartbeat ticks.
        let leader_id = self.config.replica_id;
        let leader_commit = meta.committed_order;
        for (peer, durable_order) in lagging_peers {
            let store = self.store.clone();
            let tls = self.tls.clone();
            let _ = thread::spawn(move || {
                catch_up_peer(
                    &peer,
                    &tls,
                    &store,
                    durable_order,
                    term,
                    leader_id,
                    leader_commit,
                );
            });
        }
    }

    fn fire_commit_heartbeat(&self, term: AuthorityTerm, leader_commit: u64) {
        let hb = ConsensusHeartbeat {
            group: self.config.group_id,
            term,
            leader: self.config.replica_id,
            leader_commit,
            leader_addr: self.config.advertise_addr.clone(),
        };
        for peer in self.config.peers.clone() {
            let tls = self.tls.clone();
            let hb = hb.clone();
            let _ = thread::spawn(move || {
                let _ = ControllerClient::consensus_heartbeat_once(
                    &peer.addr,
                    &tls.ca_pem,
                    &tls.cert_pem,
                    &tls.key_pem,
                    &hb,
                    Duration::from_millis(250),
                );
            });
        }
    }

    fn step_down_to_term(
        &self,
        higher_term: u64,
        leader_id: Option<ReplicaId>,
        leader_addr: Option<String>,
    ) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if higher_term > st.current_term {
            let _ = self.store.persist_term_and_vote(higher_term, None);
            st.current_term = higher_term;
        }
        st.role = ConsensusRole::Follower;
        st.leader_id = leader_id;
        st.leader_addr = leader_addr;
        st.election_deadline = Instant::now() + random_election_timeout(&self.config);
    }

    fn step_down_quorum_lost(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.role = ConsensusRole::Follower;
        st.leader_id = None;
        st.leader_addr = None;
        st.election_deadline = Instant::now() + random_election_timeout(&self.config);
    }
}

impl Drop for ConsensusEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Mount `ConsensusEngine` directly onto `:7443`'s `/v1/repl/quorum/*` routes (`PeerRole::Controller` only).
impl QuorumReplica for ConsensusEngine {
    fn replica_id(&self) -> ReplicaId {
        self.config.replica_id
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let reply = self.store.handle_replicate_batch(batch)?;
        if let ReplicateReply::Accepted { term, .. } = reply {
            let now = Instant::now();
            let leader_addr = self
                .config
                .peers
                .iter()
                .find(|p| p.replica_id == batch.leader)
                .map(|p| p.addr.clone());
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if term.0 >= st.current_term {
                st.current_term = term.0;
                st.role = ConsensusRole::Follower;
                st.leader_id = Some(batch.leader);
                if leader_addr.is_some() {
                    st.leader_addr = leader_addr;
                }
                st.last_leader_contact = now;
                st.election_deadline = now + random_election_timeout(&self.config);
            }
            let meta = self.store.raft_meta();
            let _ = self.revision_tx.send(meta.revision);
            if self.store.get_ca_root()?.is_some() {
                st.ca_initialized = true;
            }
        }
        Ok(reply)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        if request.group != self.config.group_id {
            return Err(Error::InvalidArgument("ReadFence group mismatch"));
        }
        let meta = self.store.raft_meta();
        if request.term.0 < meta.current_term {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: AuthorityTerm(meta.current_term),
            });
        }
        let (durable_order, _) = self.store.last_log_cursor();
        Ok(ReadFenceReply::Confirmed {
            term: AuthorityTerm(meta.current_term),
            durable_order,
        })
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.store.handle_fetch_log(request)
    }
}

enum PeerReplicateResult {
    Accepted { durable_order: u64 },
    StaleTerm { current_term: AuthorityTerm },
    Unavailable,
}

fn build_peer_repl_client(
    peer: &ControllerPeerConfig,
    tls: &ControllerTlsMaterial,
    timeout: Duration,
) -> Result<ReplicationClient> {
    let addr = resolve_peer_socket(&peer.addr)?;
    let mut cfg = ClientConfig::mtls(addr);
    cfg.timeout = timeout;
    ReplicationClient::with_tls(
        peer.replica_id,
        cfg,
        &tls.ca_pem,
        &tls.cert_pem,
        &tls.key_pem,
    )
}

fn resolve_peer_socket(origin: &str) -> Result<SocketAddr> {
    let rest = origin
        .trim()
        .strip_prefix("https://")
        .unwrap_or(origin)
        .trim_end_matches('/');
    if let Ok(sock) = rest.parse::<SocketAddr>() {
        return Ok(sock);
    }
    rest.to_socket_addrs()
        .map_err(|_| Error::InvalidArgument("cannot resolve controller peer address"))?
        .next()
        .ok_or(Error::InvalidArgument("controller peer resolved to no IPs"))
}

fn replicate_to_single_peer(
    peer: &ControllerPeerConfig,
    tls: &ControllerTlsMaterial,
    store: &ControllerStore,
    batch: &ReplicatedBatch,
) -> PeerReplicateResult {
    let Ok(client) = build_peer_repl_client(peer, tls, Duration::from_millis(600)) else {
        return PeerReplicateResult::Unavailable;
    };
    match client.replicate_batch(batch) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            PeerReplicateResult::Accepted { durable_order }
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            PeerReplicateResult::StaleTerm { current_term }
        }
        Ok(ReplicateReply::LogGap {
            last_durable_order, ..
        }) => {
            // Replay missing batches from local 4 MiB catch-up log up to `batch.last_order()`.
            let mut cursor = last_durable_order;
            let target = batch.last_order();
            let mut last_ack = cursor;
            while cursor < target {
                let (_, missing, _) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
                if missing.is_empty() {
                    return PeerReplicateResult::Unavailable;
                }
                for mut item in missing {
                    let ord = item.last_order();
                    // Re-envelope historical entries under the active leader's current term while
                    // preserving each entry's original creation term (`entry.epoch`) and `prev_term`.
                    item.term = batch.term;
                    item.leader = batch.leader;
                    item.leader_commit = batch.leader_commit;
                    match client.replicate_batch(&item) {
                        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                            last_ack = durable_order;
                            cursor = ord;
                        }
                        Ok(ReplicateReply::StaleTerm { current_term }) => {
                            return PeerReplicateResult::StaleTerm { current_term };
                        }
                        _ => return PeerReplicateResult::Unavailable,
                    }
                    if cursor >= target {
                        break;
                    }
                }
            }
            PeerReplicateResult::Accepted {
                durable_order: last_ack,
            }
        }
        Err(_) => PeerReplicateResult::Unavailable,
    }
}

fn catch_up_peer(
    peer: &ControllerPeerConfig,
    tls: &ControllerTlsMaterial,
    store: &ControllerStore,
    from_order: u64,
    leader_term: AuthorityTerm,
    leader_id: ReplicaId,
    leader_commit: u64,
) {
    let Ok(client) = build_peer_repl_client(peer, tls, Duration::from_millis(600)) else {
        return;
    };
    let mut cursor = from_order;
    for _ in 0..8 {
        let (_, missing, has_more) = store.fetch_batches_after(cursor, 32, 2 * 1024 * 1024);
        if missing.is_empty() {
            break;
        }
        for mut item in missing {
            let ord = item.last_order();
            item.term = leader_term;
            item.leader = leader_id;
            item.leader_commit = leader_commit;
            match client.replicate_batch(&item) {
                Ok(ReplicateReply::Accepted { .. }) => cursor = ord,
                _ => return,
            }
        }
        if !has_more {
            break;
        }
    }
}

fn random_election_timeout(config: &ControllerConfig) -> Duration {
    random_duration_ms(
        config.election_timeout_min_ms,
        config.election_timeout_max_ms,
    )
}

fn random_duration_ms(min_ms: u64, max_ms: u64) -> Duration {
    if max_ms <= min_ms {
        return Duration::from_millis(min_ms);
    }
    let mut bytes = [0u8; 8];
    let _ = getrandom::fill(&mut bytes);
    let span = max_ms - min_ms;
    let offset = u64::from_le_bytes(bytes) % span;
    Duration::from_millis(min_ms + offset)
}
