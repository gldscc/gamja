//! Dual-mode controller consensus engine (`r=1/q=1` immediate leader, `r=3/5/7` Raft-lite
//! leader election + parallel quorum log replication over mTLS `:7443`).

mod election;
mod peers;
mod propose;
mod rpc;
#[cfg(test)]
mod tests;
mod types;

pub(crate) use types::ControllerTlsMaterial;
pub use types::{ConsensusRole, ProposeError};

use crate::{
    autopilot_ctrl::EventRing,
    config::{ControllerConfig, ControllerPeerConfig},
    hooks_ctrl::ControllerHooks,
    liveness::LivenessLeaseTable,
    store::ControllerStore,
};
use contracts::{
    controller::{ControllerPeerStatus, LeaderRedirect},
    replication::{AuthorityTerm, ReplicaId},
};
use model::Result;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use transport::{ShutdownSignal, SupervisedWorker, pki::unix_now_ms};
use types::{ConsensusState, PeerProgress, ProposeQueue, random_election_timeout};
use zeroize::Zeroizing;

/// Thread-safe Raft-lite consensus & quorum replication coordinator for `gamja-controller`.
pub struct ConsensusEngine {
    pub(in crate::consensus) config: ControllerConfig,
    pub(in crate::consensus) advertise_addr: Arc<str>,
    pub(in crate::consensus) peers: Arc<[Arc<ControllerPeerConfig>]>,
    pub(in crate::consensus) store: Arc<ControllerStore>,
    pub(in crate::consensus) tls: Arc<ControllerTlsMaterial>,
    pub(in crate::consensus) state: Mutex<ConsensusState>,
    pub(in crate::consensus) propose_lock: Mutex<()>,
    pub(in crate::consensus) propose_queue: Mutex<ProposeQueue>,
    pub(in crate::consensus) liveness: Arc<LivenessLeaseTable>,
    pub(in crate::consensus) events: Arc<EventRing>,
    pub(in crate::consensus) hooks: Arc<ControllerHooks>,
    pub(in crate::consensus) revision_tx: watch::Sender<u64>,
    pub(in crate::consensus) shutdown_signal: ShutdownSignal,
    pub(in crate::consensus) worker: Mutex<Option<SupervisedWorker>>,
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
        let advertise_addr: Arc<str> = Arc::from(config.advertise_addr.as_str());
        let peers: Arc<[Arc<ControllerPeerConfig>]> =
            config.peers.iter().cloned().map(Arc::new).collect();
        let (leader_id, leader_addr) = if is_single {
            (Some(config.replica_id), Some(Arc::clone(&advertise_addr)))
        } else {
            (None, None)
        };
        let ca_initialized = store.get_ca_root()?.is_some();
        let (revision_tx, _) = watch::channel(meta.revision);
        let election_deadline = now + random_election_timeout(&config);
        let leader_grace_ms = config.heartbeat_interval_ms.saturating_mul(2);
        let liveness = Arc::new(LivenessLeaseTable::new(leader_grace_ms));
        if is_single {
            liveness.on_become_leader(unix_now_ms());
        }
        let events = Arc::new(EventRing::new());
        let hooks = Arc::new(ControllerHooks::new()?);
        hooks.sync_from_store(&store)?;

        let engine = Arc::new(Self {
            config,
            advertise_addr,
            peers,
            store,
            tls: Arc::new(ControllerTlsMaterial {
                ca_pem,
                cert_pem,
                key_pem,
            }),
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
            propose_queue: Mutex::new(ProposeQueue::default()),
            liveness,
            events,
            hooks,
            revision_tx,
            shutdown_signal: ShutdownSignal::new(),
            worker: Mutex::new(None),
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
        let mut slot = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Ok(());
        }
        let engine = self.clone();
        let worker = SupervisedWorker::spawn_with_signal(
            format!("gamja-ctrl-raft-{}", self.config.node_id),
            self.shutdown_signal.clone(),
            move |signal| {
                engine.background_loop(&signal);
                Ok(())
            },
        )?;
        *slot = Some(worker);
        Ok(())
    }

    pub fn shutdown(&self) {
        self.shutdown_signal.notify_shutdown();
        if let Some(worker) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = worker.shutdown();
        }
    }

    pub fn config(&self) -> &ControllerConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<ControllerStore> {
        &self.store
    }

    pub fn liveness(&self) -> &Arc<LivenessLeaseTable> {
        &self.liveness
    }

    pub fn events(&self) -> &Arc<EventRing> {
        &self.events
    }

    pub fn hooks(&self) -> &Arc<ControllerHooks> {
        &self.hooks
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
            leader_addr: st.leader_addr.as_deref().map(str::to_owned),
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

    fn demote_locked(
        &self,
        mut st: MutexGuard<'_, ConsensusState>,
        leader_id: Option<ReplicaId>,
        leader_addr: Option<Arc<str>>,
    ) {
        st.role = ConsensusRole::Follower;
        st.leader_id = leader_id;
        st.leader_addr = leader_addr;
        st.election_deadline = Instant::now() + random_election_timeout(&self.config);
        drop(st);
        self.liveness.on_step_down();
    }

    pub(super) fn step_down_to_term(
        &self,
        higher_term: u64,
        leader_id: Option<ReplicaId>,
        leader_addr: Option<Arc<str>>,
    ) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if higher_term > st.current_term {
            if let Err(err) = self.store.persist_term_and_vote(higher_term, None) {
                self.demote_locked(st, None, None);
                return Err(err);
            }
            st.current_term = higher_term;
        }
        self.demote_locked(st, leader_id, leader_addr);
        Ok(())
    }

    pub(super) fn step_down_quorum_lost(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.demote_locked(st, None, None);
    }
}

impl Drop for ConsensusEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}
