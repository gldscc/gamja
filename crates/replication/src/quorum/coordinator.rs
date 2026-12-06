//! Primary [`QuorumCoordinator`] construction, accessors, and worker lifecycle.

use super::{
    QuorumConfig, QuorumPeer,
    state::{
        LifecycleState, PeerQueue, PeerTrack, QuorumIdentity, QuorumLifecycle, QuorumProgress,
        QuorumStorage, SharedState,
    },
    worker::peer_worker_loop,
};
use crate::{ReplState, ReplicatedLog};
use contracts::replication::{
    AuthorityTerm, MAX_REPLICAS_PER_GROUP, PeerStatus, ReplicaGroupId, ReplicaId, quorum_size,
};
use model::{Error, OrderedMutex, Result};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence + Condvar coordination.
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

/// Tier 1 Quorum coordinator attached to a Primary approval runtime (`pool::approval::Runtime`).
pub struct QuorumCoordinator {
    pub(super) shared: Arc<SharedState>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for quorum worker handles.
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl QuorumCoordinator {
    /// Start a Tier 1 Primary coordinator and spawn `peers.len()` persistent peer-sender threads.
    ///
    /// The leader's whole held log is committed on construction (it owns `config.term` and its
    /// log is at least as up-to-date as a quorum's), archived, and projected before the first
    /// new batch can be admitted.
    pub fn new(
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
        state: Arc<ReplState>,
        log: Arc<ReplicatedLog>,
    ) -> Result<Arc<Self>> {
        let initial = log.last_log()?;
        let (initial_order, initial_term) = (initial.order, initial.term);
        validate_coordinator_config(&config, &peers, initial_order, initial_term)?;
        if log.group() != config.group {
            return Err(Error::InvalidArgument(
                "replicated log group does not match QuorumCoordinator".into(),
            ));
        }

        // Persist and check monotonic authority term fail-closed BEFORE accepting leadership.
        let meta = state.ensure_meta(config.group, config.replica, config.term)?;
        if meta.current_term > config.term {
            return Err(Error::Conflict(
                format!(
                    "configured primary term {} precedes durable term {}",
                    config.term, meta.current_term
                )
                .into(),
            ));
        }

        log.commit_through(initial_order)?;

        let quorum = quorum_size(1 + peers.len());
        let peer_tracks: Vec<Arc<PeerTrack>> = peers
            .iter()
            .map(|peer| {
                Arc::new(PeerTrack {
                    replica: peer.replica,
                    node: peer.node.clone(),
                    reachable: AtomicBool::new(true),
                    durable_order: AtomicU64::new(0),
                    queue: PeerQueue::new(),
                })
            })
            .collect();

        let shared = Arc::new(SharedState {
            identity: QuorumIdentity {
                group: config.group,
                replica: config.replica,
                term: config.term,
                quorum,
                rpc_timeout: config.rpc_timeout,
            },
            storage: QuorumStorage { state, log },
            progress: QuorumProgress {
                current_term: AtomicU64::new(meta.current_term.get()),
                committed_order: AtomicU64::new(meta.committed_order.max(initial_order)),
                stepped_down: AtomicBool::new(false),
                fenced: AtomicBool::new(false),
            },
            lifecycle: QuorumLifecycle {
                state: OrderedMutex::new(LifecycleState {
                    draining: false,
                    in_flight: 0,
                }),
                changed: Condvar::new(),
                last_cursor: OrderedMutex::new((initial_order, initial_term)),
            },
            peers: peer_tracks,
        });

        let handles = spawn_peer_workers(&shared, peers)?;

        Ok(Arc::new(Self {
            shared,
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for quorum worker handles.
            workers: Mutex::new(handles),
        }))
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.shared.identity.group
    }

    #[cfg(test)]
    pub(super) fn shared_for_test(&self) -> &Arc<SharedState> {
        &self.shared
    }

    pub fn replica(&self) -> ReplicaId {
        self.shared.identity.replica
    }

    pub fn term(&self) -> AuthorityTerm {
        self.shared.identity.term
    }

    pub fn current_term(&self) -> AuthorityTerm {
        AuthorityTerm(self.shared.progress.current_term.load(Ordering::Acquire))
    }

    pub fn committed_order(&self) -> u64 {
        self.shared.progress.committed_order.load(Ordering::Acquire)
    }

    pub fn quorum_size(&self) -> usize {
        self.shared.identity.quorum
    }

    pub fn is_stepped_down(&self) -> bool {
        self.shared.is_deposed()
    }

    /// Whether this coordinator was deposed specifically by observing a strictly higher term
    /// (as opposed to a same-term `planned_step_down`).
    pub fn is_deposed_by_higher_term(&self) -> bool {
        self.current_term() > self.shared.identity.term
    }

    pub fn replicated_log(&self) -> &Arc<ReplicatedLog> {
        &self.shared.storage.log
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.shared.storage.state
    }

    /// Return current reachability and durable progress for all configured peers.
    pub fn peer_statuses(&self) -> Vec<PeerStatus> {
        self.shared
            .peers
            .iter()
            .map(|p| PeerStatus {
                replica: p.replica,
                node: p.node.clone(),
                reachable: p.reachable.load(Ordering::Acquire),
                durable_order: p.durable_order.load(Ordering::Acquire),
            })
            .collect()
    }

    /// Signal all peer queues to close without blocking on thread join (for non-blocking demotion).
    pub fn close_queues(&self) {
        for peer in &self.shared.peers {
            peer.queue.close();
        }
    }

    /// Cleanly signal and join all `r - 1` persistent peer-sender threads (idempotent).
    ///
    /// A still-authoritative primary first hands its commit index to reachable peers (bounded by
    /// `rpc_timeout`), so entries it committed become visible on followers before it goes away.
    pub fn shutdown(&self) {
        if !self.shared.is_deposed() {
            self.flush_peers(Instant::now() + self.shared.identity.rpc_timeout);
        }
        self.close_queues();
        let handles = match self.workers.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(_) => {
                self.shared.fence_poisoned();
                return;
            }
        };
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for QuorumCoordinator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn validate_coordinator_config(
    config: &QuorumConfig,
    peers: &[QuorumPeer],
    initial_order: u64,
    initial_term: AuthorityTerm,
) -> Result<()> {
    config.validate()?;
    let total_replicas = 1 + peers.len();
    if total_replicas > MAX_REPLICAS_PER_GROUP {
        return Err(Error::InvalidArgument(
            "Tier 1 quorum group exceeds MAX_REPLICAS_PER_GROUP".into(),
        ));
    }
    if (initial_order == 0) != (initial_term == AuthorityTerm::ZERO) || initial_term > config.term {
        return Err(Error::InvalidArgument(
            "invalid initial approval cursor for QuorumCoordinator".into(),
        ));
    }

    let mut seen = BTreeSet::new();
    seen.insert(config.replica);
    for peer in peers {
        peer.replica.validate()?;
        if !seen.insert(peer.replica) {
            return Err(Error::InvalidArgument(
                "duplicate or local replica ID in Tier 1 peer list".into(),
            ));
        }
        if peer.client.replica_id() != peer.replica {
            return Err(Error::InvalidArgument(
                "QuorumPeer client replica_id disagrees with configured replica".into(),
            ));
        }
    }
    Ok(())
}

fn spawn_peer_workers(
    shared: &Arc<SharedState>,
    peers: Vec<QuorumPeer>,
) -> Result<Vec<JoinHandle<()>>> {
    let mut handles = Vec::with_capacity(peers.len());
    for (idx, peer) in peers.into_iter().enumerate() {
        let shared_ref = shared.clone();
        let track = shared.peers[idx].clone();
        let client = peer.client;
        let handle = thread::Builder::new()
            .name(format!("pool-repl-peer-{idx}"))
            .spawn(move || peer_worker_loop(shared_ref, track, client))
            .map_err(Error::Io)?;
        handles.push(handle);
    }
    Ok(handles)
}
