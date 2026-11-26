//! Primary [`QuorumCoordinator`] lifecycle, batch replication, read fence, and planned step-down.

use super::{
    QuorumConfig, QuorumPeer,
    state::{
        BarrierState, BatchGuard, LifecycleState, PeerCommand, PeerQueue, PeerTrack, SharedState,
        VoteOutcome, VoteState,
    },
    worker::peer_worker_loop,
};
use crate::replication::{CatchupLog, ReplState};
use contracts::replication::{
    AuthorityTerm, MAX_REPLICAS_PER_GROUP, PeerStatus, ReadFenceRequest, ReplicaGroupId, ReplicaId,
    ReplicatedBatch, ReplicatedEntry, quorum_size,
};
use model::{Error, OrderedMutex, Result};
use std::{
    collections::BTreeSet,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Tier 1 Quorum coordinator attached to a Primary [`crate::approval::Runtime`].
pub struct QuorumCoordinator {
    shared: Arc<SharedState>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl QuorumCoordinator {
    /// Start a Tier 1 Primary coordinator and spawn `peers.len()` persistent peer-sender threads.
    pub fn new(
        config: QuorumConfig,
        peers: Vec<QuorumPeer>,
        state: Arc<ReplState>,
        catchup: Arc<CatchupLog>,
        initial_order: u64,
        initial_term: AuthorityTerm,
    ) -> Result<Arc<Self>> {
        config.validate()?;
        let total_replicas = 1 + peers.len();
        if total_replicas > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "Tier 1 quorum group exceeds MAX_REPLICAS_PER_GROUP",
            ));
        }
        if (initial_order == 0) != (initial_term == AuthorityTerm::ZERO)
            || initial_term > config.term
        {
            return Err(Error::InvalidArgument(
                "invalid initial approval cursor for QuorumCoordinator",
            ));
        }

        let mut seen = BTreeSet::new();
        seen.insert(config.replica);
        for peer in &peers {
            peer.replica.validate()?;
            if !seen.insert(peer.replica) {
                return Err(Error::InvalidArgument(
                    "duplicate or local replica ID in Tier 1 peer list",
                ));
            }
            if peer.client.replica_id() != peer.replica {
                return Err(Error::InvalidArgument(
                    "QuorumPeer client replica_id disagrees with configured replica",
                ));
            }
        }

        // Persist and check monotonic authority term fail-closed BEFORE accepting leadership.
        let meta = state.ensure_meta(config.group, config.replica, config.term)?;
        if meta.current_term > config.term {
            return Err(Error::Conflict(format!(
                "configured primary term {} precedes durable term {}",
                config.term, meta.current_term
            )));
        }

        let quorum = quorum_size(total_replicas);
        let mut peer_tracks = Vec::with_capacity(peers.len());
        for peer in &peers {
            peer_tracks.push(Arc::new(PeerTrack {
                replica: peer.replica,
                node: peer.node.clone(),
                reachable: AtomicBool::new(true),
                durable_order: AtomicU64::new(0),
                queue: PeerQueue::new(),
            }));
        }

        let shared = Arc::new(SharedState {
            group: config.group,
            replica: config.replica,
            term: config.term,
            quorum,
            rpc_timeout: config.rpc_timeout,
            state,
            catchup,
            current_term: AtomicU64::new(meta.current_term.get()),
            committed_order: AtomicU64::new(meta.committed_order.max(initial_order)),
            stepped_down: AtomicBool::new(false),
            fenced: AtomicBool::new(false),
            lifecycle: OrderedMutex::new(LifecycleState {
                draining: false,
                in_flight: 0,
            }),
            lifecycle_changed: Condvar::new(),
            last_cursor: OrderedMutex::new((initial_order, initial_term)),
            peers: peer_tracks,
        });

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

        Ok(Arc::new(Self {
            shared,
            workers: Mutex::new(handles),
        }))
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.shared.group
    }

    #[cfg(test)]
    pub(super) fn shared_for_test(&self) -> &Arc<SharedState> {
        &self.shared
    }

    pub fn replica(&self) -> ReplicaId {
        self.shared.replica
    }

    pub fn term(&self) -> AuthorityTerm {
        self.shared.term
    }

    pub fn current_term(&self) -> AuthorityTerm {
        AuthorityTerm(self.shared.current_term.load(Ordering::Acquire))
    }

    pub fn committed_order(&self) -> u64 {
        self.shared.committed_order.load(Ordering::Acquire)
    }

    pub fn quorum_size(&self) -> usize {
        self.shared.quorum
    }

    pub fn is_stepped_down(&self) -> bool {
        self.shared.is_deposed()
    }

    /// Whether this coordinator was deposed specifically by observing a strictly higher term
    /// (as opposed to a same-term `planned_step_down`).
    pub fn is_deposed_by_higher_term(&self) -> bool {
        self.current_term() > self.shared.term
    }

    pub fn catchup_log(&self) -> &Arc<CatchupLog> {
        &self.shared.catchup
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.shared.state
    }

    /// Notify this primary to step down after observing a strictly higher authority term.
    pub fn step_down(&self, higher_term: AuthorityTerm) {
        if higher_term > self.shared.term {
            self.shared.handle_stale_term(higher_term);
        } else {
            self.shared.stepped_down.store(true, Ordering::Release);
        }
    }

    /// Gracefully step down leadership from `expected_term`:
    /// 1. Stops admitting new batches (`begin_batch` / `read_fence` reject with `Conflict`).
    /// 2. Waits up to `timeout` for all already-admitted in-flight quorum batches to finish
    ///    and flushes queued peer replication work.
    /// 3. Persists the committed order cursor and fences local authority for `expected_term`.
    pub fn planned_step_down(
        &self,
        expected_term: AuthorityTerm,
        timeout: Duration,
    ) -> Result<(AuthorityTerm, u64)> {
        expected_term.validate()?;
        if expected_term != self.shared.term {
            return Err(Error::Conflict(format!(
                "planned step-down expected_term {expected_term} does not match active primary term {}",
                self.shared.term
            )));
        }
        let observed = self.current_term();
        if observed > self.shared.term {
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) was already deposed by higher term {observed}",
                self.shared.term
            )));
        }

        let deadline = Instant::now() + timeout;
        {
            let mut lifecycle = self.shared.lifecycle.lock().map_err(|_| {
                self.shared.fence_poisoned();
                Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
            })?;
            if self.shared.is_deposed() && lifecycle.in_flight == 0 {
                let current = self.current_term();
                if current > self.shared.term {
                    return Err(Error::Conflict(format!(
                        "Tier 1 primary (term {}) was already deposed by higher term {current}",
                        self.shared.term
                    )));
                }
                return Ok((self.shared.term, self.committed_order()));
            }
            lifecycle.draining = true;
            while lifecycle.in_flight > 0 {
                let now = Instant::now();
                if now >= deadline {
                    return Err(Error::ResourceExhausted(
                        "planned step-down timed out waiting for in-flight batches".into(),
                    ));
                }
                let (next, _) = self
                    .shared
                    .wait_lifecycle_timeout(lifecycle, deadline.saturating_duration_since(now))
                    .map_err(|_| {
                        self.shared.fence_poisoned();
                        Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
                    })?;
                lifecycle = next;
            }
        }

        // Best-effort flush of already-queued peer batches before fencing local workers.
        let committed_before_flush = self.committed_order();
        if committed_before_flush > 0 && !self.shared.peers.is_empty() {
            let lagging: Vec<&Arc<PeerTrack>> = self
                .shared
                .peers
                .iter()
                .filter(|p| {
                    p.reachable.load(Ordering::Acquire)
                        && p.durable_order.load(Ordering::Acquire) < committed_before_flush
                })
                .collect();
            if !lagging.is_empty() {
                let barrier = BarrierState::new(lagging.len());
                for peer in lagging {
                    if !peer.queue.try_push(PeerCommand::Barrier(barrier.clone())) {
                        barrier.arrive();
                    }
                }
                barrier.wait_until(deadline);
            }
        }

        let current = self.current_term();
        if current > self.shared.term {
            self.shared.stepped_down.store(true, Ordering::Release);
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) was deposed by higher term {current} during step-down",
                self.shared.term
            )));
        }

        let (last_order, last_term) = {
            let guard = self.shared.last_cursor.lock().map_err(|_| {
                self.shared.fence_poisoned();
                Error::OutcomeUnknown("quorum cursor lock poisoned".into())
            })?;
            *guard
        };
        let final_order = self.committed_order().max(last_order);
        if final_order > 0 && last_term > AuthorityTerm::ZERO {
            self.shared
                .state
                .record_committed(self.shared.term, final_order, last_term)?;
        }
        self.shared.stepped_down.store(true, Ordering::Release);
        Ok((self.shared.term, final_order))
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

    /// Pre-write authority check invoked BEFORE local disk durability in `Runtime::dispatch_batch`.
    /// Cleanly returns `Error::Conflict` if this Primary has stepped down or is draining.
    pub fn begin_batch(&self) -> Result<AuthorityTerm> {
        if self.shared.is_deposed() || self.shared.is_draining() {
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) stepped down; current term is {}",
                self.shared.term,
                self.current_term()
            )));
        }
        Ok(self.shared.term)
    }

    /// Pre-write authority check returning an RAII guard that keeps `planned_step_down`
    /// waiting until the admitted batch settles.
    pub(crate) fn begin_batch_guard(&self) -> Result<(AuthorityTerm, BatchGuard)> {
        let mut lifecycle = self.shared.lifecycle.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() || lifecycle.draining {
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) stepped down; current term is {}",
                self.shared.term,
                self.current_term()
            )));
        }
        lifecycle.in_flight += 1;
        Ok((
            self.shared.term,
            BatchGuard {
                shared: self.shared.clone(),
            },
        ))
    }

    /// Construct a contiguous [`ReplicatedBatch`] from locally durable primary entries and
    /// replicate it across the Tier 1 quorum.
    pub fn replicate_entries(&self, entries: Vec<ReplicatedEntry>) -> Result<()> {
        let (prev_order, prev_term) = {
            let guard = self
                .shared
                .last_cursor
                .lock()
                .map_err(|_| Error::OutcomeUnknown("quorum cursor lock poisoned".into()))?;
            *guard
        };
        let batch = ReplicatedBatch {
            group: self.shared.group,
            term: self.shared.term,
            leader: self.shared.replica,
            prev_order,
            prev_term,
            leader_commit: self.shared.committed_order.load(Ordering::Acquire),
            entries,
        };
        self.replicate_batch(batch)
    }

    /// Append `batch` to local [`CatchupLog`] and replicate in parallel to `r - 1` followers,
    /// returning `Ok(())` as soon as `1 + accepted >= q`.
    pub fn replicate_batch(&self, batch: ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        if batch.group != self.shared.group
            || batch.term != self.shared.term
            || batch.leader != self.shared.replica
        {
            return Err(Error::InvalidArgument(
                "ReplicatedBatch identity does not match QuorumCoordinator",
            ));
        }
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        let _in_flight = {
            let mut lifecycle = self.shared.lifecycle.lock().map_err(|_| {
                self.shared.fence_poisoned();
                Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
            })?;
            if self.shared.is_deposed() {
                return Err(Error::OutcomeUnknown(
                    "Tier 1 primary stepped down before quorum replication".into(),
                ));
            }
            lifecycle.in_flight += 1;
            BatchGuard {
                shared: self.shared.clone(),
            }
        };

        let last_order = batch.last_order();
        let batch_term = batch.term;

        // Append durably to local catch-up log before fanning out so `LogGap` backfill can serve it.
        self.shared.catchup.append(&batch)?;

        if self.shared.quorum <= 1 || self.shared.peers.is_empty() {
            self.advance_committed(last_order, batch_term);
            return Ok(());
        }

        let votes = VoteState::new(self.shared.peers.len());
        let shared_batch = Arc::new(batch);
        for peer in &self.shared.peers {
            let queued = peer.queue.try_push(PeerCommand::Replicate {
                batch: shared_batch.clone(),
                votes: votes.clone(),
            });
            if !queued {
                peer.reachable.store(false, Ordering::Release);
                votes.record_failure();
            }
        }

        match votes.wait(self.shared.quorum, self.shared.rpc_timeout) {
            VoteOutcome::QuorumReached => {
                self.advance_committed(last_order, batch_term);
                Ok(())
            }
            VoteOutcome::StaleTerm(higher) => {
                self.shared.handle_stale_term(higher);
                Err(Error::OutcomeUnknown(format!(
                    "Tier 1 primary (term {}) deposed by higher term {higher}",
                    self.shared.term
                )))
            }
            VoteOutcome::QuorumLost => Err(Error::OutcomeUnknown(format!(
                "Tier 1 quorum unreachable (need {} of {})",
                self.shared.quorum,
                1 + self.shared.peers.len()
            ))),
            VoteOutcome::TimedOut => Err(Error::OutcomeUnknown(
                "Tier 1 quorum replication timed out".into(),
            )),
            VoteOutcome::Poisoned => {
                self.shared.fence_poisoned();
                Err(Error::OutcomeUnknown(
                    "Tier 1 quorum vote lock poisoned".into(),
                ))
            }
        }
    }

    /// Execute a linearizable quorum read fence (no disk sync on peers).
    /// Returns `Ok(())` once `1 + confirmed >= q`; steps down and returns `Conflict` on `StaleTerm`.
    pub fn read_fence(&self, read_order: u64) -> Result<()> {
        self.begin_batch()?;
        if self.shared.quorum <= 1 || self.shared.peers.is_empty() {
            return Ok(());
        }
        let request = ReadFenceRequest {
            group: self.shared.group,
            term: self.shared.term,
            leader: self.shared.replica,
            read_order,
        };
        request.validate()?;
        let votes = VoteState::new(self.shared.peers.len());
        for peer in &self.shared.peers {
            let queued = peer.queue.try_push(PeerCommand::ReadFence {
                request,
                votes: votes.clone(),
            });
            if !queued {
                peer.reachable.store(false, Ordering::Release);
                votes.record_failure();
            }
        }

        match votes.wait(self.shared.quorum, self.shared.rpc_timeout) {
            VoteOutcome::QuorumReached => Ok(()),
            VoteOutcome::StaleTerm(higher) => {
                self.shared.handle_stale_term(higher);
                Err(Error::Conflict(format!(
                    "Tier 1 primary (term {}) deposed during read fence by term {higher}",
                    self.shared.term
                )))
            }
            VoteOutcome::QuorumLost => Err(Error::Conflict(format!(
                "Tier 1 read fence lost quorum (need {} of {})",
                self.shared.quorum,
                1 + self.shared.peers.len()
            ))),
            VoteOutcome::TimedOut => Err(Error::Conflict("Tier 1 read fence timed out".into())),
            VoteOutcome::Poisoned => {
                self.shared.fence_poisoned();
                Err(Error::OutcomeUnknown(
                    "Tier 1 read fence vote lock poisoned".into(),
                ))
            }
        }
    }

    /// Signal all peer queues to close without blocking on thread join (for non-blocking demotion).
    pub fn close_queues(&self) {
        for peer in &self.shared.peers {
            peer.queue.close();
        }
    }

    /// Cleanly signal and join all `r - 1` persistent peer-sender threads (idempotent).
    pub fn shutdown(&self) {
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

    fn advance_committed(&self, last_order: u64, term: AuthorityTerm) {
        match self.shared.last_cursor.lock() {
            Ok(mut cursor) => {
                if last_order > cursor.0 {
                    *cursor = (last_order, term);
                }
            }
            Err(_) => {
                self.shared.fence_poisoned();
                return;
            }
        }
        self.shared
            .committed_order
            .fetch_max(last_order, Ordering::AcqRel);
    }
}

impl Drop for QuorumCoordinator {
    fn drop(&mut self) {
        self.shutdown();
    }
}
