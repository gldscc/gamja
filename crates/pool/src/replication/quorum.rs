//! Tier 1 Quorum coordinator with `r - 1` persistent bounded peer-sender threads.
//!
//! Guarantees that a dead or slow minority replica never stalls quorum progress,
//! enforces strict monotonic authority terms on step-down, automatically backfills
//! lagging peers on `LogGap` from [`CatchupLog`], and provides quorum `read_fence`.

use super::{CatchupLog, ReplState};
use contracts::replication::{
    AuthorityTerm, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES, MAX_REPLICAS_PER_GROUP, PeerStatus,
    QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply,
    ReplicatedBatch, ReplicatedEntry, quorum_size,
};
use model::{Error, Result};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_PEER_QUEUE: usize = 64;
const MAX_LOG_GAP_BACKFILL_ROUNDS: usize = 64;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for a Tier 1 Primary [`QuorumCoordinator`].
#[derive(Clone, Debug)]
pub struct QuorumConfig {
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    pub term: AuthorityTerm,
    pub rpc_timeout: Duration,
}

impl QuorumConfig {
    pub fn new(group: ReplicaGroupId, replica: ReplicaId, term: AuthorityTerm) -> Self {
        Self {
            group,
            replica,
            term,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.replica.validate()?;
        self.term.validate()?;
        if self.rpc_timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "quorum rpc_timeout must be greater than zero",
            ));
        }
        Ok(())
    }
}

/// One remote (or in-process) Tier 1 peer replica managed by [`QuorumCoordinator`].
#[derive(Clone)]
pub struct QuorumPeer {
    pub replica: ReplicaId,
    pub node: String,
    pub client: Arc<dyn QuorumReplica>,
}

struct VoteState {
    lock: Mutex<Votes>,
    changed: Condvar,
}

struct Votes {
    successes: usize,
    in_flight: usize,
    stale_term: Option<AuthorityTerm>,
}

impl VoteState {
    fn new(peer_count: usize) -> Arc<Self> {
        Arc::new(Self {
            lock: Mutex::new(Votes {
                successes: 1, // Local Primary is already counted (durable or active).
                in_flight: peer_count,
                stale_term: None,
            }),
            changed: Condvar::new(),
        })
    }

    fn record_success(&self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.successes += 1;
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    fn record_failure(&self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    fn record_stale_term(&self, current_term: AuthorityTerm) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.stale_term = Some(match guard.stale_term {
            Some(prev) => prev.max(current_term),
            None => current_term,
        });
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    fn wait(&self, quorum: usize, timeout: Duration) -> VoteOutcome {
        let deadline = Instant::now() + timeout;
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(term) = guard.stale_term {
                return VoteOutcome::StaleTerm(term);
            }
            if guard.successes >= quorum {
                return VoteOutcome::QuorumReached;
            }
            if guard.successes + guard.in_flight < quorum {
                return VoteOutcome::QuorumLost;
            }
            let now = Instant::now();
            if now >= deadline {
                return VoteOutcome::TimedOut;
            }
            let (next, _) = self
                .changed
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

enum VoteOutcome {
    QuorumReached,
    StaleTerm(AuthorityTerm),
    QuorumLost,
    TimedOut,
}

enum PeerCommand {
    Replicate {
        batch: Arc<ReplicatedBatch>,
        votes: Arc<VoteState>,
    },
    ReadFence {
        request: ReadFenceRequest,
        votes: Arc<VoteState>,
    },
    Barrier(Arc<BarrierState>),
    Shutdown,
}

struct BarrierState {
    remaining: Mutex<usize>,
    done: Condvar,
}

impl BarrierState {
    fn new(count: usize) -> Arc<Self> {
        Arc::new(Self {
            remaining: Mutex::new(count),
            done: Condvar::new(),
        })
    }

    fn arrive(&self) {
        let mut guard = self.remaining.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            self.done.notify_all();
        }
    }

    fn wait_until(&self, deadline: Instant) {
        let mut guard = self.remaining.lock().unwrap_or_else(|e| e.into_inner());
        while *guard > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, _) = self
                .done
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            guard = next;
        }
    }
}

struct LifecycleState {
    draining: bool,
    in_flight: usize,
}

pub(crate) struct BatchGuard {
    shared: Arc<SharedState>,
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let mut guard = self
            .shared
            .lifecycle
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.in_flight = guard.in_flight.saturating_sub(1);
        if guard.in_flight == 0 {
            self.shared.lifecycle_changed.notify_all();
        }
    }
}

struct PeerQueue {
    items: Mutex<VecDeque<PeerCommand>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl PeerQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            items: Mutex::new(VecDeque::with_capacity(MAX_PEER_QUEUE)),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
        })
    }

    fn try_push(&self, command: PeerCommand) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let mut queue = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) || queue.len() >= MAX_PEER_QUEUE {
            return false;
        }
        queue.push_back(command);
        self.ready.notify_one();
        true
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut queue = self.items.lock().unwrap_or_else(|e| e.into_inner());
        // Wake any still-queued callers immediately as failed before pushing Shutdown.
        while let Some(cmd) = queue.pop_front() {
            match cmd {
                PeerCommand::Replicate { votes, .. } | PeerCommand::ReadFence { votes, .. } => {
                    votes.record_failure();
                }
                PeerCommand::Barrier(barrier) => barrier.arrive(),
                PeerCommand::Shutdown => {}
            }
        }
        queue.push_back(PeerCommand::Shutdown);
        self.ready.notify_all();
    }

    fn pop_blocking(&self) -> PeerCommand {
        let mut queue = self.items.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(cmd) = queue.pop_front() {
                return cmd;
            }
            queue = self.ready.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct PeerTrack {
    replica: ReplicaId,
    node: String,
    reachable: AtomicBool,
    durable_order: AtomicU64,
    queue: Arc<PeerQueue>,
}

struct SharedState {
    group: ReplicaGroupId,
    replica: ReplicaId,
    term: AuthorityTerm,
    quorum: usize,
    rpc_timeout: Duration,
    state: Arc<ReplState>,
    catchup: Arc<CatchupLog>,
    current_term: AtomicU64,
    committed_order: AtomicU64,
    stepped_down: AtomicBool,
    lifecycle: Mutex<LifecycleState>,
    lifecycle_changed: Condvar,
    last_cursor: Mutex<(u64, AuthorityTerm)>,
    peers: Vec<Arc<PeerTrack>>,
}

impl SharedState {
    fn handle_stale_term(&self, higher_term: AuthorityTerm) {
        if higher_term <= self.term {
            return;
        }
        self.stepped_down.store(true, Ordering::Release);
        self.current_term
            .fetch_max(higher_term.get(), Ordering::AcqRel);
        let _ = self.state.advance_term(higher_term);
    }

    fn is_deposed(&self) -> bool {
        self.stepped_down.load(Ordering::Acquire)
            || self.current_term.load(Ordering::Acquire) > self.term.get()
    }

    fn is_draining(&self) -> bool {
        self.lifecycle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .draining
    }
}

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
            lifecycle: Mutex::new(LifecycleState {
                draining: false,
                in_flight: 0,
            }),
            lifecycle_changed: Condvar::new(),
            last_cursor: Mutex::new((initial_order, initial_term)),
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
            let mut lifecycle = self
                .shared
                .lifecycle
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.shared.stepped_down.load(Ordering::Acquire) && lifecycle.in_flight == 0 {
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
                    .lifecycle_changed
                    .wait_timeout(lifecycle, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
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
            let guard = self
                .shared
                .last_cursor
                .lock()
                .unwrap_or_else(|e| e.into_inner());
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
        let mut lifecycle = self
            .shared
            .lifecycle
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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
            let mut lifecycle = self
                .shared
                .lifecycle
                .lock()
                .unwrap_or_else(|e| e.into_inner());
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
        let handles = {
            let mut guard = self.workers.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    fn advance_committed(&self, last_order: u64, term: AuthorityTerm) {
        if let Ok(mut cursor) = self.shared.last_cursor.lock()
            && last_order > cursor.0
        {
            *cursor = (last_order, term);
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

fn peer_worker_loop(
    shared: Arc<SharedState>,
    track: Arc<PeerTrack>,
    client: Arc<dyn QuorumReplica>,
) {
    loop {
        match track.queue.pop_blocking() {
            PeerCommand::Shutdown => break,
            PeerCommand::Replicate { batch, votes } => {
                handle_peer_replicate(&shared, &track, client.as_ref(), &batch, &votes);
            }
            PeerCommand::ReadFence { request, votes } => {
                handle_peer_read_fence(&shared, &track, client.as_ref(), request, &votes);
            }
            PeerCommand::Barrier(barrier) => {
                barrier.arrive();
            }
        }
    }
}

fn handle_peer_replicate(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    batch: &ReplicatedBatch,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.replicate_batch(batch) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            track.reachable.store(true, Ordering::Release);
            track
                .durable_order
                .fetch_max(durable_order, Ordering::AcqRel);
            votes.record_success();
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Ok(ReplicateReply::LogGap {
            term,
            last_durable_order,
            ..
        }) => {
            track.reachable.store(true, Ordering::Release);
            if term > batch.term {
                shared.handle_stale_term(term);
                votes.record_stale_term(term);
                return;
            }
            track
                .durable_order
                .fetch_max(last_durable_order, Ordering::AcqRel);
            match backfill_peer(shared, track, client, last_durable_order, batch.prev_order) {
                BackfillResult::CaughtUp { restamped_term } => {
                    let retry_owned;
                    let retry_batch = match restamped_term {
                        Some(term) if batch.prev_term < term => {
                            let mut cloned = batch.clone();
                            cloned.prev_term = term;
                            retry_owned = cloned;
                            &retry_owned
                        }
                        _ => batch,
                    };
                    match client.replicate_batch(retry_batch) {
                        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                            track.reachable.store(true, Ordering::Release);
                            track
                                .durable_order
                                .fetch_max(durable_order, Ordering::AcqRel);
                            votes.record_success();
                        }
                        Ok(ReplicateReply::StaleTerm { current_term })
                            if current_term > shared.term =>
                        {
                            shared.handle_stale_term(current_term);
                            votes.record_stale_term(current_term);
                        }
                        _ => {
                            votes.record_failure();
                        }
                    }
                }
                BackfillResult::StaleTerm(higher) => {
                    if higher > shared.term {
                        shared.handle_stale_term(higher);
                        votes.record_stale_term(higher);
                    } else {
                        votes.record_failure();
                    }
                }
                BackfillResult::Failed => {
                    votes.record_failure();
                }
            }
        }
        Err(_) => {
            track.reachable.store(false, Ordering::Release);
            votes.record_failure();
        }
    }
}

enum BackfillResult {
    CaughtUp {
        restamped_term: Option<AuthorityTerm>,
    },
    StaleTerm(AuthorityTerm),
    Failed,
}

fn backfill_peer(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    mut cursor: u64,
    target_prev_order: u64,
) -> BackfillResult {
    if cursor >= target_prev_order {
        return BackfillResult::CaughtUp {
            restamped_term: None,
        };
    }
    let mut restamped_term: Option<AuthorityTerm> = None;
    for _ in 0..MAX_LOG_GAP_BACKFILL_ROUNDS {
        if cursor >= target_prev_order {
            return BackfillResult::CaughtUp { restamped_term };
        }
        let Ok(slice) = shared
            .catchup
            .fetch(cursor, MAX_FETCH_LOG_ENTRIES, MAX_FETCH_LOG_BYTES)
        else {
            return BackfillResult::Failed;
        };
        if slice.batches.is_empty() {
            return BackfillResult::Failed;
        }
        let mut progressed = false;
        for mut missing in slice.batches {
            if missing.first_order() > target_prev_order {
                return BackfillResult::CaughtUp { restamped_term };
            }
            if missing.last_order() > target_prev_order {
                missing.entries.retain(|e| e.order <= target_prev_order);
                if missing.entries.is_empty() {
                    return BackfillResult::CaughtUp { restamped_term };
                }
            }
            // If this committed historical batch originated in an earlier term, re-wrap it
            // under this leader's active authority term so a follower already at `shared.term`
            // accepts the backfill while still checking the authentic predecessor term on the
            // first backfilled batch.
            if let Some(prev) = restamped_term
                && missing.prev_order > 0
                && missing.prev_term < prev
            {
                missing.prev_term = prev;
            }
            if missing.term < shared.term {
                missing.term = shared.term;
                missing.leader = shared.replica;
                restamped_term = Some(shared.term);
            }
            missing.leader_commit = shared.committed_order.load(Ordering::Acquire);
            match client.replicate_batch(&missing) {
                Ok(ReplicateReply::Accepted { durable_order, .. }) => {
                    track.reachable.store(true, Ordering::Release);
                    track
                        .durable_order
                        .fetch_max(durable_order, Ordering::AcqRel);
                    if durable_order > cursor {
                        cursor = durable_order;
                        progressed = true;
                    }
                }
                Ok(ReplicateReply::StaleTerm { current_term }) => {
                    if current_term > shared.term {
                        return BackfillResult::StaleTerm(current_term);
                    }
                    return BackfillResult::Failed;
                }
                Ok(ReplicateReply::LogGap {
                    term,
                    last_durable_order,
                    ..
                }) => {
                    if term > shared.term {
                        return BackfillResult::StaleTerm(term);
                    }
                    if last_durable_order < cursor {
                        cursor = last_durable_order;
                        restamped_term = None;
                        progressed = true;
                    }
                    break;
                }
                Err(_) => {
                    track.reachable.store(false, Ordering::Release);
                    return BackfillResult::Failed;
                }
            }
        }
        if !progressed {
            return BackfillResult::Failed;
        }
    }
    if cursor >= target_prev_order {
        BackfillResult::CaughtUp { restamped_term }
    } else {
        BackfillResult::Failed
    }
}

fn handle_peer_read_fence(
    shared: &SharedState,
    track: &PeerTrack,
    client: &dyn QuorumReplica,
    request: ReadFenceRequest,
    votes: &VoteState,
) {
    if shared.is_deposed() {
        votes.record_failure();
        return;
    }
    match client.read_fence(request) {
        Ok(ReadFenceReply::Confirmed { durable_order, .. }) => {
            track.reachable.store(true, Ordering::Release);
            track
                .durable_order
                .fetch_max(durable_order, Ordering::AcqRel);
            votes.record_success();
        }
        Ok(ReadFenceReply::StaleTerm { current_term }) => {
            track.reachable.store(true, Ordering::Release);
            shared.handle_stale_term(current_term);
            votes.record_stale_term(current_term);
        }
        Err(_) => {
            track.reachable.store(false, Ordering::Release);
            votes.record_failure();
        }
    }
}
