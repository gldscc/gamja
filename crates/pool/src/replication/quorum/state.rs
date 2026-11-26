//! Shared synchronization primitives, vote tracking, bounded peer queues, and lifecycle state.

use super::MAX_PEER_QUEUE;
use crate::replication::{CatchupLog, ReplState};
use contracts::replication::{
    AuthorityTerm, ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicatedBatch,
};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) struct VoteState {
    lock: Mutex<Votes>,
    changed: Condvar,
}

struct Votes {
    successes: usize,
    in_flight: usize,
    stale_term: Option<AuthorityTerm>,
}

impl VoteState {
    pub(super) fn new(peer_count: usize) -> Arc<Self> {
        Arc::new(Self {
            lock: Mutex::new(Votes {
                successes: 1, // Local Primary is already counted (durable or active).
                in_flight: peer_count,
                stale_term: None,
            }),
            changed: Condvar::new(),
        })
    }

    pub(super) fn record_success(&self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.successes += 1;
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_failure(&self) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn record_stale_term(&self, current_term: AuthorityTerm) {
        let mut guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.stale_term = Some(match guard.stale_term {
            Some(prev) => prev.max(current_term),
            None => current_term,
        });
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.changed.notify_all();
    }

    pub(super) fn wait(&self, quorum: usize, timeout: Duration) -> VoteOutcome {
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

pub(super) enum VoteOutcome {
    QuorumReached,
    StaleTerm(AuthorityTerm),
    QuorumLost,
    TimedOut,
}

pub(super) enum PeerCommand {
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

pub(super) struct BarrierState {
    remaining: Mutex<usize>,
    done: Condvar,
}

impl BarrierState {
    pub(super) fn new(count: usize) -> Arc<Self> {
        Arc::new(Self {
            remaining: Mutex::new(count),
            done: Condvar::new(),
        })
    }

    pub(super) fn arrive(&self) {
        let mut guard = self.remaining.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            self.done.notify_all();
        }
    }

    pub(super) fn wait_until(&self, deadline: Instant) {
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

pub(super) struct LifecycleState {
    pub(super) draining: bool,
    pub(super) in_flight: usize,
}

pub(crate) struct BatchGuard {
    pub(super) shared: Arc<SharedState>,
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

pub(super) struct PeerQueue {
    items: Mutex<VecDeque<PeerCommand>>,
    ready: Condvar,
    closed: AtomicBool,
}

impl PeerQueue {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            items: Mutex::new(VecDeque::with_capacity(MAX_PEER_QUEUE)),
            ready: Condvar::new(),
            closed: AtomicBool::new(false),
        })
    }

    pub(super) fn try_push(&self, command: PeerCommand) -> bool {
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

    pub(super) fn close(&self) {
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

    pub(super) fn pop_blocking(&self) -> PeerCommand {
        let mut queue = self.items.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(cmd) = queue.pop_front() {
                return cmd;
            }
            queue = self.ready.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub(super) struct PeerTrack {
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) reachable: AtomicBool,
    pub(super) durable_order: AtomicU64,
    pub(super) queue: Arc<PeerQueue>,
}

pub(super) struct SharedState {
    pub(super) group: ReplicaGroupId,
    pub(super) replica: ReplicaId,
    pub(super) term: AuthorityTerm,
    pub(super) quorum: usize,
    pub(super) rpc_timeout: Duration,
    pub(super) state: Arc<ReplState>,
    pub(super) catchup: Arc<CatchupLog>,
    pub(super) current_term: AtomicU64,
    pub(super) committed_order: AtomicU64,
    pub(super) stepped_down: AtomicBool,
    pub(super) lifecycle: Mutex<LifecycleState>,
    pub(super) lifecycle_changed: Condvar,
    pub(super) last_cursor: Mutex<(u64, AuthorityTerm)>,
    pub(super) peers: Vec<Arc<PeerTrack>>,
}

impl SharedState {
    pub(super) fn handle_stale_term(&self, higher_term: AuthorityTerm) {
        if higher_term <= self.term {
            return;
        }
        self.stepped_down.store(true, Ordering::Release);
        self.current_term
            .fetch_max(higher_term.get(), Ordering::AcqRel);
        let _ = self.state.advance_term(higher_term);
    }

    pub(super) fn is_deposed(&self) -> bool {
        self.stepped_down.load(Ordering::Acquire)
            || self.current_term.load(Ordering::Acquire) > self.term.get()
    }

    pub(super) fn is_draining(&self) -> bool {
        self.lifecycle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .draining
    }
}
