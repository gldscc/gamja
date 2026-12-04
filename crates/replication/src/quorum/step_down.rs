//! Primary authority step-down, in-flight draining, and peer barrier flushing.

use super::{
    QuorumCoordinator,
    state::{BarrierState, PeerCommand, PeerTrack},
};
use contracts::replication::AuthorityTerm;
use model::{Error, Result};
use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

impl QuorumCoordinator {
    /// Notify this primary to step down after observing a strictly higher authority term.
    pub fn step_down(&self, higher_term: AuthorityTerm) {
        if higher_term > self.shared.identity.term {
            self.shared.handle_stale_term(higher_term);
        } else {
            self.shared
                .progress
                .stepped_down
                .store(true, Ordering::Release);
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
        self.validate_step_down_term(expected_term)?;

        let deadline = Instant::now() + timeout;
        if let Some(already_settled) = self.drain_in_flight_batches(deadline)? {
            return Ok(already_settled);
        }

        self.flush_lagging_peers(deadline);
        self.persist_step_down_cursor()
    }

    fn validate_step_down_term(&self, expected_term: AuthorityTerm) -> Result<()> {
        expected_term.validate()?;
        if expected_term != self.shared.identity.term {
            return Err(Error::Conflict(format!(
                "planned step-down expected_term {expected_term} does not match active primary term {}",
                self.shared.identity.term
            ).into()));
        }
        let observed = self.current_term();
        if observed > self.shared.identity.term {
            return Err(Error::Conflict(
                format!(
                    "Tier 1 primary (term {}) was already deposed by higher term {observed}",
                    self.shared.identity.term
                )
                .into(),
            ));
        }
        Ok(())
    }

    fn drain_in_flight_batches(&self, deadline: Instant) -> Result<Option<(AuthorityTerm, u64)>> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() && lifecycle.in_flight == 0 {
            let current = self.current_term();
            if current > self.shared.identity.term {
                return Err(Error::Conflict(
                    format!(
                        "Tier 1 primary (term {}) was already deposed by higher term {current}",
                        self.shared.identity.term
                    )
                    .into(),
                ));
            }
            return Ok(Some((self.shared.identity.term, self.committed_order())));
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
        Ok(None)
    }

    fn flush_lagging_peers(&self, deadline: Instant) {
        // Best-effort flush of already-queued peer batches before fencing local workers.
        let committed_before_flush = self.committed_order();
        if committed_before_flush == 0 || self.shared.peers.is_empty() {
            return;
        }
        let lagging: Vec<&Arc<PeerTrack>> = self
            .shared
            .peers
            .iter()
            .filter(|p| {
                p.reachable.load(Ordering::Acquire)
                    && p.durable_order.load(Ordering::Acquire) < committed_before_flush
            })
            .collect();
        if lagging.is_empty() {
            return;
        }
        let barrier = BarrierState::new(lagging.len());
        for peer in lagging {
            if !peer.queue.try_push(PeerCommand::Barrier(barrier.clone())) {
                barrier.arrive();
            }
        }
        barrier.wait_until(deadline);
    }

    fn persist_step_down_cursor(&self) -> Result<(AuthorityTerm, u64)> {
        let current = self.current_term();
        if current > self.shared.identity.term {
            self.shared
                .progress
                .stepped_down
                .store(true, Ordering::Release);
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) was deposed by higher term {current} during step-down",
                self.shared.identity.term
            ).into()));
        }

        let (last_order, last_term) = {
            let guard = self.shared.lifecycle.last_cursor.lock().map_err(|_| {
                self.shared.fence_poisoned();
                Error::OutcomeUnknown("quorum cursor lock poisoned".into())
            })?;
            *guard
        };
        let final_order = self.committed_order().max(last_order);
        if final_order > 0 && last_term > AuthorityTerm::ZERO {
            self.shared.storage.state.record_committed(
                self.shared.identity.term,
                final_order,
                last_term,
            )?;
        }
        self.shared
            .progress
            .stepped_down
            .store(true, Ordering::Release);
        Ok((self.shared.identity.term, final_order))
    }
}
