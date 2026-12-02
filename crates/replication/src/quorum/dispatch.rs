//! Quorum batch replication dispatch, vote tracking, read fence, and commit settlement.

use super::{
    QuorumCoordinator,
    state::{BatchGuard, PeerCommand, VoteOutcome, VoteState},
};
use contracts::replication::{AuthorityTerm, ReadFenceRequest, ReplicatedBatch, ReplicatedEntry};
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};

impl QuorumCoordinator {
    /// Pre-write authority check invoked BEFORE local disk durability in `Runtime::dispatch_batch`.
    /// Cleanly returns `Error::Conflict` if this Primary has stepped down or is draining.
    pub fn begin_batch(&self) -> Result<AuthorityTerm> {
        if self.shared.is_deposed() || self.shared.is_draining() {
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) stepped down; current term is {}",
                self.shared.identity.term,
                self.current_term()
            )));
        }
        Ok(self.shared.identity.term)
    }

    /// Pre-write authority check returning an RAII guard that keeps `planned_step_down`
    /// waiting until the admitted batch settles.
    pub fn begin_batch_guard(&self) -> Result<(AuthorityTerm, BatchGuard)> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() || lifecycle.draining {
            return Err(Error::Conflict(format!(
                "Tier 1 primary (term {}) stepped down; current term is {}",
                self.shared.identity.term,
                self.current_term()
            )));
        }
        lifecycle.in_flight += 1;
        Ok((
            self.shared.identity.term,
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
                .lifecycle
                .last_cursor
                .lock()
                .map_err(|_| Error::OutcomeUnknown("quorum cursor lock poisoned".into()))?;
            *guard
        };
        let batch = ReplicatedBatch {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            prev_order,
            prev_term,
            leader_commit: self.shared.progress.committed_order.load(Ordering::Acquire),
            entries,
        };
        self.replicate_batch(batch)
    }

    /// Append `batch` to local [`crate::CatchupLog`] and replicate in parallel to
    /// `r - 1` followers, returning `Ok(())` as soon as `1 + accepted >= q`.
    pub fn replicate_batch(&self, batch: ReplicatedBatch) -> Result<()> {
        self.validate_batch_identity(&batch)?;
        let _in_flight = self.enter_replication_in_flight()?;

        let last_order = batch.last_order();
        let batch_term = batch.term;

        // Append durably to local catch-up log before fanning out so `LogGap` backfill can serve it.
        self.shared.storage.catchup.append(&batch)?;

        if self.shared.identity.quorum <= 1 || self.shared.peers.is_empty() {
            self.advance_committed(last_order, batch_term);
            return Ok(());
        }

        let shared_batch = Arc::new(batch);
        let votes = self.fan_out_votes(|votes| PeerCommand::Replicate {
            batch: shared_batch.clone(),
            votes,
        });
        self.settle_replicate_votes(&votes, last_order, batch_term)
    }

    /// Execute a linearizable quorum read fence (no disk sync on peers).
    /// Returns `Ok(())` once `1 + confirmed >= q`; steps down and returns `Conflict` on `StaleTerm`.
    pub fn read_fence(&self, read_order: u64) -> Result<()> {
        self.begin_batch()?;
        if self.shared.identity.quorum <= 1 || self.shared.peers.is_empty() {
            return Ok(());
        }
        let request = ReadFenceRequest {
            group: self.shared.identity.group,
            term: self.shared.identity.term,
            leader: self.shared.identity.replica,
            read_order,
        };
        request.validate()?;
        let votes = self.fan_out_votes(|votes| PeerCommand::ReadFence { request, votes });
        self.settle_read_fence_votes(&votes)
    }

    fn validate_batch_identity(&self, batch: &ReplicatedBatch) -> Result<()> {
        batch.validate()?;
        if batch.group != self.shared.identity.group
            || batch.term != self.shared.identity.term
            || batch.leader != self.shared.identity.replica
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
        Ok(())
    }

    fn enter_replication_in_flight(&self) -> Result<BatchGuard> {
        let mut lifecycle = self.shared.lifecycle.state.lock().map_err(|_| {
            self.shared.fence_poisoned();
            Error::OutcomeUnknown("quorum lifecycle lock poisoned".into())
        })?;
        if self.shared.is_deposed() {
            return Err(Error::OutcomeUnknown(
                "Tier 1 primary stepped down before quorum replication".into(),
            ));
        }
        lifecycle.in_flight += 1;
        Ok(BatchGuard {
            shared: self.shared.clone(),
        })
    }

    fn fan_out_votes(
        &self,
        mut build_cmd: impl FnMut(Arc<VoteState>) -> PeerCommand,
    ) -> Arc<VoteState> {
        let votes = VoteState::new(self.shared.peers.len());
        for peer in &self.shared.peers {
            let queued = peer.queue.try_push(build_cmd(votes.clone()));
            if !queued {
                peer.reachable.store(false, Ordering::Release);
                votes.record_failure();
            }
        }
        votes
    }

    fn settle_replicate_votes(
        &self,
        votes: &VoteState,
        last_order: u64,
        batch_term: AuthorityTerm,
    ) -> Result<()> {
        match votes.wait(
            self.shared.identity.quorum,
            self.shared.identity.rpc_timeout,
        ) {
            VoteOutcome::QuorumReached => {
                self.advance_committed(last_order, batch_term);
                Ok(())
            }
            VoteOutcome::StaleTerm(higher) => {
                self.shared.handle_stale_term(higher);
                Err(Error::OutcomeUnknown(format!(
                    "Tier 1 primary (term {}) deposed by higher term {higher}",
                    self.shared.identity.term
                )))
            }
            VoteOutcome::QuorumLost => Err(Error::OutcomeUnknown(format!(
                "Tier 1 quorum unreachable (need {} of {})",
                self.shared.identity.quorum,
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

    fn settle_read_fence_votes(&self, votes: &VoteState) -> Result<()> {
        match votes.wait(
            self.shared.identity.quorum,
            self.shared.identity.rpc_timeout,
        ) {
            VoteOutcome::QuorumReached => Ok(()),
            VoteOutcome::StaleTerm(higher) => {
                self.shared.handle_stale_term(higher);
                Err(Error::Conflict(format!(
                    "Tier 1 primary (term {}) deposed during read fence by term {higher}",
                    self.shared.identity.term
                )))
            }
            VoteOutcome::QuorumLost => Err(Error::Conflict(format!(
                "Tier 1 read fence lost quorum (need {} of {})",
                self.shared.identity.quorum,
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

    fn advance_committed(&self, last_order: u64, term: AuthorityTerm) {
        match self.shared.lifecycle.last_cursor.lock() {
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
            .progress
            .committed_order
            .fetch_max(last_order, Ordering::AcqRel);
    }
}
