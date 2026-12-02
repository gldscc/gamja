//! Tier 1 `QuorumReplica` implementation for deterministic follower apply,
//! monotonic authority term fencing, `ReadFence`, and `FetchLog` catch-up sync.

use super::{CatchupLog, QuorumCoordinator, ReplState};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
    QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply,
    ReplicatedBatch,
};
use model::{Error, Result};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicU64, Ordering},
};
use volume::journal::approval::ReplicatedRecord;

const MAX_CHECKPOINT_RETRIES: usize = 8;

/// Narrow hexagonal port decoupling [`ReplicaApplier`] from the concrete approval runtime
/// (`pool::approval::Runtime`).
pub trait ApprovalApplyPort: Send + Sync {
    /// Highest durable approval order applied on this local replica.
    fn last_order(&self) -> u64;

    /// Authority term of the highest durable approval order (`0` before first term).
    fn last_term(&self) -> u64;

    /// Deterministically apply a contiguous batch of replicated approval records locally.
    fn apply_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize>;

    /// Recommended maximum number of records to checkpoint per retry step.
    fn checkpoint_batch_limit(&self) -> usize;

    /// Checkpoint up to `maximum` applied approval records into the underlying COW store,
    /// returning the number of records checkpointed.
    fn checkpoint(&self, maximum: usize) -> Result<usize>;

    /// Wake the background checkpoint worker if pending approval records crossed the threshold.
    fn notify_checkpoint_if_needed(&self);
}

/// Summary returned by [`ReplicaApplier::catch_up_from`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CatchupReport {
    pub applied_batches: u64,
    pub applied_entries: u64,
    pub durable_order: u64,
    pub term: AuthorityTerm,
}

/// Callback invoked when a strictly higher authority term forces step-down.
pub type StepDownHook = Arc<dyn Fn(AuthorityTerm) + Send + Sync>;

/// Deterministic Tier 1 follower applier and `QuorumReplica` RPC handler.
///
/// Can be mounted on both Followers (applying replicated batches from the Primary)
/// and on the Primary (serving `FetchLog` to recovering followers and stepping down
/// if a higher-term `ReplicateBatch` or `ReadFence` arrives).
pub struct ReplicaApplier {
    group: ReplicaGroupId,
    replica: ReplicaId,
    runtime: Arc<dyn ApprovalApplyPort>,
    state: Arc<ReplState>,
    catchup: Arc<CatchupLog>,
    coordinator: Mutex<Option<Weak<QuorumCoordinator>>>,
    on_step_down: Mutex<Option<StepDownHook>>,
    apply_lock: Mutex<()>,
    committed_order: AtomicU64,
}

impl ReplicaApplier {
    pub fn new(
        group: ReplicaGroupId,
        replica: ReplicaId,
        runtime: Arc<dyn ApprovalApplyPort>,
        state: Arc<ReplState>,
        catchup: Arc<CatchupLog>,
    ) -> Result<Self> {
        group.validate()?;
        replica.validate()?;
        let meta = state.ensure_meta(group, replica, AuthorityTerm::ZERO)?;
        let initial_committed = meta.committed_order.max(runtime.last_order());
        Ok(Self {
            group,
            replica,
            runtime,
            state,
            catchup,
            coordinator: Mutex::new(None),
            on_step_down: Mutex::new(None),
            apply_lock: Mutex::new(()),
            committed_order: AtomicU64::new(initial_committed),
        })
    }

    /// Optionally link a local Primary [`QuorumCoordinator`] via a `Weak` handle so
    /// incoming higher-term RPCs step down leadership immediately and `FetchLog` reports
    /// the live `committed_order`.
    pub fn attach_coordinator(&self, coordinator: &Arc<QuorumCoordinator>) {
        if let Ok(mut guard) = self.coordinator.lock() {
            *guard = Some(Arc::downgrade(coordinator));
        }
    }

    /// Register a callback invoked whenever a strictly higher authority term deposes leadership.
    pub fn set_step_down_hook(&self, hook: StepDownHook) {
        if let Ok(mut guard) = self.on_step_down.lock() {
            *guard = Some(hook);
        }
    }

    pub fn group(&self) -> ReplicaGroupId {
        self.group
    }

    pub fn current_term(&self) -> Result<AuthorityTerm> {
        Ok(self
            .state
            .load_meta()?
            .map_or(AuthorityTerm::ZERO, |m| m.current_term))
    }

    pub fn applied_order(&self) -> u64 {
        self.runtime.last_order()
    }

    pub fn committed_order(&self) -> u64 {
        let local = self.committed_order.load(Ordering::Acquire);
        self.coordinator_ref()
            .map_or(local, |coord| local.max(coord.committed_order()))
    }

    pub fn catchup_log(&self) -> &Arc<CatchupLog> {
        &self.catchup
    }

    pub fn repl_state(&self) -> &Arc<ReplState> {
        &self.state
    }

    /// Promote this caught-up replica to a strictly higher `new_term`, verifying that
    /// its durable applied order meets `min_required_order` BEFORE persisting the new term.
    ///
    /// On success, `ReplMeta.current_term` is durably persisted to `new_term`, any attached
    /// lower-term `QuorumCoordinator` is stepped down, and the replica's durable order is
    /// returned so the caller can attach a new Primary `QuorumCoordinator` at `new_term`.
    pub fn promote_to_term(&self, new_term: AuthorityTerm, min_required_order: u64) -> Result<u64> {
        new_term.validate()?;
        let _guard = self
            .apply_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("replica applier lock poisoned".into()))?;

        let meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if new_term <= meta.current_term {
            return Err(Error::Conflict(format!(
                "cannot promote replica to term {new_term}; current durable term is {}",
                meta.current_term
            )));
        }

        let durable_order = self.runtime.last_order();
        if durable_order < min_required_order {
            return Err(Error::Conflict(format!(
                "replica durable order {durable_order} lags behind required order {min_required_order}"
            )));
        }

        let durable_term = AuthorityTerm(self.runtime.last_term());
        if durable_order > 0 && durable_term > AuthorityTerm::ZERO {
            self.state
                .record_committed(new_term, durable_order, durable_term)?;
        } else {
            self.state.advance_term(new_term)?;
        }
        self.committed_order
            .fetch_max(durable_order, Ordering::AcqRel);
        self.notify_step_down(new_term);
        Ok(durable_order)
    }

    /// Pull and deterministically apply all committed batches strictly after this
    /// replica's durable order from `leader` via bounded `FetchLog` rounds.
    pub fn catch_up_from(&self, leader: &dyn QuorumReplica) -> Result<CatchupReport> {
        let mut applied_batches = 0u64;
        let mut applied_entries = 0u64;
        let mut last_term = self.current_term()?;

        loop {
            let after_order = self.runtime.last_order();
            let min_term = self.current_term()?;
            let reply = leader.fetch_log(FetchLogRequest {
                group: self.group,
                requester: self.replica,
                min_term,
                after_order,
                max_entries: MAX_FETCH_LOG_ENTRIES as u32,
                max_bytes: MAX_FETCH_LOG_BYTES as u32,
            })?;

            if reply.term < min_term {
                return Err(Error::Conflict(format!(
                    "FetchLog leader term {} precedes local term {min_term}",
                    reply.term
                )));
            }
            if reply.term > min_term {
                self.state.advance_term(reply.term)?;
                self.notify_step_down(reply.term);
                last_term = reply.term;
            }
            if reply.earliest_retained_order > 1
                && after_order.saturating_add(1) < reply.earliest_retained_order
            {
                return Err(Error::Conflict(format!(
                    "follower durable order {after_order} lags behind leader earliest retained order {}",
                    reply.earliest_retained_order
                )));
            }
            if reply.batches.is_empty() {
                break;
            }

            let mut progressed = false;
            for batch in reply.batches {
                let entry_count = batch.entries.len() as u64;
                let before = self.runtime.last_order();
                match self.apply_batch(&batch, Some(reply.term))? {
                    ReplicateReply::Accepted {
                        term,
                        durable_order,
                    } => {
                        last_term = term;
                        if durable_order > before {
                            applied_batches += 1;
                            applied_entries += entry_count;
                            progressed = true;
                        }
                    }
                    ReplicateReply::StaleTerm { current_term } => {
                        return Err(Error::Conflict(format!(
                            "catch-up batch rejected by higher local term {current_term}"
                        )));
                    }
                    ReplicateReply::LogGap {
                        last_durable_order, ..
                    } => {
                        return Err(Error::Conflict(format!(
                            "unexpected LogGap during catch-up at local order {last_durable_order}"
                        )));
                    }
                }
            }
            if !reply.has_more || !progressed {
                break;
            }
        }

        Ok(CatchupReport {
            applied_batches,
            applied_entries,
            durable_order: self.runtime.last_order(),
            term: last_term,
        })
    }

    fn coordinator_ref(&self) -> Option<Arc<QuorumCoordinator>> {
        self.coordinator
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(Weak::upgrade))
    }

    fn notify_step_down(&self, higher_term: AuthorityTerm) {
        let mut deposed = false;
        if let Some(coord) = self.coordinator_ref()
            && higher_term > coord.term()
        {
            coord.step_down(higher_term);
            deposed = true;
        }
        if deposed && let Some(hook) = self.on_step_down.lock().ok().and_then(|g| g.clone()) {
            hook(higher_term);
        }
    }

    fn apply_with_checkpoint_retry(&self, records: &[ReplicatedRecord<'_>]) -> Result<()> {
        let mut attempts = 0usize;
        loop {
            match self.runtime.apply_replicated_batch(records) {
                Ok(_) => return Ok(()),
                Err(Error::ResourceExhausted(message))
                    if message.contains("checkpoint") && attempts < MAX_CHECKPOINT_RETRIES =>
                {
                    attempts += 1;
                    let batch_limit = self.runtime.checkpoint_batch_limit();
                    let checkpointed = self.runtime.checkpoint(batch_limit)?;
                    if checkpointed == 0 {
                        return Err(Error::ResourceExhausted(message));
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }
    fn apply_batch(
        &self,
        batch: &ReplicatedBatch,
        authority_term: Option<AuthorityTerm>,
    ) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.group != self.group {
            return Err(Error::InvalidArgument("replicated batch group mismatch"));
        }
        let rpc_term = authority_term.unwrap_or(batch.term);
        if rpc_term < batch.term {
            return Err(Error::InvalidArgument(
                "authority term precedes replicated batch term",
            ));
        }

        let _guard = self
            .apply_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("replica applier lock poisoned".into()))?;

        let mut meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;

        if rpc_term < meta.current_term {
            return Ok(ReplicateReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        if rpc_term > meta.current_term {
            meta = self.state.advance_term(rpc_term)?;
            self.notify_step_down(rpc_term);
        }

        let local_order = self.runtime.last_order();
        let local_term = AuthorityTerm(self.runtime.last_term());
        let first_order = batch.first_order();
        let last_order = batch.last_order();

        // Idempotent duplicate handling for already-applied batches.
        if last_order <= local_order {
            if let Some(existing_digest) = self.catchup.lookup_digest(first_order, last_order)
                && existing_digest != batch.batch_digest()
            {
                return Err(Error::Corruption(
                    "replicated batch digest conflicts with already-applied log entries".into(),
                ));
            }
            let next_commit = batch.leader_commit.min(local_order);
            self.committed_order
                .fetch_max(next_commit, Ordering::AcqRel);
            return Ok(ReplicateReply::Accepted {
                term: meta.current_term,
                durable_order: local_order,
            });
        }

        // Partial overlap or log gap -> instruct leader to resend strictly from `local_order`.
        if batch.prev_order != local_order {
            return Ok(ReplicateReply::LogGap {
                term: meta.current_term,
                last_durable_order: local_order,
                last_durable_term: local_term,
            });
        }
        if batch.prev_order > 0 && batch.prev_term != local_term {
            return Err(Error::Conflict(format!(
                "replicated batch prev_term {} disagrees with local durable term {local_term}",
                batch.prev_term
            )));
        }

        let records: Vec<ReplicatedRecord<'_>> = batch
            .entries
            .iter()
            .map(|entry| ReplicatedRecord {
                order: entry.order,
                epoch: entry.epoch,
                term: batch.term.get(),
                origin_incarnation: entry.origin_incarnation,
                origin_sequence: entry.origin_sequence,
                mutation: &entry.mutation,
                payload: entry.payload.as_ref(),
            })
            .collect();

        self.apply_with_checkpoint_retry(&records)?;
        self.catchup.append(batch)?;

        let durable_order = self.runtime.last_order();
        let next_commit = batch.leader_commit.min(durable_order);
        self.committed_order
            .fetch_max(next_commit, Ordering::AcqRel);
        self.runtime.notify_checkpoint_if_needed();

        Ok(ReplicateReply::Accepted {
            term: meta.current_term,
            durable_order,
        })
    }
}

impl QuorumReplica for ReplicaApplier {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.apply_batch(batch, None)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("ReadFence group mismatch"));
        }
        let _guard = self
            .apply_lock
            .lock()
            .map_err(|_| Error::OutcomeUnknown("replica applier lock poisoned".into()))?;
        let mut meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;

        if request.term < meta.current_term {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: meta.current_term,
            });
        }
        if request.term > meta.current_term {
            meta = self.state.advance_term(request.term)?;
            self.notify_step_down(request.term);
        }
        Ok(ReadFenceReply::Confirmed {
            term: meta.current_term,
            durable_order: self.runtime.last_order(),
        })
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        request.validate()?;
        if request.group != self.group {
            return Err(Error::InvalidArgument("FetchLog group mismatch"));
        }
        let meta = self
            .state
            .load_meta()?
            .ok_or_else(|| Error::Conflict("replica metadata not initialized".into()))?;
        if request.min_term > meta.current_term {
            return Err(Error::Conflict(format!(
                "FetchLog min_term {} exceeds local current_term {}",
                request.min_term, meta.current_term
            )));
        }
        let slice = self.catchup.fetch(
            request.after_order,
            request.max_entries as usize,
            request.max_bytes as usize,
        )?;
        Ok(FetchLogReply {
            term: meta.current_term,
            leader_commit: self.committed_order(),
            earliest_retained_order: slice.earliest_retained_order,
            batches: slice.batches,
            has_more: slice.has_more,
        })
    }
}
