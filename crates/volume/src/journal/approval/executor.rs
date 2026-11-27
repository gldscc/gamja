//! Bounded batched dispatch from admission through durable group commit and projection.
use super::{
    Access, ApprovalJournal, BatchItems, BatchRecord, Checkpoint, Decision, MAX_BATCH, Payload,
    PendingStatus, Receipt, ReplicatedRecord, Schedule, check_footprint, replay::Lane,
};
use crate::{
    Error, Result, Transaction,
    budget::MemoryLease,
    journal::{BarrierCounts, PublishedRecord, Record},
};
use std::{
    cell::Cell,
    sync::{Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const BARRIER_POLL: Duration = Duration::from_millis(50);

/// Per-item results returned by one batched dispatch cycle.
pub type BatchOutcomes<T> = BatchItems<(Receipt, Result<T>)>;

/// One worker owns either a single barrier or a batch of 1..=MAX_BATCH mutually
/// non-conflicting mutations on one physical lane until all outcomes settle.
pub enum Work<'a, D> {
    Barrier(Receipt, D),
    Mutations(BatchItems<(Receipt, D)>, BatchPublication<'a>),
}

/// Single-use reservation for one physical approval lane committing a batch of 1..=MAX_BATCH items.
pub struct BatchPublication<'a> {
    lane: &'a Lane<'a>,
    batch_len: usize,
    published_mask: &'a Cell<u8>,
    attempted_mask: &'a Cell<u8>,
    journal: &'a ApprovalJournal,
}

impl BatchPublication<'_> {
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.journal.store(), store)
    }

    pub fn healthy(&self) -> Result<()> {
        self.journal.healthy()
    }

    pub fn fence(&self) {
        self.journal.fence();
    }

    /// Derive the deterministic operation identity for survivor `survivor_offset` (0..K)
    /// while this lane is exclusively reserved.
    pub fn operation_id(&self, survivor_offset: usize, part: u8) -> Result<u128> {
        self.lane.operation_id_at(survivor_offset, part)
    }

    /// Persist all surviving mutations in one contiguous group-commit batch (one proof barrier)
    /// and project every durable record into the caller's read views before advancing visibility.
    pub fn commit_batch(
        self,
        records: &mut [BatchRecord<'_>],
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let mask = self.validate_records(records)?;
        self.attempted_mask.set(mask);
        let result = self.lane.approve_batch(records, project);
        if result.is_ok() {
            self.published_mask.set(mask);
        } else if matches!(result, Err(Error::OutcomeUnknown(_))) {
            self.journal.fence();
        }
        result
    }

    /// Persist surviving mutations with `GJA2` replicated headers, invoke `after_local_durable`
    /// BEFORE projecting into read views or advancing `visible[lane]`, and fence with
    /// `OutcomeUnknown` if replication fails.
    pub fn commit_batch_replicated(
        self,
        term: u64,
        records: &mut [BatchRecord<'_>],
        after_local_durable: impl FnOnce(usize, &[PublishedRecord]) -> Result<()>,
        project: impl FnMut(usize, Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, Vec<PublishedRecord>)> {
        let mask = self.validate_records(records)?;
        self.attempted_mask.set(mask);
        let result =
            self.lane
                .approve_batch_replicated(term, records, after_local_durable, project);
        if result.is_ok() {
            self.published_mask.set(mask);
        } else if matches!(result, Err(Error::OutcomeUnknown(_))) {
            self.journal.fence();
        }
        result
    }

    fn validate_records(&self, records: &[BatchRecord<'_>]) -> Result<u8> {
        if records.is_empty() || records.len() > self.batch_len {
            return Err(Error::InvalidArgument(
                "approval batch publication exceeds reserved work",
            ));
        }
        let mut mask = 0u8;
        for record in records.iter() {
            if record.batch_index >= self.batch_len {
                return Err(Error::InvalidArgument(
                    "approval batch item index out of bounds",
                ));
            }
            let bit = 1u8 << record.batch_index;
            if mask & bit != 0 {
                return Err(Error::InvalidArgument(
                    "duplicate approval batch item index",
                ));
            }
            mask |= bit;
        }
        Ok(mask)
    }
}

/// An inline barrier that holds its registered footprint until dropped without
/// occupying a physical approval lane or dispatch worker.
pub struct BarrierGuard<'a, F, D, const SLOTS: usize> {
    executor: &'a Executor<F, D, SLOTS>,
    receipt: Receipt,
}

impl<F, D, const SLOTS: usize> BarrierGuard<'_, F, D, SLOTS> {
    pub fn receipt(&self) -> Receipt {
        self.receipt
    }
}

impl<F, D, const SLOTS: usize> Drop for BarrierGuard<'_, F, D, SLOTS> {
    fn drop(&mut self) {
        let Ok(mut schedule) = self.executor.schedule.lock() else {
            self.executor.journal.fence();
            self.executor.notify_all();
            return;
        };
        let footprint = schedule.finish(self.receipt);
        self.executor.notify_all();
        drop(schedule);
        drop(footprint);
    }
}

/// Fixed worker storage is charged to the Store. Deep footprint and payload
/// storage remains covered by the ingress request credits carried by F and D.
pub struct Executor<F, D, const SLOTS: usize> {
    journal: ApprovalJournal,
    schedule: Mutex<Schedule<F, D, SLOTS>>,
    changed: Condvar,
    barrier_changed: Condvar,
    _memory: MemoryLease,
}

impl<F, D, const SLOTS: usize> Executor<F, D, SLOTS> {
    pub fn new(journal: ApprovalJournal) -> Result<Self> {
        let schedule = Schedule::new(0)?;
        let memory = journal
            .store()
            .reserve_memory(std::mem::size_of::<Self>())?;
        Ok(Self {
            journal,
            schedule: Mutex::new(schedule),
            changed: Condvar::new(),
            barrier_changed: Condvar::new(),
            _memory: memory,
        })
    }

    pub fn register<R: Ord>(&self, footprint: F) -> Result<Receipt>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        if schedule.closed || self.journal.store().is_draining() {
            return Err(Error::ResourceExhausted(
                "approval Store admission is closed".into(),
            ));
        }
        schedule.register_canonical(footprint)
    }

    /// Register a canonical footprint and wait inline until all conflicting
    /// predecessors settle, then hold the footprint until the guard drops.
    pub fn enter_barrier<R: Ord>(&self, footprint: F) -> Result<BarrierGuard<'_, F, D, SLOTS>>
    where
        F: AsRef<[Access<R>]>,
    {
        check_footprint(footprint.as_ref())?;
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        if schedule.closed || self.journal.store().is_draining() {
            return Err(Error::ResourceExhausted(
                "approval Store admission is closed".into(),
            ));
        }
        let receipt = schedule.register_barrier_waiting(footprint)?;
        loop {
            if let Err(error) = self.journal.healthy() {
                let canceled = schedule.cancel(receipt);
                self.notify_all();
                drop(schedule);
                drop(canceled);
                return Err(error);
            }
            if schedule.try_activate_barrier(receipt)? {
                return Ok(BarrierGuard {
                    executor: self,
                    receipt,
                });
            }
            schedule = self
                .barrier_changed
                .wait_timeout(schedule, BARRIER_POLL)
                .map_err(|_| self.poisoned())?
                .0;
        }
    }

    pub fn prepared(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, false)
    }

    /// A barrier has a footprint and an outcome, but produces no journal record.
    pub fn barrier(&self, receipt: Receipt, decision: D) -> Result<()> {
        self.prepare(receipt, decision, true)
    }

    fn prepare(&self, receipt: Receipt, decision: D, barrier: bool) -> Result<()> {
        let mut schedule = self.lock()?;
        self.journal.healthy()?;
        schedule.prepare(receipt, decision, barrier)?;
        self.changed.notify_one();
        Ok(())
    }

    pub fn cancel(&self, receipt: Receipt) -> Result<(F, Option<D>)> {
        let mut schedule = self.lock()?;
        let canceled = schedule.cancel(receipt)?;
        self.notify_all();
        Ok(canceled)
    }

    /// Fence new receipts while allowing already admitted bodies to settle.
    pub fn close_admission(&self) -> Result<()> {
        let mut schedule = self.lock()?;
        schedule.closed = true;
        self.notify_all();
        Ok(())
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        let schedule = self.lock()?;
        Ok(schedule.closed && schedule.active == 0)
    }

    pub fn require_healthy(&self) -> Result<()> {
        self.journal.healthy()
    }

    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.journal.pending_status()
    }

    pub fn barrier_counts(&self) -> [BarrierCounts; 2] {
        self.journal.barrier_counts()
    }

    pub fn last_order(&self) -> u64 {
        self.journal.last_order()
    }

    pub fn last_term(&self) -> u64 {
        self.journal.last_term()
    }

    pub fn visible_sequences(&self) -> [u64; 2] {
        self.journal.visible_sequences()
    }

    /// Deterministically apply a pre-ordered Tier 1 replicated batch onto lane 0.
    pub fn apply_replicated_batch(
        &self,
        records: &[ReplicatedRecord<'_>],
        project: impl FnMut(usize, Payload<'_>, &Record, Decision<'_>) -> Result<()>,
    ) -> Result<Vec<PublishedRecord>> {
        let result = self.journal.apply_replicated_batch(records, project);
        if result.is_ok()
            && let Ok(_schedule) = self.schedule.lock()
        {
            self.notify_all();
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self, lane: usize) {
        self.journal.inject_proof_write_failure(lane);
    }

    /// A fenced owner cannot execute more work. Return commands that never
    /// reached a lane so the server can complete their waiting clients.
    pub fn reject_undispatched(&self, mut reject: impl FnMut(D)) {
        let mut pending: [Option<(F, Option<D>)>; SLOTS] = std::array::from_fn(|_| None);
        {
            let Ok(mut schedule) = self.schedule.lock() else {
                self.journal.fence();
                self.notify_all();
                return;
            };
            if self.journal.healthy().is_ok() {
                return;
            }
            schedule.closed = true;
            for (index, destination) in pending.iter_mut().enumerate() {
                let Some(entry) = &schedule.entries[index] else {
                    continue;
                };
                if matches!(
                    entry.phase,
                    super::Phase::Running | super::Phase::BarrierWaiting
                ) {
                    continue;
                }
                let receipt = entry.receipt;
                if let Ok(cancelled) = schedule.cancel(receipt) {
                    *destination = Some(cancelled);
                }
            }
            self.notify_all();
        }
        for (_, decision) in pending.into_iter().flatten() {
            if let Some(decision) = decision {
                reject(decision);
            }
        }
    }

    /// Called by a bounded background worker. Dispatches either 1 barrier or
    /// 1..=MAX_BATCH mutually non-conflicting mutations on one physical lane.
    /// Deliver returned outcomes to requesters after this function returns, once
    /// all footprints and the lane have been released.
    pub fn dispatch_batch<T>(
        &self,
        wait: Duration,
        run: impl FnOnce(Work<'_, D>) -> BatchOutcomes<T>,
    ) -> Result<Option<BatchOutcomes<T>>> {
        enum DispatchPlan<D> {
            Barrier(Receipt, D),
            Mutations(BatchItems<(Receipt, D)>),
        }

        let started = Instant::now();
        let (plan, lane) = {
            let mut schedule = self.lock()?;
            loop {
                self.journal.healthy()?;
                if schedule.closed && schedule.active == 0 {
                    return Ok(None);
                }
                if let Some(next_is_barrier) = schedule.next_is_barrier() {
                    if next_is_barrier {
                        if let Some((receipt, decision)) = schedule.take_barrier() {
                            break (DispatchPlan::Barrier(receipt, decision), None);
                        }
                    } else {
                        match self.journal.claim_lane() {
                            Ok((lane, free_slots)) => {
                                let mutations = schedule.take_mutation_batch(free_slots);
                                if !mutations.is_empty() {
                                    break (DispatchPlan::Mutations(mutations), Some(lane));
                                }
                                drop(lane);
                            }
                            Err(Error::ResourceExhausted(_)) => {
                                if let Some((receipt, decision)) = schedule.take_barrier() {
                                    break (DispatchPlan::Barrier(receipt, decision), None);
                                }
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
                let remaining = wait.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Ok(None);
                }
                schedule = self
                    .changed
                    .wait_timeout(schedule, remaining)
                    .map_err(|_| self.poisoned())?
                    .0;
            }
        };

        let mut receipts = [None; MAX_BATCH];
        let count = match &plan {
            DispatchPlan::Barrier(receipt, _) => {
                receipts[0] = Some(*receipt);
                1
            }
            DispatchPlan::Mutations(batch) => {
                for (idx, (receipt, _)) in batch.iter().enumerate() {
                    receipts[idx] = Some(*receipt);
                }
                batch.len()
            }
        };
        let mut unsettled = UnsettledBatch {
            executor: self,
            receipts,
            len: count,
            armed: true,
        };

        let is_mutation = lane.is_some();
        let published_mask = Cell::new(0u8);
        let attempted_mask = Cell::new(0u8);
        let work = match (plan, lane.as_ref()) {
            (DispatchPlan::Mutations(batch), Some(lane)) => Work::Mutations(
                batch,
                BatchPublication {
                    lane,
                    batch_len: count,
                    published_mask: &published_mask,
                    attempted_mask: &attempted_mask,
                    journal: &self.journal,
                },
            ),
            (DispatchPlan::Barrier(receipt, decision), None) => Work::Barrier(receipt, decision),
            _ => {
                return Err(Error::OutcomeUnknown(
                    "invalid approval dispatch state".into(),
                ));
            }
        };

        let mut outcomes = run(work);
        let valid_shape = outcomes.len() == count
            && outcomes
                .iter()
                .enumerate()
                .all(|(idx, (receipt, _))| Some(*receipt) == receipts[idx]);
        if !valid_shape {
            self.journal.fence();
            let mut failed = BatchOutcomes::new();
            for receipt in receipts[..count].iter().flatten() {
                failed.push((
                    *receipt,
                    Err(Error::OutcomeUnknown(
                        "approval worker returned mismatched batch outcomes".into(),
                    )),
                ));
            }
            return Ok(Some(failed));
        }

        let published = published_mask.get();
        let attempted = attempted_mask.get();
        if is_mutation {
            for idx in 0..count {
                let bit = 1u8 << idx;
                let was_published = published & bit != 0;
                match (&outcomes[idx].1, was_published) {
                    (Ok(_), false) => {
                        outcomes[idx].1 = Err(Error::Conflict(
                            "approval worker returned without publishing".into(),
                        ));
                    }
                    (Err(error), true) => {
                        let message = format!("worker failed after approval: {error}");
                        outcomes[idx].1 = Err(Error::OutcomeUnknown(message));
                        self.journal.fence();
                    }
                    (Err(Error::OutcomeUnknown(_)), false) => {
                        self.journal.fence();
                    }
                    _ => {}
                }
            }
        } else if matches!(outcomes[0].1, Err(Error::OutcomeUnknown(_))) {
            self.journal.fence();
        }

        if let Err(fence_error) = self.journal.healthy() {
            for idx in 0..count {
                let bit = 1u8 << idx;
                let uncertain_item =
                    !is_mutation || (attempted & bit != 0) || outcomes[idx].1.is_ok();
                if uncertain_item && !matches!(outcomes[idx].1, Err(Error::OutcomeUnknown(_))) {
                    outcomes[idx].1 = Err(Error::OutcomeUnknown(fence_error.to_string()));
                }
            }
            // Drop `unsettled` armed to fence queued successors and release all batch footprints.
            return Ok(Some(outcomes));
        }

        let mut footprints: [Option<F>; MAX_BATCH] = std::array::from_fn(|_| None);
        let mut schedule = self.lock()?;
        for (idx, receipt) in receipts[..count].iter().enumerate() {
            let receipt = receipt
                .ok_or_else(|| Error::OutcomeUnknown("missing approval batch receipt".into()))?;
            footprints[idx] = Some(schedule.finish(receipt)?);
        }
        // Release the lane and signal waiters under the same schedule lock.
        drop(lane);
        unsettled.armed = false;
        self.notify_all();
        drop(schedule);
        drop(footprints);
        Ok(Some(outcomes))
    }

    pub fn checkpoint<'store>(
        &'store self,
        maximum: usize,
        mut apply: impl FnMut(
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<Transaction<'store>>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        self.checkpoint_prepared(
            maximum,
            |_| Ok(()),
            |_, tx, payload, record, decision| {
                apply(tx, payload, record, decision).map(|tx| (tx, true))
            },
            retire,
        )
    }

    /// Capture prerequisites before entering COW. Returning `false` with the
    /// unchanged transaction commits the preceding records and leaves this one pending.
    pub fn checkpoint_prepared<'store, C>(
        &'store self,
        maximum: usize,
        prepare: impl FnOnce([u64; 2]) -> Result<C>,
        apply: impl FnMut(
            &C,
            Transaction<'store>,
            Payload<'_>,
            &Record,
            Decision<'_>,
        ) -> Result<(Transaction<'store>, bool)>,
        retire: impl FnOnce(&Checkpoint) -> Result<()>,
    ) -> Result<Checkpoint> {
        let result = self
            .journal
            .checkpoint_prepared(maximum, prepare, apply, retire);
        let _schedule = self.lock()?;
        self.notify_all();
        result
    }

    /// An exclusively borrowed executor cannot admit work while its Store is
    /// draining. Refuse to abandon queued, preparing, or uncheckpointed work.
    pub fn drain(&mut self, timeout: Duration) -> Result<u64> {
        self.require_checkpointed_idle()?;
        self.journal.store().drain(timeout)
    }

    /// Reclaim registered shared and historical payload spaces after the GC root commits.
    pub fn reclaim_segments(
        &self,
        maintenance: &crate::Maintenance<'_>,
        keep: &mut dyn FnMut(crate::Address) -> Result<bool>,
    ) -> Result<u64> {
        self.require_checkpointed_idle()?;
        maintenance.reclaim_journal_payloads(self.journal.store(), keep)
    }

    fn require_checkpointed_idle(&self) -> Result<()> {
        if self.lock()?.active != 0 {
            return Err(Error::Conflict(
                "shared GC requires an idle approval executor".into(),
            ));
        }
        self.journal.require_checkpointed()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Schedule<F, D, SLOTS>>> {
        self.schedule.lock().map_err(|_| self.poisoned())
    }

    fn notify_all(&self) {
        self.changed.notify_all();
        self.barrier_changed.notify_all();
    }

    fn poisoned(&self) -> Error {
        self.journal.fence();
        self.notify_all();
        Error::OutcomeUnknown("approval executor lost its schedule; reopen the Store".into())
    }
}

struct UnsettledBatch<'a, F, D, const SLOTS: usize> {
    executor: &'a Executor<F, D, SLOTS>,
    receipts: [Option<Receipt>; MAX_BATCH],
    len: usize,
    armed: bool,
}

impl<F, D, const SLOTS: usize> Drop for UnsettledBatch<'_, F, D, SLOTS> {
    fn drop(&mut self) {
        if self.armed {
            let mut footprints: [Option<Result<F>>; MAX_BATCH] = std::array::from_fn(|_| None);
            self.executor.journal.fence();
            let Ok(mut schedule) = self.executor.schedule.lock() else {
                self.executor.notify_all();
                return;
            };
            schedule.closed = true;
            for (idx, receipt) in self.receipts[..self.len].iter().enumerate() {
                if let Some(receipt) = receipt {
                    footprints[idx] = Some(schedule.finish(*receipt));
                }
            }
            self.executor.notify_all();
            drop(schedule);
            drop(footprints);
        }
    }
}

#[cfg(test)]
mod tests;
