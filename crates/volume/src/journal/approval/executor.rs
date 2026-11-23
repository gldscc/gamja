//! Bounded dispatch from admission through durable publication and projection.
use super::{
    Access, ApprovalJournal, Checkpoint, Decision, Payload, PendingStatus, Receipt, Schedule,
    check_footprint, replay::Lane,
};
use crate::{
    Error, Result, Transaction,
    budget::MemoryLease,
    journal::{Append, PublishedRecord, Record, Shard},
};
use std::{
    cell::Cell,
    sync::{Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const BARRIER_POLL: Duration = Duration::from_millis(50);

/// One worker owns a dispatched command until its outcome is settled.
pub enum Work<'a, D> {
    Barrier(D),
    Mutation(D, Publication<'a>),
}

/// A single-use reservation for one physical approval stream.
pub struct Publication<'a> {
    lane: &'a Lane<'a>,
    visible: &'a Cell<bool>,
    journal: &'a ApprovalJournal,
}

impl Publication<'_> {
    pub fn belongs_to(&self, store: &crate::Store) -> bool {
        std::ptr::eq(self.journal.store(), store)
    }

    /// Derive the identity for the next approval while this lane is reserved.
    pub fn operation_id(&self, part: u8) -> Result<u128> {
        self.lane.operation_id(part)
    }

    /// The epoch check runs after staging and immediately before signing the
    /// decision. The request's footprint must cover any transition that can
    /// invalidate its epoch.
    pub fn approve(
        self,
        encoded: &mut [u8],
        stage: impl for<'s> FnOnce(&'s Shard) -> Result<Append<'s>>,
        validate_epoch: impl FnOnce() -> Result<u64>,
        project: impl FnOnce(Payload<'_>, &Record) -> Result<()>,
    ) -> Result<(usize, PublishedRecord)> {
        let result = self.lane.approve(encoded, stage, validate_epoch, project);
        self.visible.set(result.is_ok());
        if matches!(result, Err(Error::OutcomeUnknown(_))) {
            self.journal.fence();
        }
        result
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
        let mut schedule = match self.executor.schedule.lock() {
            Ok(schedule) => schedule,
            Err(poisoned) => {
                self.executor.journal.fence();
                poisoned.into_inner()
            }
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

    /// A fenced owner cannot execute more work. Return commands that never
    /// reached a lane so the server can complete their waiting clients.
    pub fn reject_undispatched(&self, mut reject: impl FnMut(D)) {
        let mut pending: [Option<(F, Option<D>)>; SLOTS] = std::array::from_fn(|_| None);
        {
            let mut schedule = self
                .schedule
                .lock()
                .unwrap_or_else(|error| error.into_inner());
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
                *destination = Some(
                    schedule
                        .cancel(receipt)
                        .expect("registered undispatched receipt"),
                );
            }
            self.notify_all();
        }
        for (_, decision) in pending.into_iter().flatten() {
            if let Some(decision) = decision {
                reject(decision);
            }
        }
    }

    /// Called by a bounded background worker. The callback runs without the
    /// schedule lock. Deliver the returned result to the requester after this
    /// function returns, when its footprint has been settled.
    pub fn dispatch<T>(
        &self,
        wait: Duration,
        run: impl FnOnce(Receipt, Work<'_, D>) -> Result<T>,
    ) -> Result<Option<(Receipt, Result<T>)>> {
        let started = Instant::now();
        let (receipt, decision, lane) = {
            let mut schedule = self.lock()?;
            loop {
                self.journal.healthy()?;
                if schedule.closed && schedule.active == 0 {
                    return Ok(None);
                }
                if schedule.ready != 0 {
                    let lane = if schedule.ready & !schedule.barriers != 0 {
                        match self.journal.claim_lane() {
                            Ok(lane) => Some(lane),
                            Err(Error::ResourceExhausted(_)) => None,
                            Err(error) => return Err(error),
                        }
                    } else {
                        None
                    };
                    if let Some((receipt, decision, barrier)) =
                        schedule.take_dispatchable(lane.is_some())
                    {
                        break (receipt, decision, if barrier { None } else { lane });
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

        let mut unsettled = Unsettled {
            executor: self,
            receipt,
            armed: true,
        };
        let mutation = lane.is_some();
        let visible = Cell::new(false);
        let work = match lane.as_ref() {
            Some(lane) => Work::Mutation(
                decision,
                Publication {
                    lane,
                    visible: &visible,
                    journal: &self.journal,
                },
            ),
            None => Work::Barrier(decision),
        };
        let mut outcome = run(receipt, work);
        if let Err(error) = self.journal.healthy() {
            outcome = Err(error);
        } else if mutation {
            match (&outcome, visible.get()) {
                (Ok(_), false) => {
                    outcome = Err(Error::Conflict(
                        "approval worker returned without publishing".into(),
                    ));
                }
                (Err(error), true) => {
                    outcome = Err(Error::OutcomeUnknown(format!(
                        "worker failed after approval: {error}"
                    )));
                }
                _ => {}
            }
        }
        if matches!(outcome, Err(Error::OutcomeUnknown(_))) {
            // Drop the guard to fence queued successors before returning.
            return Ok(Some((receipt, outcome)));
        }
        let mut schedule = self.lock()?;
        let footprint = schedule.finish(receipt)?;
        // Release the lane and signal waiters with the same schedule lock.
        drop(lane);
        unsettled.armed = false;
        self.notify_all();
        drop(schedule);
        drop(footprint);
        Ok(Some((receipt, outcome)))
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

struct Unsettled<'a, F, D, const SLOTS: usize> {
    executor: &'a Executor<F, D, SLOTS>,
    receipt: Receipt,
    armed: bool,
}

impl<F, D, const SLOTS: usize> Drop for Unsettled<'_, F, D, SLOTS> {
    fn drop(&mut self) {
        if self.armed {
            let mut schedule = self
                .executor
                .schedule
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            self.executor.journal.fence();
            schedule.closed = true;
            let footprint = schedule.finish(self.receipt);
            self.executor.notify_all();
            drop(schedule);
            drop(footprint);
        }
    }
}

#[cfg(test)]
mod tests;
