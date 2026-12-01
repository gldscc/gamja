//! Inline conflict barrier guard that holds a footprint without occupying a dispatch worker.

use std::time::Duration;

use super::super::{Access, Receipt, check_footprint};
use super::Executor;
use crate::{Error, Result};

const BARRIER_POLL: Duration = Duration::from_millis(50);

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

impl<F, D, const SLOTS: usize> Executor<F, D, SLOTS> {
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
}
