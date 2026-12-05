use super::super::{
    Admission, Kind, LOCK_LEVEL_ADMISSION, Permit, Store, fenced, lock_error, reserve_working,
};
use super::Transaction;
use crate::{Error, Result, telemetry::Stage, tree::Tree};
use model::{
    OrderedMutexGuard,
    io::trace::{self, Stage as RequestStage},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

fn trace_wait(stage: RequestStage) -> Option<trace::Span> {
    if trace::enabled() {
        trace::current().map(|trace| trace.span(stage))
    } else {
        None
    }
}
impl Store {
    pub fn begin_write(&self) -> Result<Transaction<'_>> {
        self.flush_delta_overlay_if_pending(true)?;
        self.begin_write_direct()
    }

    /// Waits for bounded writer admission on the physical CoW `Transaction` path.
    ///
    /// Pure KV mutations MUST use [`Store::commit_kv_ops`], reserving `begin_write_wait` /
    /// [`Store::transaction_wait`] for physical extent appends (`append_bytes`), DDL, and atomic
    /// read-modify-write CoW transactions.
    pub fn begin_write_wait(&self, timeout: Duration) -> Result<Transaction<'_>> {
        self.flush_delta_overlay_if_pending(false)?;
        self.begin_write_wait_direct(timeout)
    }

    pub(in crate::transaction) fn begin_write_for_overlay_flush(
        &self,
        timeout: Duration,
    ) -> Result<Transaction<'_>> {
        self.begin_write_wait_direct(timeout)
    }

    fn begin_write_direct(&self) -> Result<Transaction<'_>> {
        let trace = trace_wait(RequestStage::CommitQueue);
        let permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || self.admit(Kind::Writer))?;
        drop(trace);
        self.write_with_permit(permit)
    }

    fn begin_write_wait_direct(&self, timeout: Duration) -> Result<Transaction<'_>> {
        let trace = trace_wait(RequestStage::CommitQueue);
        let queued = super::super::queue::probe::now();
        let mut permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || self.wait_writer_permit(timeout))?;
        if let Some((probe, queued)) = permit._local.writer.as_mut().zip(queued) {
            probe.queued_ns = queued;
        }
        drop(trace);
        self.write_with_permit(permit)
    }

    pub(in crate::transaction) fn wait_writer_permit(&self, timeout: Duration) -> Result<Permit> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("writer timeout overflow".into()))?;
        let waiting = self.inner.reserve(1024, crate::budget::Class::General)?;
        let mut admission = self.inner.lock_admission()?;
        if admission.queue.is_some() {
            return self.wait_queued_writer(admission, deadline);
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if admission.writers == 0 {
            admission.writers = 1;
            drop(admission);
            drop(waiting);
            return Ok(Permit::new(self.inner.clone(), Kind::Writer));
        }
        if admission.waiters + admission.journal_waiters >= self.limits().max_write_waiters {
            return Err(Store::raw_writer_contention(Store::RAW_WRITER_WAITER_LIMIT));
        }
        admission.waiters += 1;
        loop {
            let error = if admission.is_closed() {
                Some(Error::ResourceExhausted("raw store is draining".into()))
            } else if self.is_fenced() {
                Some(fenced())
            } else {
                None
            };
            if let Some(error) = error {
                admission.waiters -= 1;
                self.inner.changed.notify_all();
                return Err(error);
            }
            if admission.writers == 0 {
                admission.waiters -= 1;
                admission.writers = 1;
                self.inner.changed.notify_all();
                drop(admission);
                drop(waiting);
                return Ok(Permit::new(self.inner.clone(), Kind::Writer));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                admission.waiters -= 1;
                self.inner.changed.notify_all();
                return Err(Store::raw_writer_contention(
                    Store::RAW_WRITER_WAIT_TIMED_OUT,
                ));
            }
            let waited = admission
                .wait_timeout(&self.inner.changed, remaining)
                .map_err(|_| {
                    self.inner.fenced.store(true, Ordering::Release);
                    lock_error()
                })?;
            admission = waited.0;
        }
    }

    fn wait_queued_writer(
        &self,
        mut admission: OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>,
        deadline: Instant,
    ) -> Result<Permit> {
        let class = model::io::current();
        let waiting = admission.waiters;
        let limit = self
            .limits()
            .max_write_waiters
            .saturating_sub(admission.journal_waiters);
        let immediately = admission.writers == 0 && waiting == 0;
        let fenced_before_admission = self.is_fenced();
        let draining = admission.is_closed();
        let Some(queue) = admission.queue.as_mut() else {
            return Err(Error::Conflict("writer commit queue is not enabled".into()));
        };
        if fenced_before_admission || draining {
            queue.deny(class);
            return Err(if fenced_before_admission {
                fenced()
            } else {
                Error::ResourceExhausted("raw store is draining".into())
            });
        }
        if immediately {
            queue.start(class);
            admission.writers = 1;
        } else {
            let ticket = queue.push(class, waiting, limit, Store::RAW_WRITER_WAITER_LIMIT)?;
            let began = Instant::now();
            admission.waiters += 1;
            let result = loop {
                if admission.is_closed() {
                    break Err(Error::ResourceExhausted("raw store is draining".into()));
                }
                if self.is_fenced() {
                    break Err(fenced());
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break Err(Store::raw_writer_contention(
                        Store::RAW_WRITER_WAIT_TIMED_OUT,
                    ));
                }
                if admission.writers == 0
                    && admission
                        .queue
                        .as_ref()
                        .is_some_and(|queue| queue.is_next(ticket))
                {
                    break Ok(());
                }
                admission = admission
                    .wait_timeout(&self.inner.changed, remaining)
                    .map_err(|_| {
                        self.inner.fenced.store(true, Ordering::Release);
                        lock_error()
                    })?
                    .0;
            };
            admission.waiters -= 1;
            if let Some(queue) = admission.queue.as_mut() {
                queue.finish(ticket, began.elapsed(), result.is_ok());
            }
            if let Err(error) = result {
                self.inner.changed.notify_all();
                return Err(error);
            }
            admission.writers = 1;
        }
        Ok(Permit::new(self.inner.clone(), Kind::Writer))
    }

    fn write_with_permit(&self, permit: Permit) -> Result<Transaction<'_>> {
        let working = reserve_working(&self.inner)?;
        let group = self
            .inner
            .metrics
            .commit
            .measure(Stage::GroupMutexWait, || {
                let _wait = trace_wait(RequestStage::GroupMutexWait);
                self.inner.lock_group()
            })?;
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        let tree = Tree::new(group.root());
        Ok(Transaction {
            group,
            inner: &self.inner,
            tree,
            overlay: super::overlay::Overlay::new(&self.inner)?,
            operations: 0,
            logical_bytes: 0,
            appended_bytes: 0,
            dirty: false,
            failed: false,
            closed: false,
            _working: working,
            _permit: permit,
        })
    }

    pub fn transaction<T>(
        &self,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(self.begin_write()?, operation, Transaction::commit)
    }

    /// Waits for bounded writer admission, then runs the callback exactly once.
    /// Commit errors, including uncertain publication, are never retried.
    ///
    /// Pure KV mutations MUST use [`Store::commit_kv_ops`], reserving `transaction_wait` for
    /// physical extent appends (`append_bytes`), DDL, and atomic read-modify-write CoW
    /// transactions.
    pub fn transaction_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(
            self.begin_write_wait(timeout)?,
            operation,
            Transaction::commit,
        )
    }

    /// Commit an authorized writer revocation using the same writer and durable root
    /// publication. Only bounded, same-sized replacements of existing rows may use
    /// the reserve. No payload pages or checkpoint can be staged by this operation.
    pub fn transaction_writer_revocation_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(
            self.begin_write_wait(timeout)?,
            operation,
            Transaction::commit_writer_revocation,
        )
    }

    fn finish_transaction<'a, T>(
        mut transaction: Transaction<'a>,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
        commit: impl FnOnce(Transaction<'a>) -> Result<u64>,
    ) -> Result<T> {
        match catch_unwind(AssertUnwindSafe(|| operation(&mut transaction))) {
            Ok(Ok(result)) => {
                commit(transaction)?;
                Ok(result)
            }
            Ok(Err(error)) => {
                transaction.abort()?;
                Err(error)
            }
            Err(payload) => {
                drop(transaction);
                resume_unwind(payload)
            }
        }
    }
}
