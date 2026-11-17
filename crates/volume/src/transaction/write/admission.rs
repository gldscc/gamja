use super::super::{Kind, Permit, Store, fenced, lock_error, reserve_working};
use super::Transaction;
use crate::{Error, Result, telemetry::Stage, tree::Tree};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
impl Store {
    pub fn begin_write(&self) -> Result<Transaction<'_>> {
        let permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || self.admit(Kind::Writer))?;
        self.write_with_permit(permit)
    }

    pub fn begin_write_wait(&self, timeout: Duration) -> Result<Transaction<'_>> {
        let permit = self
            .inner
            .metrics
            .commit
            .measure(Stage::WriterAdmission, || self.wait_writer_permit(timeout))?;
        self.write_with_permit(permit)
    }

    fn wait_writer_permit(&self, timeout: Duration) -> Result<Permit> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(Error::InvalidArgument("writer timeout overflow"))?;
        let waiting = self.inner.reserve(1024, crate::budget::Class::General)?;
        let mut admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.draining {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        if admission.writers == 0 {
            admission.writers = 1;
            drop(admission);
            drop(waiting);
            return Ok(Permit {
                inner: self.inner.clone(),
                kind: Kind::Writer,
            });
        }
        if admission.waiters >= self.limits().max_write_waiters {
            return Err(Error::ResourceExhausted(
                "raw writer waiter limit reached".to_owned(),
            ));
        }
        admission.waiters += 1;
        loop {
            let error = if admission.draining {
                Some(Error::ResourceExhausted("raw store is draining".to_owned()))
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
                return Ok(Permit {
                    inner: self.inner.clone(),
                    kind: Kind::Writer,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                admission.waiters -= 1;
                self.inner.changed.notify_all();
                return Err(Error::ResourceExhausted(
                    "raw writer wait timed out".to_owned(),
                ));
            }
            let waited = self
                .inner
                .changed
                .wait_timeout(admission, remaining)
                .unwrap_or_else(|error| error.into_inner());
            admission = waited.0;
        }
    }

    fn write_with_permit(&self, permit: Permit) -> Result<Transaction<'_>> {
        let working = reserve_working(&self.inner)?;
        let group = self
            .inner
            .metrics
            .commit
            .measure(Stage::GroupMutexWait, || {
                self.inner.group.lock().map_err(|_| lock_error())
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
        Self::finish_transaction(self.begin_write()?, operation)
    }

    /// Waits for bounded writer admission, then runs the callback exactly once.
    /// Commit errors, including uncertain publication, are never retried.
    pub fn transaction_wait<T>(
        &self,
        timeout: Duration,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        Self::finish_transaction(self.begin_write_wait(timeout)?, operation)
    }

    fn finish_transaction<T>(
        mut transaction: Transaction<'_>,
        operation: impl FnOnce(&mut Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        match catch_unwind(AssertUnwindSafe(|| operation(&mut transaction))) {
            Ok(Ok(result)) => {
                transaction.commit()?;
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
