use super::{Transaction, writer::Writer};
use crate::{
    Error, Result,
    budget::Class,
    telemetry::Stage,
    tree::{self, Tree},
};
use std::sync::atomic::Ordering;

#[cfg(test)]
mod derived_tests;

enum Publication {
    Durable,
    #[cfg(test)]
    Replayable,
}

impl Transaction<'_> {
    fn apply_mutations(&mut self) -> Result<()> {
        let count = self.overlay.len();
        if count == 0 {
            return Ok(());
        }
        let additional = Tree::batch_working_bytes(count)?
            .checked_sub(tree::WORKING_BYTES)
            .ok_or_else(crate::budget::exhausted)?;
        let _scratch = self.inner.reserve(additional, Class::General)?;
        let mutations = self.overlay.mutations();
        let committed = self.group.snapshot_reader()?;
        let mut writer = Writer {
            group: &mut self.group,
            committed,
            inner: self.inner,
            appended: &mut self.appended_bytes,
            limit: self.inner.budget.limits().max_write_bytes,
        };
        let updated = self.tree.apply_batch(&mut writer, &mutations)?;
        self.dirty |= updated.root() != self.tree.root();
        self.tree = updated;
        Ok(())
    }
    pub fn commit(self) -> Result<u64> {
        self.commit_batch(Publication::Durable)
    }

    /// Test-only staging of metadata already accepted by another durable journal.
    #[cfg(test)]
    pub(crate) fn derive_replayable(self) -> Result<u64> {
        self.commit_batch(Publication::Replayable)
    }

    fn commit_batch(self, publication: Publication) -> Result<u64> {
        let started = std::time::Instant::now();
        let inner = self.inner;
        let bytes = self.logical_bytes as u64;
        let result = self.commit_measured(publication);
        let elapsed = started.elapsed();
        inner
            .metrics
            .commit
            .observe(Stage::TransactionCommit, elapsed, result.is_err());
        inner.metrics.observe(
            true,
            if result.is_ok() { bytes } else { 0 },
            elapsed,
            result.is_err(),
        );
        result
    }
    fn commit_measured(mut self, publication: Publication) -> Result<u64> {
        if self.failed {
            self.rollback()?;
            return Err(Error::Conflict(
                "failed raw transaction cannot commit".into(),
            ));
        }
        #[cfg(test)]
        if matches!(publication, Publication::Replayable) {
            self.group.require_certified()?;
        }
        let inner = self.inner;
        if let Err(error) = inner
            .metrics
            .commit
            .measure(Stage::OverlayApply, || self.apply_mutations())
        {
            let fence = matches!(
                error,
                Error::Io(_) | Error::Corruption(_) | Error::OutcomeUnknown(_)
            );
            let rollback = self.rollback();
            if fence {
                self.inner.fenced.store(true, Ordering::Release);
            }
            rollback?;
            return Err(error);
        }
        if !self.dirty {
            self.closed = true;
            return Ok(self.group.generation());
        }
        self.closed = true;
        let result = match publication {
            Publication::Durable => self.group.commit_app_data(self.tree.root()),
            #[cfg(test)]
            Publication::Replayable => self.group.derive_replayable_root(self.tree.root()),
        };
        self.inner.finish_online_commit(&self.group, result)
    }

    pub fn abort(mut self) -> Result<()> {
        self.rollback()
    }
    fn rollback(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        match self.group.rollback_uncommitted() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.inner.fenced.store(true, Ordering::Release);
                Err(error)
            }
        }
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        let _ = self.rollback();
        if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
        }
    }
}
