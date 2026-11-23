use super::{Transaction, writer::Writer};
use crate::{
    Error, Result,
    budget::Class,
    telemetry::Stage,
    tree::{self, Mutation, Tree},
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
    fn apply_mutations(&mut self, borrowed: Option<&[Mutation<'_>]>) -> Result<()> {
        let count = borrowed.map_or_else(|| self.overlay.len(), <[_]>::len);
        if count == 0 {
            return Ok(());
        }
        let additional = Tree::batch_working_bytes(count)?
            .checked_sub(tree::WORKING_BYTES)
            .ok_or_else(crate::budget::exhausted)?;
        let _scratch = self.inner.reserve(additional, Class::General)?;
        let own;
        let mutations = match borrowed {
            Some(mutations) => mutations,
            None => {
                own = self.overlay.mutations();
                &own
            }
        };
        let committed = self.group.snapshot_reader()?;
        let mut writer = Writer {
            group: &mut self.group,
            committed,
            inner: self.inner,
            appended: &mut self.appended_bytes,
            limit: self.inner.budget.limits().max_write_bytes,
        };
        let updated = self.tree.apply_batch(&mut writer, mutations)?;
        self.dirty |= updated.root() != self.tree.root();
        self.tree = updated;
        Ok(())
    }
    pub fn commit(self) -> Result<u64> {
        self.commit_batch(None, Publication::Durable)
    }

    pub(super) fn commit_writer_revocation(mut self) -> Result<u64> {
        if self.overlay.len() > 2
            || self.logical_bytes > crate::PAGE_BYTES
            || self.appended_bytes != 0
            || self.checkpoint.is_some()
        {
            return Err(Error::InvalidArgument(
                "writer revocation requires bounded metadata edits",
            ));
        }
        for mutation in self.overlay.mutations() {
            let Some(value) = mutation.value else {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata",
                ));
            };
            if self
                .get_committed(mutation.key)?
                .is_none_or(|old| old.len() != value.len())
            {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata at the same size",
                ));
            }
        }
        self.group.writer_revocation(true);
        self.commit()
    }

    /// Test-only staging of metadata already accepted by another durable journal.
    #[cfg(test)]
    pub(crate) fn derive_replayable(self) -> Result<u64> {
        self.commit_batch(None, Publication::Replayable)
    }

    /// The owner holds the input's Store reservation until this fresh writer finishes.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(crate) fn commit_sorted(self, mutations: &[Mutation<'_>]) -> Result<u64> {
        self.commit_sorted_if(mutations, |_| Ok(true))
    }

    /// Check the committed base under the same writer before applying borrowed edits.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(crate) fn commit_sorted_with_check(
        self,
        mutations: &[Mutation<'_>],
        check: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<Option<crate::Value>>) -> Result<()>,
    ) -> Result<u64> {
        self.commit_sorted_if(mutations, |get| {
            check(get)?;
            Ok(true)
        })
    }

    /// Check a fresh writer's committed base and apply the reserved, sorted edits
    /// only when the check returns true. The caller holds a Store reservation that
    /// covers the borrowed input. A false result leaves the durable root alone.
    pub fn commit_sorted_if(
        mut self,
        mutations: &[Mutation<'_>],
        check: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<Option<crate::Value>>) -> Result<bool>,
    ) -> Result<u64> {
        if self.operations != 0 {
            return Err(Error::Conflict(
                "sorted commit requires a fresh writer".into(),
            ));
        }
        if !check(&mut |key| self.get(key))? {
            return self.commit();
        }
        let bytes = mutations
            .iter()
            .try_fold(self.logical_bytes, |sum, mutation| {
                sum.checked_add(mutation.key.len())
                    .and_then(|n| n.checked_add(mutation.value.map_or(0, <[u8]>::len)))
                    .ok_or_else(crate::budget::exhausted)
            })?;
        let cost = crate::budget::WriteCost {
            operations: self
                .operations
                .checked_add(mutations.len())
                .ok_or_else(crate::budget::exhausted)?,
            bytes,
        };
        cost.check(self.limits().write_limit())?;
        self.operations = cost.operations;
        self.logical_bytes = cost.bytes;
        self.commit_batch(Some(mutations), Publication::Durable)
    }

    fn commit_batch(
        mut self,
        borrowed: Option<&[Mutation<'_>]>,
        publication: Publication,
    ) -> Result<u64> {
        let started = std::time::Instant::now();
        let inner = self.inner;
        let bytes = self.logical_bytes as u64;
        let checkpoint = self.checkpoint.take();
        let durable = matches!(publication, Publication::Durable);
        let result = self.commit_measured(borrowed, publication);
        if result.is_ok()
            && durable
            && let Some(checkpoint) = checkpoint
        {
            checkpoint.committed.store(true, Ordering::Release);
        }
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
    fn commit_measured(
        mut self,
        borrowed: Option<&[Mutation<'_>]>,
        publication: Publication,
    ) -> Result<u64> {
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
            .measure(Stage::OverlayApply, || self.apply_mutations(borrowed))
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
        self.group.writer_revocation(false);
        let _ = self.rollback();
        if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
        }
    }
}
