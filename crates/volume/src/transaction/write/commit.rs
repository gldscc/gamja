use super::{
    Transaction,
    writer::{AppendedPageBudgetExceeded, Writer},
};
use crate::{
    Error, Result,
    fault::{WritePhase, must_fence},
    telemetry::Stage,
    tree::Mutation,
};
use std::sync::atomic::Ordering;

impl Transaction<'_> {
    fn apply_mutations(&mut self, borrowed: Option<&[Mutation<'_>]>, limit: usize) -> Result<()> {
        let count = borrowed.map_or_else(|| self.overlay.len(), <[_]>::len);
        if count == 0 {
            return Ok(());
        }
        let _scratch = crate::transaction::reserve_batch_scratch(&self.inner.budget, count)?;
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
            limit,
        };
        let updated = self.tree.apply_batch(&mut writer, mutations)?;
        self.dirty |= updated.root() != self.tree.root();
        self.tree = updated;
        Ok(())
    }
    pub fn commit(self) -> Result<u64> {
        self.commit_with_page_budget_error()
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    pub(super) fn commit_with_page_budget_error(self) -> Result<u64> {
        self.commit_batch(None)
    }

    pub(super) fn commit_with_replicated_page_budget(self) -> Result<u64> {
        self.commit_batch_with_page_budget(None, crate::budget::MAX_WRITE_BYTES)
    }

    pub(super) fn commit_writer_revocation(mut self) -> Result<u64> {
        if self.overlay.len() > 2
            || self.logical_bytes > crate::PAGE_BYTES
            || self.appended_bytes != 0
        {
            return Err(Error::InvalidArgument(
                "writer revocation requires bounded metadata edits".into(),
            ));
        }
        for mutation in self.overlay.mutations() {
            let Some(value) = mutation.value else {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata".into(),
                ));
            };
            if self
                .get_committed(mutation.key)?
                .is_none_or(|old| old.len() != value.len())
            {
                return Err(Error::InvalidArgument(
                    "writer revocation must replace existing metadata at the same size".into(),
                ));
            }
        }
        self.group.writer_revocation(true);
        self.commit()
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
        self.commit_batch(Some(mutations))
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    pub(in crate::transaction) fn commit_overlay_batch(
        mut self,
        mutations: &[Mutation<'_>],
    ) -> Result<u64> {
        let bytes = mutations
            .iter()
            .try_fold(self.logical_bytes, |sum, mutation| {
                sum.checked_add(mutation.key.len())
                    .and_then(|n| n.checked_add(mutation.value.map_or(0, <[u8]>::len)))
                    .ok_or_else(crate::budget::exhausted)
            })?;
        self.operations = self
            .operations
            .checked_add(mutations.len())
            .ok_or_else(crate::budget::exhausted)?;
        self.logical_bytes = bytes;
        self.commit_batch(Some(mutations))
            .map_err(AppendedPageBudgetExceeded::into_resource_exhausted)
    }

    fn commit_batch(self, borrowed: Option<&[Mutation<'_>]>) -> Result<u64> {
        let limit = self.limits().max_write_bytes;
        self.commit_batch_with_page_budget(borrowed, limit)
    }

    fn commit_batch_with_page_budget(
        self,
        borrowed: Option<&[Mutation<'_>]>,
        limit: usize,
    ) -> Result<u64> {
        let started = std::time::Instant::now();
        let inner = self.inner;
        let bytes = self.logical_bytes as u64;
        let result = self.commit_measured(borrowed, limit);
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
    fn commit_measured(mut self, borrowed: Option<&[Mutation<'_>]>, limit: usize) -> Result<u64> {
        if self.failed {
            self.rollback()?;
            return Err(Error::Conflict(
                "failed raw transaction cannot commit".into(),
            ));
        }
        let inner = self.inner;
        if let Err(error) = inner.metrics.commit.measure(Stage::OverlayApply, || {
            self.apply_mutations(borrowed, limit)
        }) {
            // Applying mutations writes uncommitted tree pages; nothing is published
            // until `commit_app_data`, and the rollback below discards them.
            let fence = AppendedPageBudgetExceeded::from_error(&error).is_none()
                && must_fence(&error, WritePhase::Staged);
            let rollback = self.rollback();
            if fence {
                self.inner.fenced.store(true, Ordering::Release);
            }
            rollback?;
            return Err(error);
        }
        if !self.dirty {
            self.closed = true;
            self.commit_guards.disarm_all();
            return Ok(self.group.generation());
        }
        self.closed = true;
        let result = self.group.commit_app_data(self.tree.root());
        let own_mutations;
        let mutations = match borrowed {
            Some(mutations) => mutations,
            None => {
                own_mutations = self.overlay.mutations();
                &own_mutations
            }
        };
        let committed =
            self.inner
                .finish_online_commit(&self.group, result, Some((self.tree, mutations)));
        if committed.is_ok() || matches!(committed, Err(Error::OutcomeUnknown(_))) {
            self.commit_guards.disarm_all();
        }
        committed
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
#[cfg(test)]
mod page_budget_tests;

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.group.writer_revocation(false);
        let _ = self.rollback();
        if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
        }
    }
}
