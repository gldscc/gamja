use std::{collections::BTreeMap, sync::atomic::Ordering};

use super::{DEFAULT_FLUSH_WAIT, DeltaOverlayState, OverlayFlushStats};
use crate::{
    Error, Limits, Result,
    device::Group,
    transaction::{Store, reserve_working},
    tree::{self, Mutation, Tree},
};

/// Stream `entries` into a reusable bounded `Mutation` chunk buffer to avoid allocating a full-map `Vec`.
fn for_each_mutation_chunk<'a>(
    entries: &'a BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    max_chunk_ops: usize,
    max_chunk_bytes: usize,
    mut flush_chunk: impl FnMut(&[Mutation<'a>]) -> Result<()>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let mut chunk: Vec<Mutation<'a>> = Vec::with_capacity(entries.len().min(max_chunk_ops));
    let mut chunk_bytes = 0usize;
    for (key, value) in entries {
        let value = value.as_deref();
        let entry_bytes = key.len() + value.map_or(0, <[u8]>::len);
        if !chunk.is_empty()
            && (chunk.len() >= max_chunk_ops || chunk_bytes + entry_bytes > max_chunk_bytes)
        {
            flush_chunk(&chunk)?;
            chunk.clear();
            chunk_bytes = 0;
        }
        chunk.push(Mutation {
            key: key.as_slice(),
            value,
        });
        chunk_bytes += entry_bytes;
    }
    if !chunk.is_empty() {
        flush_chunk(&chunk)?;
    }
    Ok(())
}

/// Apply recovered overlay mutations directly into `Group` during `Store::new` startup.
pub(super) fn flush_recovered_into_group(
    group: &mut Group,
    limits: &Limits,
    entries: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let max_chunk_bytes =
        (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
    let max_chunk_ops = ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024)
        .max(1)
        .min(limits.max_write_operations.max(1));

    let mut tree = Tree::new(group.root());
    for_each_mutation_chunk(entries, max_chunk_ops, max_chunk_bytes, |chunk| {
        let updated = tree.apply_batch(group, chunk)?;
        if updated.root() != tree.root() {
            group.commit_app_data(updated.root())?;
            tree = updated;
        }
        Ok(())
    })
}

impl Store {
    pub fn flush_delta_overlay(&self) -> Result<OverlayFlushStats> {
        if self.is_fenced() {
            return Err(super::fenced());
        }
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        self.flush_overlay_state(&mut state)
    }

    pub(crate) fn flush_delta_overlay_if_pending(&self, nonblocking: bool) -> Result<()> {
        if !self.inner.delta_overlay.has_pending() {
            return Ok(());
        }
        if nonblocking {
            let Some(mut state) = self.inner.delta_overlay.try_lock_state(&self.inner)? else {
                return Err(Error::ResourceExhausted("raw writer is busy".to_owned()));
            };
            if !state.entries.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        } else {
            let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if !state.entries.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        }
        Ok(())
    }

    /// Flush any pending delta overlay once `Store::drain` has closed admission and waited idle.
    pub(crate) fn flush_delta_overlay_drained(&self) -> Result<()> {
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        if state.entries.is_empty() {
            return Ok(());
        }
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        flush_recovered_into_group(&mut group, self.limits(), &state.entries)?;
        state.clear_after_flush()?;
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(0, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(0, Ordering::Release);
        Ok(())
    }

    pub(super) fn flush_overlay_state(
        &self,
        state: &mut DeltaOverlayState,
    ) -> Result<OverlayFlushStats> {
        if state.entries.is_empty() {
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }
        let flushed_ops = state.entries.len();
        let flushed_bytes = state.charged;
        let generation = self.commit_overlay_entries(&state.entries)?;
        state.clear_after_flush()?;
        self.inner
            .delta_overlay
            .published
            .store(state.rebuild_snapshot());
        self.inner
            .delta_overlay
            .pending_count
            .store(0, Ordering::Release);
        self.inner
            .delta_overlay
            .pending_bytes
            .store(0, Ordering::Release);
        Ok(OverlayFlushStats {
            flushed_ops,
            flushed_bytes,
            generation,
        })
    }

    fn commit_overlay_entries(&self, entries: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Result<u64> {
        let limits = self.limits();
        let max_chunk_bytes =
            (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
        let max_chunk_ops =
            ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024).max(1);

        let mut last_generation = self.generation()?;
        for_each_mutation_chunk(entries, max_chunk_ops, max_chunk_bytes, |chunk| {
            let tx = self.begin_write_for_overlay_flush(DEFAULT_FLUSH_WAIT)?;
            last_generation = tx.commit_overlay_batch(chunk)?;
            Ok(())
        })?;
        Ok(last_generation)
    }
}
