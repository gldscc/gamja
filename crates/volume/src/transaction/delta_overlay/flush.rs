use std::{
    collections::{BTreeMap, btree_map::Iter},
    sync::{Arc, atomic::Ordering},
};

use super::{DEFAULT_FLUSH_WAIT, DeltaOverlayState, OverlayEntry, OverlayFlushStats, OverlayMap};
use crate::{
    Error, Limits, Result,
    device::Group,
    transaction::{Store, reserve_working},
    tree::{self, Mutation, Tree},
};

struct MergedOverlayIter<'a> {
    base: Iter<'a, Arc<[u8]>, Option<Arc<[u8]>>>,
    delta: Iter<'a, Arc<[u8]>, Option<Arc<[u8]>>>,
    base_next: Option<OverlayEntry<'a>>,
    delta_next: Option<OverlayEntry<'a>>,
}

impl<'a> MergedOverlayIter<'a> {
    fn new(base: &'a OverlayMap, delta: &'a OverlayMap) -> Self {
        let mut base_iter = base.iter();
        let mut delta_iter = delta.iter();
        let base_next = base_iter.next();
        let delta_next = delta_iter.next();
        Self {
            base: base_iter,
            delta: delta_iter,
            base_next,
            delta_next,
        }
    }
}

impl<'a> Iterator for MergedOverlayIter<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        match (self.base_next, self.delta_next) {
            (None, None) => None,
            (Some((bk, bv)), None) => {
                self.base_next = self.base.next();
                Some((bk.as_ref(), bv.as_deref()))
            }
            (None, Some((dk, dv))) => {
                self.delta_next = self.delta.next();
                Some((dk.as_ref(), dv.as_deref()))
            }
            (Some((bk, bv)), Some((dk, dv))) => match bk.cmp(dk) {
                std::cmp::Ordering::Equal => {
                    // `delta` overrides `base` for the same key.
                    self.base_next = self.base.next();
                    self.delta_next = self.delta.next();
                    Some((dk.as_ref(), dv.as_deref()))
                }
                std::cmp::Ordering::Less => {
                    self.base_next = self.base.next();
                    Some((bk.as_ref(), bv.as_deref()))
                }
                std::cmp::Ordering::Greater => {
                    self.delta_next = self.delta.next();
                    Some((dk.as_ref(), dv.as_deref()))
                }
            },
        }
    }
}

/// Stream sorted overlay entries into a reusable bounded `Mutation` chunk buffer to avoid
/// materializing a third merged map or copying payload bytes.
fn for_each_mutation_chunk<'a>(
    entries: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>,
    hint_len: usize,
    max_chunk_ops: usize,
    max_chunk_bytes: usize,
    mut flush_chunk: impl FnMut(&[Mutation<'a>]) -> Result<()>,
) -> Result<()> {
    if hint_len == 0 {
        return Ok(());
    }
    let mut chunk: Vec<Mutation<'a>> = Vec::with_capacity(hint_len.min(max_chunk_ops));
    let mut chunk_bytes = 0usize;
    for (key, value) in entries {
        let entry_bytes = key.len() + value.map_or(0, <[u8]>::len);
        if !chunk.is_empty()
            && (chunk.len() >= max_chunk_ops || chunk_bytes + entry_bytes > max_chunk_bytes)
        {
            flush_chunk(&chunk)?;
            chunk.clear();
            chunk_bytes = 0;
        }
        chunk.push(Mutation { key, value });
        chunk_bytes += entry_bytes;
    }
    if !chunk.is_empty() {
        flush_chunk(&chunk)?;
    }
    Ok(())
}

fn apply_chunks_into_group<'a>(
    group: &mut Group,
    limits: &Limits,
    hint_len: usize,
    entries: impl Iterator<Item = (&'a [u8], Option<&'a [u8]>)>,
) -> Result<()> {
    if hint_len == 0 {
        return Ok(());
    }
    let max_chunk_bytes =
        (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
    let max_chunk_ops = ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024)
        .max(1)
        .min(limits.max_write_operations.max(1));

    let mut tree = Tree::new(group.root());
    for_each_mutation_chunk(entries, hint_len, max_chunk_ops, max_chunk_bytes, |chunk| {
        let updated = tree.apply_batch(group, chunk)?;
        if updated.root() != tree.root() {
            group.commit_app_data(updated.root())?;
            tree = updated;
        }
        Ok(())
    })
}

/// Apply recovered overlay mutations directly into `Group` during `Store::new` startup.
pub(super) fn flush_recovered_into_group(
    group: &mut Group,
    limits: &Limits,
    entries: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    apply_chunks_into_group(
        group,
        limits,
        entries.len(),
        entries.iter().map(|(k, v)| (k.as_slice(), v.as_deref())),
    )
}

fn flush_overlay_into_group(
    group: &mut Group,
    limits: &Limits,
    base: &OverlayMap,
    delta: &OverlayMap,
    unique_entries: usize,
) -> Result<()> {
    apply_chunks_into_group(
        group,
        limits,
        unique_entries,
        MergedOverlayIter::new(base, delta),
    )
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
            if !state.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        } else {
            let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
            if !state.is_empty() {
                self.flush_overlay_state(&mut state)?;
            }
        }
        Ok(())
    }

    /// Flush any pending delta overlay once `Store::drain` has closed admission and waited idle.
    pub(crate) fn flush_delta_overlay_drained(&self) -> Result<()> {
        let mut state = self.inner.delta_overlay.lock_state(&self.inner)?;
        if state.is_empty() {
            return Ok(());
        }
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        flush_overlay_into_group(
            &mut group,
            self.limits(),
            &state.base,
            &state.delta,
            state.unique_entries,
        )?;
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
        if state.is_empty() {
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }
        let flushed_ops = state.unique_entries;
        let flushed_bytes = state.charged;
        let generation =
            self.commit_overlay_entries(&state.base, &state.delta, state.unique_entries)?;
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

    fn commit_overlay_entries(
        &self,
        base: &OverlayMap,
        delta: &OverlayMap,
        unique_entries: usize,
    ) -> Result<u64> {
        let limits = self.limits();
        let max_chunk_bytes =
            (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
        let max_chunk_ops =
            ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES) / 1024).max(1);

        let mut last_generation = self.generation()?;
        for_each_mutation_chunk(
            MergedOverlayIter::new(base, delta),
            unique_entries,
            max_chunk_ops,
            max_chunk_bytes,
            |chunk| {
                let tx = self.begin_write_for_overlay_flush(DEFAULT_FLUSH_WAIT)?;
                last_generation = tx.commit_overlay_batch(chunk)?;
                Ok(())
            },
        )?;
        Ok(last_generation)
    }
}
