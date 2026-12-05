use std::{
    collections::{BTreeMap, btree_map::Iter},
    sync::{Arc, atomic::Ordering},
};

use super::{DEFAULT_FLUSH_WAIT, DeltaOverlayState, OverlayEntry, OverlayFlushStats, OverlayMap};
use crate::{
    Limits, Result,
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
    type Item = OverlayEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        match (self.base_next, self.delta_next) {
            (None, None) => None,
            (Some((bk, bv)), None) => {
                self.base_next = self.base.next();
                Some((bk, bv))
            }
            (None, Some((dk, dv))) => {
                self.delta_next = self.delta.next();
                Some((dk, dv))
            }
            (Some((bk, bv)), Some((dk, dv))) => match bk.cmp(dk) {
                std::cmp::Ordering::Equal => {
                    // `delta` overrides `base` for the same key.
                    self.base_next = self.base.next();
                    self.delta_next = self.delta.next();
                    Some((dk, dv))
                }
                std::cmp::Ordering::Less => {
                    self.base_next = self.base.next();
                    Some((bk, bv))
                }
                std::cmp::Ordering::Greater => {
                    self.delta_next = self.delta.next();
                    Some((dk, dv))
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
        MergedOverlayIter::new(base, delta).map(|(k, v)| (k.as_ref(), v.as_deref())),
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

    /// Non-blocking proactive flush step triggered at idle timing or when buffered bytes
    /// reach the 75% soft watermark relative to `flush_threshold_bytes`.
    pub fn try_flush_delta_overlay_proactive(&self) -> Result<Option<OverlayFlushStats>> {
        if self.is_fenced() {
            return Err(super::fenced());
        }
        let Some(mut state) = self.inner.delta_overlay.try_lock_state(&self.inner)? else {
            return Ok(None);
        };
        if state.is_empty() {
            state.proactive_draining = false;
            return Ok(None);
        }
        let threshold = self.overlay_flush_threshold_bytes();
        let soft_watermark = super::soft_flush_watermark_bytes(threshold);
        if state.charged < soft_watermark && !state.proactive_draining {
            return Ok(None);
        }
        state.proactive_draining = true;
        let step_bytes = super::proactive_step_bytes(threshold, 0);
        let stats = self.flush_overlay_chunk_proactive(&mut state, step_bytes)?;
        Ok(Some(stats))
    }

    pub(crate) fn flush_delta_overlay_if_pending(&self, nonblocking: bool) -> Result<()> {
        if !self.inner.delta_overlay.has_pending() {
            return Ok(());
        }
        if nonblocking {
            let Some(mut state) = self.inner.delta_overlay.try_lock_state(&self.inner)? else {
                return Err(Store::raw_writer_contention(Store::RAW_WRITER_BUSY));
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
            state.proactive_draining = false;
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
        self.settle_after_tree_commit(|| state.clear_after_flush())?;
        self.publish_overlay_state(&state);
        Ok(())
    }

    pub(super) fn flush_overlay_state(
        &self,
        state: &mut DeltaOverlayState,
    ) -> Result<OverlayFlushStats> {
        if state.is_empty() {
            state.proactive_draining = false;
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }
        let flushed_ops = state.unique_entries;
        let flushed_bytes = state.charged;
        #[cfg(test)]
        if inject::REFUSE_NEXT_FLUSH.replace(false) {
            return Err(crate::Error::ResourceExhausted(
                "injected overlay flush refusal".into(),
            ));
        }
        let generation =
            self.commit_overlay_entries(&state.base, &state.delta, state.unique_entries)?;
        self.settle_after_tree_commit(|| state.clear_after_flush())?;
        self.publish_overlay_state(state);
        Ok(OverlayFlushStats {
            flushed_ops,
            flushed_bytes,
            generation,
        })
    }

    pub(super) fn flush_overlay_chunk_proactive(
        &self,
        state: &mut DeltaOverlayState,
        max_charge_bytes: usize,
    ) -> Result<OverlayFlushStats> {
        if state.is_empty() {
            state.proactive_draining = false;
            return Ok(OverlayFlushStats {
                flushed_ops: 0,
                flushed_bytes: 0,
                generation: self.generation()?,
            });
        }

        let limits = self.limits();
        let max_tree_chunk_bytes =
            (limits.max_write_bytes / 2).max(tree::MAX_VALUE_BYTES + tree::MAX_KEY_BYTES);
        let max_tree_chunk_ops = ((limits.memory_bytes / 4).saturating_sub(tree::WORKING_BYTES)
            / 1024)
            .max(1)
            .min(limits.max_write_operations.max(1));

        type ChunkEntry = (Arc<[u8]>, Option<Arc<[u8]>>);
        let mut chunk_entries: Vec<ChunkEntry> = Vec::new();
        let mut chunk_charge_bytes = 0usize;
        let mut chunk_payload_bytes = 0usize;
        let mut split_key: Option<Arc<[u8]>> = None;

        for (key, value) in MergedOverlayIter::new(&state.base, &state.delta) {
            let entry_payload = key.len() + value.as_deref().map_or(0, <[u8]>::len);
            let charge = super::entry_charge(key.len(), value.as_deref());
            if !chunk_entries.is_empty()
                && (chunk_entries.len() >= max_tree_chunk_ops
                    || chunk_payload_bytes + entry_payload > max_tree_chunk_bytes
                    || chunk_charge_bytes + charge > max_charge_bytes)
            {
                split_key = Some(Arc::clone(key));
                break;
            }
            chunk_entries.push((Arc::clone(key), value.clone()));
            chunk_payload_bytes += entry_payload;
            chunk_charge_bytes += charge;
        }

        // Once the distributed flush reaches the tail of the buffered epoch, delegate to the full
        // flush path so `wal.checkpoint()` runs strictly after all COW B+Tree commits succeed.
        let Some(split_key) = split_key else {
            return self.flush_overlay_state(state);
        };

        let generation = {
            let mutations: Vec<Mutation<'_>> = chunk_entries
                .iter()
                .map(|(k, v)| Mutation {
                    key: k.as_ref(),
                    value: v.as_deref(),
                })
                .collect();
            self.commit_overlay_chunk_adaptive(&mutations)?
        };

        // Prune only the durably committed prefix `< split_key`; `OverlayWal` keeps the epoch
        // intact until `state.is_empty()` so RPO=0 crash recovery remains exact.
        let flushed_ops = chunk_entries.len();
        self.settle_after_tree_commit(|| {
            state.prune_prefix_before(split_key.as_ref(), flushed_ops, chunk_charge_bytes)
        })?;
        self.publish_overlay_state(state);

        Ok(OverlayFlushStats {
            flushed_ops,
            flushed_bytes: chunk_charge_bytes,
            generation,
        })
    }

    /// Settle the in-memory overlay and its WAL once flushed entries reached the
    /// tree. A failure here leaves memory, WAL and tree out of step (recovery
    /// could replay frames over newer tree state), so it fences the Store.
    fn settle_after_tree_commit(&self, settle: impl FnOnce() -> Result<()>) -> Result<()> {
        let result = settle();
        #[cfg(test)]
        let result = result.and_then(|()| {
            if inject::FAIL_NEXT_SETTLE.replace(false) {
                Err(crate::Error::Io(std::io::Error::other(
                    "injected overlay WAL checkpoint failure",
                )))
            } else {
                Ok(())
            }
        });
        result.inspect_err(|_| self.inner.fenced.store(true, Ordering::Release))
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
            MergedOverlayIter::new(base, delta).map(|(k, v)| (k.as_ref(), v.as_deref())),
            unique_entries,
            max_chunk_ops,
            max_chunk_bytes,
            |chunk| {
                last_generation = self.commit_overlay_chunk_adaptive(chunk)?;
                Ok(())
            },
        )?;
        Ok(last_generation)
    }

    fn commit_overlay_chunk_adaptive(&self, chunk: &[Mutation<'_>]) -> Result<u64> {
        let tx = self.begin_write_for_overlay_flush(DEFAULT_FLUSH_WAIT)?;
        match tx.commit_overlay_batch(chunk) {
            Ok(gen_num) => Ok(gen_num),
            Err(crate::Error::ResourceExhausted(_)) if chunk.len() > 1 => {
                let mid = chunk.len() / 2;
                self.commit_overlay_chunk_adaptive(&chunk[..mid])?;
                self.commit_overlay_chunk_adaptive(&chunk[mid..])
            }
            Err(err) => Err(err),
        }
    }
}

/// Deterministic fault injection for the overlay flush decisions.
#[cfg(test)]
pub(super) mod inject {
    use std::cell::Cell;

    thread_local! {
        /// Refuse the next full flush before it touches the tree.
        pub(in crate::transaction::delta_overlay) static REFUSE_NEXT_FLUSH: Cell<bool> =
            const { Cell::new(false) };
        /// Fail the next post-tree-commit settlement (WAL checkpoint).
        pub(in crate::transaction::delta_overlay) static FAIL_NEXT_SETTLE: Cell<bool> =
            const { Cell::new(false) };
    }
}
