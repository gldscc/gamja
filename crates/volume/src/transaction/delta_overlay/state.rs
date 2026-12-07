//! Multi-tier immutable-run overlay state, geometric compaction, and epoch freeze/settle helpers.

use std::sync::Arc;

use super::snapshot::{OverlayRawIter, OverlaySnapshot};
use super::{HOT_CLONE_CAP, KvOp, MAX_RUNS, OverlayMap, RUN_FANOUT, entry_charge};
use crate::{
    Result,
    budget::{Class, Lease, io_budget_class},
    transaction::overlay_wal::OverlayWal,
};

pub(super) struct FlushingEpoch {
    pub(super) runs: Vec<Arc<OverlayMap>>,
    pub(super) unique_entries: usize,
    pub(super) charged: usize,
}

pub(super) struct DeltaOverlayState {
    /// Immutable committed runs ordered oldest (`runs[0]`) to newest (`runs.last()`).
    pub(super) runs: Vec<Arc<OverlayMap>>,
    /// Hot mutable buffer strictly bounded to `< HOT_CLONE_CAP` entries for `O(1)` snapshot clone.
    pub(super) hot: OverlayMap,
    pub(super) active_charged: usize,
    pub(super) active_unique_entries: usize,
    /// Frozen older epoch currently being flushed to the CoW B+Tree by the background flusher.
    pub(super) flushing: Option<Arc<FlushingEpoch>>,
    pub(super) lease: Lease,
    pub(super) control_lease: Lease,
    pub(super) wal: OverlayWal,
    #[cfg(test)]
    pub(super) fail_lease_resize_after: usize,
}

fn merge_runs(mut older: Arc<OverlayMap>, mut newer: Arc<OverlayMap>) -> Arc<OverlayMap> {
    if Arc::strong_count(&older) == 1 || older.len() >= newer.len() {
        let target = Arc::make_mut(&mut older);
        for (k, v) in newer.iter() {
            target.insert(Arc::clone(k), v.clone());
        }
        return older;
    }
    if Arc::strong_count(&newer) == 1 {
        let target = Arc::make_mut(&mut newer);
        for (k, v) in older.iter() {
            target.entry(Arc::clone(k)).or_insert_with(|| v.clone());
        }
        return newer;
    }
    let target = Arc::make_mut(&mut older);
    for (k, v) in newer.iter() {
        target.insert(Arc::clone(k), v.clone());
    }
    older
}

impl DeltaOverlayState {
    pub(super) fn active_is_empty(&self) -> bool {
        self.hot.is_empty() && self.runs.iter().all(|run| run.is_empty())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.flushing.is_none() && self.active_is_empty()
    }

    pub(super) fn charged(&self) -> usize {
        self.active_charged + self.flushing.as_ref().map_or(0, |f| f.charged)
    }

    pub(super) fn pending_ops(&self) -> usize {
        self.active_unique_entries + self.flushing.as_ref().map_or(0, |f| f.unique_entries)
    }

    pub(super) fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        let flushing_len = self.flushing.as_ref().map_or(0, |f| f.runs.len());
        let mut runs = Vec::with_capacity(flushing_len + self.runs.len());
        if let Some(flushing) = &self.flushing {
            runs.extend(flushing.runs.iter().map(Arc::clone));
        }
        runs.extend(self.runs.iter().map(Arc::clone));
        OverlaySnapshot::from_parts(runs, self.hot.clone())
    }

    fn apply_entry(&mut self, key: &[u8], value: Option<Arc<[u8]>>) {
        let key_len = key.len();
        let new_charge = entry_charge(key_len, value.as_deref());
        if let Some(slot) = self.hot.get_mut(key) {
            let old_charge = entry_charge(key_len, slot.as_deref());
            *slot = value;
            debug_assert!(self.active_charged >= old_charge);
            self.active_charged = self.active_charged - old_charge + new_charge;
            return;
        }
        for run in self.runs.iter().rev() {
            if let Some((existing_key, prev_value)) = run.get_key_value(key) {
                let old_charge = entry_charge(key_len, prev_value.as_deref());
                self.hot.insert(Arc::clone(existing_key), value);
                debug_assert!(self.active_charged >= old_charge);
                self.active_charged = self.active_charged - old_charge + new_charge;
                return;
            }
        }
        self.hot.insert(Arc::from(key), value);
        self.active_charged += new_charge;
        self.active_unique_entries += 1;
    }

    fn freeze_hot_into_runs(&mut self) {
        if self.hot.is_empty() {
            return;
        }
        let frozen = Arc::new(std::mem::take(&mut self.hot));
        self.runs.push(frozen);
        self.compact_runs();
    }

    fn compact_runs(&mut self) {
        while self.runs.len() >= 2 {
            let n = self.runs.len();
            if self.runs[n - 2].len() < self.runs[n - 1].len() * RUN_FANOUT {
                let Some(newer) = self.runs.pop() else {
                    break;
                };
                let Some(older) = self.runs.pop() else {
                    self.runs.push(newer);
                    break;
                };
                self.runs.push(merge_runs(older, newer));
            } else {
                break;
            }
        }
        while self.runs.len() > MAX_RUNS {
            let best_idx = (0..self.runs.len() - 1)
                .min_by_key(|&i| self.runs[i].len() + self.runs[i + 1].len())
                .unwrap_or(0);
            let newer = self.runs.remove(best_idx + 1);
            let older = self.runs.remove(best_idx);
            self.runs.insert(best_idx, merge_runs(older, newer));
        }
    }

    fn maybe_compact_hot(&mut self) {
        if self.hot.len() >= HOT_CLONE_CAP {
            self.freeze_hot_into_runs();
        }
    }

    pub(super) fn apply_in_memory(&mut self, ops: &[KvOp<'_>]) {
        self.apply_in_memory_iter(ops.iter().copied());
    }

    /// Apply borrowed `KvOp` slices (e.g. from a `GroupCommitter` contiguous byte arena)
    /// into `hot`/`runs` and compact active runs if needed.
    pub(super) fn apply_in_memory_iter<'a, I>(&mut self, ops: I)
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        for op in ops {
            self.apply_entry(op.key(), op.value().map(Arc::from));
        }
        self.maybe_compact_hot();
    }

    pub(super) fn begin_bg_flush(&mut self) -> Option<Arc<FlushingEpoch>> {
        if self.flushing.is_some() || self.active_is_empty() {
            return None;
        }
        self.freeze_hot_into_runs();
        let epoch = Arc::new(FlushingEpoch {
            runs: std::mem::take(&mut self.runs),
            unique_entries: std::mem::take(&mut self.active_unique_entries),
            charged: std::mem::take(&mut self.active_charged),
        });
        self.flushing = Some(Arc::clone(&epoch));
        Some(epoch)
    }

    /// Clear the completed background-flush epoch and shrink the memory lease.
    ///
    /// Callers MUST publish the cleared state before inspecting any error or
    /// running `checkpoint_wal`, and fence the `Store` on any failure.
    pub(super) fn finish_bg_flush_state(&mut self) -> Result<()> {
        self.flushing = None;
        self.resize_post_mutation_lease(self.charged())
    }

    pub(super) fn checkpoint_wal(&mut self) -> Result<()> {
        self.wal.checkpoint()
    }

    pub(super) fn resize_lease_bytes(&mut self, bytes: usize) -> Result<()> {
        let io_class = io_budget_class();
        let held_general = self.lease.bytes();
        let held_control = self.control_lease.bytes();
        if bytes <= held_general {
            self.control_lease.resize(0)?;
            return self.lease.resize(bytes);
        }
        if io_class == Class::Control {
            let general_target = bytes.saturating_sub(held_control);
            if general_target <= held_general || self.lease.resize(general_target).is_ok() {
                if general_target <= held_general {
                    self.lease.resize(general_target)?;
                }
                return Ok(());
            }
            let needed_control = bytes.saturating_sub(self.lease.bytes());
            return self.control_lease.resize(needed_control);
        }
        let target_general = bytes.saturating_sub(held_control);
        self.lease.resize(target_general)
    }

    pub(super) fn resize_post_mutation_lease(&mut self, bytes: usize) -> Result<()> {
        #[cfg(test)]
        if self.fail_lease_resize_after > 0 {
            self.fail_lease_resize_after -= 1;
            if self.fail_lease_resize_after == 0 {
                return Err(crate::budget::exhausted());
            }
        }
        self.resize_lease_bytes(bytes)
    }

    /// Restore an aborted background flush epoch (for example when `Store::drain` closed admission
    /// before the B+Tree commit started) so `state.flushing` never remains orphaned.
    pub(super) fn restore_aborted_bg_flush(&mut self, epoch: &FlushingEpoch) -> Result<()> {
        self.flushing = None;
        if self.active_is_empty() {
            self.runs = epoch.runs.clone();
            self.active_unique_entries = epoch.unique_entries;
            self.active_charged = epoch.charged;
        } else {
            let mut combined = Vec::with_capacity(epoch.runs.len() + self.runs.len());
            combined.extend(epoch.runs.iter().map(Arc::clone));
            combined.append(&mut self.runs);
            self.runs = combined;
            self.compact_runs();
            let (mut unique, mut charged) = (0usize, 0usize);
            for (k, v) in OverlayRawIter::from_state(&self.runs, &self.hot, None) {
                unique += 1;
                charged += entry_charge(k.len(), v);
            }
            self.active_unique_entries = unique;
            self.active_charged = charged;
        }
        self.resize_post_mutation_lease(self.charged())
    }

    /// Clear all flushed overlay entries and shrink the memory lease to zero.
    ///
    /// Callers MUST publish the cleared state before checkpointing the WAL or
    /// returning any error, and fence the `Store` on any failure.
    pub(super) fn clear_entries_after_flush(&mut self) -> Result<()> {
        self.flushing = None;
        self.runs.clear();
        self.hot.clear();
        self.active_charged = 0;
        self.active_unique_entries = 0;
        self.resize_post_mutation_lease(0)
    }
}
