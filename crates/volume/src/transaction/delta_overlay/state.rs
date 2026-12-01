//! Mutable two-tier `(base, delta)` in-memory state, amortized compaction, and prefix pruning.

use std::{collections::BTreeMap, sync::Arc};

use super::snapshot::OverlaySnapshot;
use super::{DELTA_COMPACT_LIMIT, OverlayMap, OverlayOp, entry_charge, group_commit};
use crate::{Result, budget::Lease, transaction::overlay_wal::OverlayWal};

enum KeyInput<'a> {
    Borrowed(&'a [u8]),
    Owned(Arc<[u8]>),
}

impl KeyInput<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(key) => key,
            Self::Owned(key) => key.as_ref(),
        }
    }

    fn into_arc(self) -> Arc<[u8]> {
        match self {
            Self::Borrowed(key) => Arc::from(key),
            Self::Owned(key) => key,
        }
    }
}

pub(super) struct DeltaOverlayState {
    pub(super) base: Arc<OverlayMap>,
    pub(super) delta: OverlayMap,
    pub(super) charged: usize,
    pub(super) unique_entries: usize,
    pub(super) proactive_draining: bool,
    pub(super) lease: Lease,
    pub(super) wal: OverlayWal,
}

impl DeltaOverlayState {
    pub(super) fn is_empty(&self) -> bool {
        self.base.is_empty() && self.delta.is_empty()
    }

    pub(super) fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        OverlaySnapshot::from_parts(Arc::clone(&self.base), self.delta.clone())
    }

    fn apply_entry(&mut self, key: KeyInput<'_>, value: Option<Arc<[u8]>>) {
        let key_slice = key.as_slice();
        let key_len = key_slice.len();
        let new_charge = entry_charge(key_len, value.as_deref());
        if let Some(slot) = self.delta.get_mut(key_slice) {
            let old_charge = entry_charge(key_len, slot.as_deref());
            *slot = value;
            debug_assert!(self.charged >= old_charge);
            self.charged = self.charged - old_charge + new_charge;
        } else if let Some((existing_key, base_value)) = self.base.get_key_value(key_slice) {
            let old_charge = entry_charge(key_len, base_value.as_deref());
            self.delta.insert(Arc::clone(existing_key), value);
            debug_assert!(self.charged >= old_charge);
            self.charged = self.charged - old_charge + new_charge;
        } else {
            self.delta.insert(key.into_arc(), value);
            self.charged += new_charge;
            self.unique_entries += 1;
        }
    }

    fn maybe_compact_delta(&mut self) {
        if self.delta.len() >= self.base.len().max(DELTA_COMPACT_LIMIT) {
            let base_map = Arc::make_mut(&mut self.base);
            for (k, v) in std::mem::take(&mut self.delta) {
                base_map.insert(k, v);
            }
            debug_assert_eq!(base_map.len(), self.unique_entries);
        }
    }

    pub(super) fn apply_in_memory(&mut self, ops: &[OverlayOp<'_>]) {
        for &op in ops {
            self.apply_entry(KeyInput::Borrowed(op.key()), op.value().map(Arc::from));
        }
        self.maybe_compact_delta();
    }

    /// Move pre-allocated `Arc<[u8]>` keys and values from group commit directly into `delta`/`base`
    /// without a second heap allocation or payload byte copy.
    pub(super) fn apply_owned_batch(&mut self, ops: Vec<group_commit::OwnedOverlayOp>) {
        for op in ops {
            self.apply_entry(KeyInput::Owned(op.key), op.value);
        }
        self.maybe_compact_delta();
    }

    /// Prune keys strictly before `split_key` after they have been durably committed to the
    /// COW B+Tree. Preserves RPO=0: `wal.checkpoint()` only executes once `self.is_empty()`.
    pub(super) fn prune_prefix_before(
        &mut self,
        split_key: &[u8],
        flushed_ops: usize,
        flushed_charge: usize,
    ) -> Result<()> {
        if self
            .base
            .first_key_value()
            .is_some_and(|(k, _)| k.as_ref() < split_key)
        {
            if self
                .base
                .last_key_value()
                .is_some_and(|(k, _)| k.as_ref() < split_key)
            {
                self.base = Arc::new(BTreeMap::new());
            } else {
                let tail: OverlayMap = self
                    .base
                    .range::<[u8], _>((
                        std::ops::Bound::Included(split_key),
                        std::ops::Bound::Unbounded,
                    ))
                    .map(|(k, v)| (Arc::clone(k), v.clone()))
                    .collect();
                self.base = Arc::new(tail);
            }
        }
        if self
            .delta
            .first_key_value()
            .is_some_and(|(k, _)| k.as_ref() < split_key)
        {
            if self
                .delta
                .last_key_value()
                .is_some_and(|(k, _)| k.as_ref() < split_key)
            {
                self.delta.clear();
            } else {
                self.delta = self.delta.split_off(split_key);
            }
        }
        debug_assert!(self.charged >= flushed_charge);
        debug_assert!(self.unique_entries >= flushed_ops);
        self.charged -= flushed_charge;
        self.unique_entries -= flushed_ops;
        self.lease.resize(self.charged)?;
        if self.is_empty() {
            self.proactive_draining = false;
            self.wal.checkpoint()?;
        }
        Ok(())
    }

    pub(super) fn clear_after_flush(&mut self) -> Result<()> {
        self.delta.clear();
        self.base = Arc::new(BTreeMap::new());
        self.charged = 0;
        self.unique_entries = 0;
        self.proactive_draining = false;
        self.lease.resize(0)?;
        self.wal.checkpoint()?;
        Ok(())
    }
}
