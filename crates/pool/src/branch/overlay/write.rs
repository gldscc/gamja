#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).
//!
//! [`OverlayMutation`] is the single serialization authority for a branch overlay: it holds the
//! process-wide per-branch overlay lock, so every handle of the same branch (and every projection
//! mounted on it) serializes its read-modify-write from lookup through publication.

use super::BranchOverlayView;
use crate::branch::{
    catalog::{has_active_child_branch_snap, read_internal_state_snap},
    commit::{commit_kv_ops, lock_overlay},
    keys as pool_keys,
};
use branch::{
    codec::{State, encode_ref},
    keys,
    view::{OverlaySnapshot, get_branch_from_snapshot},
};
use contracts::{
    branch::BranchStatus,
    storage::{check_tkv1_transfer, tkv1_put_batch_bytes},
};
use model::{Error, PreparedReceipt, Result};
use parking_lot::MutexGuard;
use std::{collections::HashSet, hash::Hash};
use volume::{KvOp, Snapshot, budget::WriteCost};

impl BranchOverlayView {
    /// Stage/commit a live key write isolated strictly inside this branch's `\x82br/<id>\0` overlay.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(&[(key, Some(value))])
    }

    /// Publish a raw receipt for GC fixtures that do not use the object record format.
    #[cfg(test)]
    pub(crate) fn put_receipt(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
    ) -> Result<()> {
        self.put_receipt_with(key, receipt, app_meta, |_| Ok(()))
    }

    /// Commit a receipt-tracked value, returning the caller's interpretation of the previous
    /// resolved value only after successful publication. The inspection runs under the overlay
    /// lock on the same snapshot used to build the write; the value's domain owns its meaning.
    pub fn put_receipt_with<T>(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
        inspect: impl FnOnce(Option<&[u8]>) -> Result<T>,
    ) -> Result<T> {
        let payload = pool_keys::encode_receipt_payload(receipt, app_meta)?;
        self.begin_mutation()
            .write_batch_inner(
                [(key, Some(payload.as_slice()))].into_iter(),
                false,
                |view| inspect(view.get_bytes(key)?.as_deref()),
            )?
            .ok_or_else(|| Error::Corruption("empty receipt publication".into()))
    }

    /// Stage/commit a tombstone (`0x00`) inside this branch's overlay without affecting `main`.
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.write_batch(&[(key, None)])
    }

    /// Atomically apply a batch of puts (`Some(bytes)`) and deletes (`None`) into this branch's overlay.
    pub fn write_batch(&self, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        self.begin_mutation().write_batch(ops)
    }

    /// Preflight a replayable batch of distinct user keys before materializing any entries.
    /// Each key appears once per pass. Both passes use the same snapshot.
    pub(crate) fn write_distinct_batch<'a, const N: usize>(
        &self,
        ops: impl ExactSizeIterator<Item = ([u8; N], Option<&'a [u8]>)> + Clone,
    ) -> Result<()> {
        self.begin_mutation()
            .write_batch_inner(ops, true, |_| Ok(()))
            .map(|_| ())
    }

    /// Enter the exclusive mutation section of this branch overlay.
    ///
    /// Callers that derive a write from overlay reads (ID counters, span lists, dentries) must
    /// perform those reads after entering the section and publish through
    /// [`OverlayMutation::write_batch`] before dropping it. Overlay reads on `self` always take a
    /// fresh store snapshot, so they observe every batch published before the section began.
    /// The section is not re-entrant: never call [`Self::write_batch`] while holding it.
    pub(crate) fn begin_mutation(&self) -> OverlayMutation<'_> {
        OverlayMutation {
            view: self,
            _guard: lock_overlay(self.inner.branch_id()),
        }
    }
}

/// Exclusive per-branch overlay mutation section; see [`BranchOverlayView::begin_mutation`].
pub(crate) struct OverlayMutation<'v> {
    view: &'v BranchOverlayView,
    _guard: MutexGuard<'static, ()>,
}

impl OverlayMutation<'_> {
    /// Maximum number of distinct user keys that fit in one [`Self::write_batch`] call under the
    /// store's operation cap (accounting for branch metadata, state, and child history pre-images).
    pub(crate) fn max_batch_user_keys(&self) -> Result<usize> {
        let store = self.view.inner.store();
        let snap = store.snapshot()?;
        let has_children = has_active_child_branch_snap(&snap, self.view.inner.branch_id())?;
        let available_ops = store.limits().write_limit().operations.saturating_sub(2);
        let ops_per_key = 1 + usize::from(has_children);
        Ok(available_ops / ops_per_key)
    }

    /// Atomically publish a batch of puts (`Some(bytes)`) and deletes (`None`) under this section.
    pub(crate) fn write_batch(&self, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        self.write_batch_inner(ops.iter().copied(), false, |_| Ok(()))
            .map(|_| ())
    }

    /// `inspect` reads the merged pre-write view under the overlay lock, from the same snapshot
    /// the batch is built on.
    fn write_batch_inner<'a, K: AsRef<[u8]> + Copy + Eq + Hash, T>(
        &self,
        ops: impl ExactSizeIterator<Item = (K, Option<&'a [u8]>)> + Clone,
        check_distinct_budget: bool,
        inspect: impl FnOnce(&OverlaySnapshot<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        let view = self.view;
        let branch_id = view.inner.branch_id();
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch".into(),
            ));
        }
        if ops.len() == 0 {
            return Ok(None);
        }
        if !check_distinct_budget {
            for (key, _) in ops.clone() {
                validate_user_key(key.as_ref())?;
            }
        }
        let branch_id = branch_id.clone();
        let store = view.inner.store();
        let overlay_snap = view.inner.snapshot()?;
        let snap = overlay_snap.store_snapshot();
        let mut meta = get_branch_from_snapshot(snap, &branch_id)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("branch '{branch_id}' is not active").into(),
            ));
        }
        let inspected = inspect(&overlay_snap)?;
        let state_key = keys::branch_state_key(&branch_id);
        let mut state = read_internal_state_snap(snap, &branch_id, meta.base_generation)?;
        let write_gen = state
            .last_overlay_gen
            .saturating_add(1)
            .max(snap.generation().saturating_add(1));

        let has_children = has_active_child_branch_snap(snap, &branch_id)?;
        let meta_key = keys::branch_meta_key(&branch_id);
        let tombstone = keys::encode_tombstone();
        if check_distinct_budget {
            // The overlay count is a fixed-width field in the encoded catalog entry.
            let catalog_bytes =
                meta_key.len() + encode_ref(&meta)?.len() + state_key.len() + State::ENCODED_BYTES;
            check_batch_budget(
                snap,
                &branch_id,
                ops.clone(),
                has_children,
                catalog_bytes,
                store.limits().write_limit(),
                view.bridge.tkv1_transfer_limit(),
            )?;
        }
        let mut added_keys = 0u64;
        let mut seen_new_keys = HashSet::new();
        let mut recorded_hist = HashSet::new();
        let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(ops.len());
        for (key, value_opt) in ops {
            let user_key = key.as_ref();
            let okey = keys::branch_overlay_key(&branch_id, user_key)?;
            let existing = if has_children && recorded_hist.insert(key) {
                let prev = snap.get_with(&okey, |raw| {
                    let _ = keys::decode_overlay_value(raw)?;
                    Ok(raw.to_vec())
                })?;
                if prev.is_none() && seen_new_keys.insert(okey.clone()) {
                    added_keys = added_keys.saturating_add(1);
                }
                let hist_val = prev.unwrap_or_else(|| keys::encode_absent().to_vec());
                encoded_entries.push((
                    keys::branch_ohist_key(&branch_id, user_key, write_gen)?,
                    hist_val,
                ));
                true
            } else {
                false
            };
            if !existing
                && !seen_new_keys.contains(&okey)
                && snap.get_with(&okey, |_| Ok(()))?.is_none()
            {
                seen_new_keys.insert(okey.clone());
                added_keys = added_keys.saturating_add(1);
            }
            let encoded_val = match value_opt {
                Some(val) => keys::encode_live_value(val)?,
                None => tombstone.to_vec(),
            };
            encoded_entries.push((okey, encoded_val));
        }
        drop(overlay_snap);

        meta.overlay_key_count = meta.overlay_key_count.saturating_add(added_keys);
        let encoded_meta = encode_ref(&meta)?;
        state.last_overlay_gen = write_gen;
        let encoded_state = state.encode();

        let mut kv_ops = Vec::with_capacity(encoded_entries.len() + 2);
        for (okey, val) in &encoded_entries {
            kv_ops.push(KvOp::Put(okey.as_slice(), val.as_slice()));
        }
        kv_ops.push(KvOp::Put(meta_key.as_slice(), encoded_meta.as_slice()));
        kv_ops.push(KvOp::Put(state_key.as_slice(), encoded_state.as_slice()));

        commit_kv_ops(store, view.bridge.as_ref(), &kv_ops)?;
        Ok(Some(inspected))
    }
}

fn validate_user_key(key: &[u8]) -> Result<()> {
    if keys::is_internal_branch_key(key) {
        return Err(Error::InvalidArgument(
            "cannot store internal branch key inside overlay".into(),
        ));
    }
    Ok(())
}

fn check_batch_budget<'a, K: AsRef<[u8]>>(
    snap: &Snapshot,
    branch_id: &contracts::branch::BranchId,
    ops: impl ExactSizeIterator<Item = (K, Option<&'a [u8]>)>,
    has_children: bool,
    catalog_bytes: usize,
    limit: WriteCost,
    tkv1_limit: Option<usize>,
) -> Result<()> {
    // Two fixed puts update branch metadata and state. Each distinct key adds an overlay put
    // and, when a child exists, one pre-image put even when the previous overlay value is absent.
    let mut cost = WriteCost {
        operations: ops
            .len()
            .saturating_mul(1 + usize::from(has_children))
            .saturating_add(2),
        bytes: catalog_bytes,
    };
    check_cost(cost, limit, tkv1_limit)?;

    let mut overlay_key = keys::branch_overlay_prefix(branch_id);
    let overlay_prefix_len = overlay_key.len();
    // Both live values and tombstones use a one-byte overlay tag.
    let value_tag_bytes = keys::encode_tombstone().len();
    let history_key_overhead = if has_children {
        keys::branch_ohist_key(branch_id, &[], 0)?.len()
    } else {
        0
    };
    for (user_key, value) in ops {
        let user_key = user_key.as_ref();
        validate_user_key(user_key)?;
        cost.bytes = cost.bytes.saturating_add(
            overlay_prefix_len + user_key.len() + value_tag_bytes + value.map_or(0, <[u8]>::len),
        );
        if has_children {
            overlay_key.truncate(overlay_prefix_len);
            overlay_key.extend_from_slice(user_key);
            let previous_bytes = snap
                .get_with(&overlay_key, |raw| {
                    keys::decode_overlay_value(raw)?;
                    Ok(raw.len())
                })?
                .unwrap_or(keys::encode_absent().len());
            cost.bytes = cost
                .bytes
                .saturating_add(history_key_overhead + user_key.len() + previous_bytes);
        }
        check_cost(cost, limit, tkv1_limit)?;
    }
    Ok(())
}

fn check_cost(cost: WriteCost, limit: WriteCost, tkv1_limit: Option<usize>) -> Result<()> {
    if !cost.fits(limit) {
        return Err(Error::ResourceExhausted(
            "branch overlay exceeds store write budget".into(),
        ));
    }
    if let Some(limit) = tkv1_limit {
        check_tkv1_transfer(tkv1_put_batch_bytes(cost.operations, cost.bytes), limit)?;
    }
    Ok(())
}
