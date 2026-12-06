#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).

use super::BranchOverlayView;
use crate::branch::{
    catalog::has_active_child_branch_snap,
    commit::{commit_kv_ops, lock_overlay},
    keys as pool_keys,
};
use branch::{
    codec::{State, encode_ref},
    keys,
    view::get_branch_from_snapshot,
};
use contracts::branch::BranchStatus;
use model::{Error, PreparedReceipt, Result};
use std::collections::HashSet;
use volume::KvOp;

impl BranchOverlayView {
    /// Stage/commit a live key write isolated strictly inside this branch's `\x82br/<id>\0` overlay.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(&[(key, Some(value))])
    }

    /// Stage/commit a receipt-tracked value inside this branch's overlay so online GC marks it live.
    pub fn put_receipt(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
    ) -> Result<()> {
        let payload = pool_keys::encode_receipt_payload(receipt, app_meta)?;
        self.put(key, &payload)
    }

    /// Stage/commit a tombstone (`0x00`) inside this branch's overlay without affecting `main`.
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.write_batch(&[(key, None)])
    }

    /// Atomically apply a batch of puts (`Some(bytes)`) and deletes (`None`) into this branch's overlay.
    pub fn write_batch(&self, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        let branch_id = self.inner.branch_id();
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch".into(),
            ));
        }
        if ops.is_empty() {
            return Ok(());
        }
        for &(key, _) in ops {
            if keys::is_internal_branch_key(key) {
                return Err(Error::InvalidArgument(
                    "cannot store internal branch key inside overlay".into(),
                ));
            }
        }
        let branch_id = branch_id.clone();
        let _branch_guard = lock_overlay(&branch_id);
        let store = self.inner.store();
        let snap = store.snapshot()?;
        let mut meta = get_branch_from_snapshot(&snap, &branch_id)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("branch '{branch_id}' is not active").into(),
            ));
        }
        let state_key = keys::branch_state_key(&branch_id);
        let mut state = match snap.get_with(&state_key, State::decode)? {
            Some(state) => state,
            None => {
                let pin_key = keys::branch_pin_key(meta.base_generation, &branch_id);
                snap.get_with(&pin_key, State::decode)?.unwrap_or_default()
            }
        };
        let write_gen = state
            .last_overlay_gen
            .saturating_add(1)
            .max(snap.generation().saturating_add(1));

        let has_children = has_active_child_branch_snap(&snap, &branch_id)?;
        let tombstone = keys::encode_tombstone();
        let mut added_keys = 0u64;
        let mut seen_new_keys = HashSet::new();
        let mut recorded_hist = HashSet::new();
        let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(ops.len());
        for &(user_key, value_opt) in ops {
            let okey = keys::branch_overlay_key(&branch_id, user_key)?;
            let existing = if has_children && recorded_hist.insert(user_key) {
                let prev = snap.get(&okey)?;
                if prev.is_none() && seen_new_keys.insert(okey.clone()) {
                    added_keys = added_keys.saturating_add(1);
                }
                let hist_val = match prev {
                    Some(raw) => {
                        let _ = keys::decode_overlay_value(&raw)?;
                        raw.to_vec()
                    }
                    None => keys::encode_absent().to_vec(),
                };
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
        drop(snap);

        meta.overlay_key_count = meta.overlay_key_count.saturating_add(added_keys);
        let meta_key = keys::branch_meta_key(&branch_id);
        let encoded_meta = encode_ref(&meta)?;
        state.last_overlay_gen = write_gen;
        let encoded_state = state.encode();

        let mut kv_ops = Vec::with_capacity(encoded_entries.len() + 2);
        for (okey, val) in &encoded_entries {
            kv_ops.push(KvOp::Put(okey.as_slice(), val.as_slice()));
        }
        kv_ops.push(KvOp::Put(meta_key.as_slice(), encoded_meta.as_slice()));
        kv_ops.push(KvOp::Put(state_key.as_slice(), encoded_state.as_slice()));

        commit_kv_ops(store, self.bridge.as_ref(), &kv_ops)
    }
}
