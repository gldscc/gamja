#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).

use super::BranchOverlayView;
use crate::{WRITE_WAIT, branch::keys as pool_keys};
use branch::{
    codec::{State, encode_ref},
    keys,
    view::get_branch_from_snapshot,
};
use contracts::branch::{BranchId, BranchStatus};
use model::{CachePadded, Error, PreparedReceipt, Result};
use parking_lot::Mutex;
use std::collections::HashSet;
use volume::KvOp;

const OVERLAY_LOCK_SHARDS: usize = 64;
static BRANCH_OVERLAY_LOCKS: [CachePadded<Mutex<()>>; OVERLAY_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; OVERLAY_LOCK_SHARDS];

fn branch_lock_shard(branch_id: &BranchId) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in branch_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (OVERLAY_LOCK_SHARDS - 1)
}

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
        let _branch_guard = BRANCH_OVERLAY_LOCKS[branch_lock_shard(&branch_id)].lock();
        let store = self.inner.store();
        let overlay_guard = store.begin_overlay_write_wait(WRITE_WAIT)?;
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

        let tombstone = keys::encode_tombstone();
        let mut added_keys = 0u64;
        let mut seen_new_keys = HashSet::new();
        let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(ops.len());
        for &(user_key, value_opt) in ops {
            let okey = keys::branch_overlay_key(&branch_id, user_key)?;
            if !seen_new_keys.contains(&okey) && snap.get_with(&okey, |_| Ok(()))?.is_none() {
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

        overlay_guard.commit_kv_ops(&kv_ops, WRITE_WAIT)
    }
}
