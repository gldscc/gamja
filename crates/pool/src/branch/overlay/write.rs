#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).

use super::BranchOverlayView;
use crate::{
    WRITE_WAIT,
    branch::{
        catalog::{get_branch_in_tx, read_internal_state_tx},
        keys as pool_keys,
    },
};
use branch::{codec::encode_branch_ref, keys};
use contracts::branch::BranchStatus;
use model::{Error, PreparedReceipt, Result};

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
                "cannot write branch overlay on reserved 'main' branch",
            ));
        }
        if ops.is_empty() {
            return Ok(());
        }
        for &(key, _) in ops {
            if keys::is_internal_branch_key(key) {
                return Err(Error::InvalidArgument(
                    "cannot store internal branch key inside overlay",
                ));
            }
        }
        let branch_id = branch_id.clone();
        self.inner.store().transaction_wait(WRITE_WAIT, |tx| {
            let mut meta = get_branch_in_tx(tx, &branch_id)?;
            if meta.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "branch '{}' is not active",
                    branch_id
                )));
            }
            let write_gen = tx.generation().saturating_add(1);
            let mut added_keys = 0u64;
            for &(user_key, value_opt) in ops {
                let okey = keys::branch_overlay_key(&branch_id, user_key)?;
                if tx.get(&okey)?.is_none() {
                    added_keys = added_keys.saturating_add(1);
                }
                match value_opt {
                    Some(val) => {
                        let encoded = keys::encode_live_value(val)?;
                        tx.put(&okey, &encoded)?;
                    }
                    None => {
                        tx.put(&okey, &keys::encode_tombstone())?;
                    }
                }
            }
            meta.overlay_key_count = meta.overlay_key_count.saturating_add(added_keys);
            let encoded_meta = encode_branch_ref(&meta)?;
            tx.put(&keys::branch_meta_key(&branch_id), &encoded_meta)?;

            let mut state = read_internal_state_tx(tx, &branch_id, meta.base_generation)?;
            state.last_overlay_gen = write_gen;
            tx.put(&keys::branch_state_key(&branch_id), &state.encode())?;
            Ok(())
        })
    }
}
