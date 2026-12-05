#![forbid(unsafe_code)]
//! Branch catalog mutations (`create_branch`, `delete_branch`, `put_main`, `delete_main`, `merge_branch`).

use super::{
    BranchStore,
    query::{get_branch_in_tx, read_internal_state_tx, read_main_last_write_gen_tx},
};
use crate::{SCAN_PAGE, WRITE_WAIT, branch::diff_merge};
use branch::{
    MAX_BRANCH_DEPTH,
    codec::{State, decode_ref, encode_ref},
    keys,
};
use contracts::branch::{
    AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchStatus, CreateBranchReq,
    DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
};
use model::{Error, Result};
use volume::Transaction;

impl BranchStore {
    /// Record a timestamp-to-generation index entry for `AsOfPoint::TimestampMs` time-travel.
    pub fn record_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let gen_num = tx.generation();
            tx.put(
                &keys::branch_ts_key(timestamp_ms, gen_num),
                &gen_num.to_be_bytes(),
            )?;
            Ok(gen_num)
        })
    }

    /// Write a key on `main`, saving a COW pre-image in `\x82branch_hist/` whenever active
    /// branch pins exist so pinned branches and `as_of` time-travel survive mutations and reopen.
    pub fn put_main(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                "cannot overwrite internal branch keyspace".into(),
            ));
        }
        let now_ms = self.now_ms();
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let write_gen = tx.generation().saturating_add(1);
            record_main_preimage(tx, key, write_gen)?;
            tx.put(keys::MAIN_LAST_GEN, &write_gen.to_be_bytes())?;
            tx.put(
                &keys::branch_ts_key(now_ms, write_gen),
                &write_gen.to_be_bytes(),
            )?;
            tx.put(key, value)?;
            Ok(write_gen)
        })
    }

    /// Delete a key on `main`, saving a COW pre-image in `\x82branch_hist/`.
    pub fn delete_main(&self, key: &[u8]) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                "cannot delete internal branch keyspace".into(),
            ));
        }
        let now_ms = self.now_ms();
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let write_gen = tx.generation().saturating_add(1);
            record_main_preimage(tx, key, write_gen)?;
            tx.put(keys::MAIN_LAST_GEN, &write_gen.to_be_bytes())?;
            tx.put(
                &keys::branch_ts_key(now_ms, write_gen),
                &write_gen.to_be_bytes(),
            )?;
            tx.delete(key)?;
            Ok(write_gen)
        })
    }

    /// Create a new branch in a single atomic metadata transaction (`O(1)`, 0 data bytes copied).
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        let now_ms = self.now_ms();
        let resolved_as_of_gen = match req.as_of {
            Some(AsOfPoint::Generation(g)) => Some(self.resolve_as_of(AsOfPoint::Generation(g))?),
            Some(AsOfPoint::TimestampMs(ts)) => {
                Some(self.resolve_as_of(AsOfPoint::TimestampMs(ts))?)
            }
            Some(AsOfPoint::Latest) | None => None,
        };

        let mut pin_marked = false;
        let result = self.store.transaction_wait(WRITE_WAIT, |tx| {
            let meta_key = keys::branch_meta_key(&req.branch_id);
            if tx.get(&meta_key)?.is_some() {
                return Err(Error::Conflict(
                    format!("branch '{}' already exists", req.branch_id).into(),
                ));
            }
            let (parent_base_gen, base_target_overlay_gen) =
                validate_parent_chain_in_tx(tx, req.parent_branch.as_ref())?;
            let current_gen = tx.generation();
            let base_generation = match resolved_as_of_gen {
                Some(g) => g,
                None => parent_base_gen.unwrap_or(current_gen),
            };
            let base_timestamp_ms = match req.as_of {
                Some(AsOfPoint::TimestampMs(ts)) => ts,
                _ => now_ms,
            };
            let base_main_write_gen = read_main_last_write_gen_tx(tx)?;
            let branch_ref = BranchRef {
                branch_id: req.branch_id.clone(),
                parent_branch: req.parent_branch.clone(),
                scope: req.scope.clone(),
                base_generation,
                base_timestamp_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            let encoded_ref = encode_ref(&branch_ref)?;
            let state = State {
                base_main_write_gen,
                base_target_overlay_gen,
                last_overlay_gen: 0,
            };
            tx.put(&meta_key, &encoded_ref)?;
            tx.put(
                &keys::branch_pin_key(base_generation, &req.branch_id),
                &state.encode(),
            )?;
            tx.put(
                &keys::branch_ts_key(now_ms, base_generation),
                &base_generation.to_be_bytes(),
            )?;
            // Write-through fail-closed transition BEFORE committing the pin transaction so no
            // concurrent or subsequent block write can ever observe stale `ABSENT`.
            pin_marked = true;
            self.pin_cache.note_pin_created();
            Ok(branch_ref)
        });
        if result.is_err() && pin_marked {
            // Commit aborted after pre-marking `PRESENT`; invalidate to `UNKNOWN` so the next
            // write re-verifies once and avoids staying stuck in `PRESENT`.
            self.pin_cache.note_pin_deleted();
        }
        result
    }

    /// Delete a branch, removing its pin and all `\x82br/<id>\0*` overlay keys.
    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        let snap_check = self.store.snapshot()?;
        if crate::backup::is_branch_worm_locked(&snap_check, req.branch_id.as_str())? {
            return Err(Error::Unauthorized);
        }
        drop(snap_check);
        let branch_ref = self.get_branch(&req.branch_id)?;
        let active_branches = self.list_branches(None)?;
        for other in &active_branches {
            if other.branch_id != req.branch_id
                && other.status == BranchStatus::Active
                && other.parent_branch.as_ref() == Some(&req.branch_id)
            {
                return Err(Error::Conflict(
                    format!(
                        "cannot delete branch '{}' while child branch '{}' is active",
                        req.branch_id, other.branch_id
                    )
                    .into(),
                ));
            }
        }

        // Remove all overlay keys first in bounded batches so GC pins stay intact until empty.
        let overlay_prefix = keys::branch_overlay_prefix(&req.branch_id);
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(4)
            .clamp(1, SCAN_PAGE);
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let snap = self.store.snapshot()?;
            let page = snap.scan_prefix(&overlay_prefix, cursor.as_deref(), batch_limit)?;
            if page.entries.is_empty() {
                break;
            }
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            if let Some(last) = keys_to_del.last() {
                cursor = Some(last.clone());
            }
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                for key in &keys_to_del {
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            if page.next_cursor.is_none() {
                break;
            }
        }

        // Atomically drop catalog record, pin marker, and state marker.
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let meta_key = keys::branch_meta_key(&req.branch_id);
            if let Some(raw) = tx.get(&meta_key)? {
                let current = decode_ref(&raw)?;
                tx.delete(&keys::branch_pin_key(
                    current.base_generation,
                    &req.branch_id,
                ))?;
            } else {
                tx.delete(&keys::branch_pin_key(
                    branch_ref.base_generation,
                    &req.branch_id,
                ))?;
            }
            tx.delete(&meta_key)?;
            tx.delete(&keys::branch_state_key(&req.branch_id))?;
            Ok(())
        })?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    /// Compute `O(|delta|)` key differences between `source_branch` and `target_branch`.
    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        req.validate()?;
        diff_merge::diff_branches(&self.store, req)
    }

    /// Atomically merge `source_branch` into `target_branch` under the requested [`contracts::branch::MergeStrategy`].
    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        req.validate()?;
        diff_merge::merge_branch(&self.store, &self.pin_cache, req, self.now_ms())
    }
}

pub(crate) fn record_main_preimage(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
) -> Result<()> {
    let old = tx.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let hist_key = keys::branch_hist_key(user_key, write_gen)?;
    tx.put(&hist_key, &encoded)
}

fn validate_parent_chain_in_tx(
    tx: &mut Transaction<'_>,
    parent: Option<&BranchId>,
) -> Result<(Option<u64>, u64)> {
    let Some(first_parent) = parent else {
        return Ok((None, 0));
    };
    if first_parent.is_main() {
        return Ok((None, 0));
    }
    let mut cur = first_parent.clone();
    let mut first_base = None;
    let mut first_overlay_gen = 0u64;
    for depth in 0..MAX_BRANCH_DEPTH {
        let meta = get_branch_in_tx(tx, &cur)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("parent branch '{}' is not active", cur).into(),
            ));
        }
        if depth == 0 {
            first_base = Some(meta.base_generation);
            first_overlay_gen =
                read_internal_state_tx(tx, &cur, meta.base_generation)?.last_overlay_gen;
        }
        match meta.parent_branch {
            Some(next) if !next.is_main() => cur = next,
            _ => return Ok((first_base, first_overlay_gen)),
        }
    }
    Err(Error::InvalidArgument(
        "branch parent chain exceeds maximum nesting depth".into(),
    ))
}
