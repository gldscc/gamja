#![forbid(unsafe_code)]
//! Branch catalog mutations (`create_branch`, `delete_branch`, `put_main`, `delete_main`, `merge_branch`).

use super::{
    BranchStore,
    query::{read_internal_state_snap, read_main_last_write_gen_snap},
};
use crate::{
    SCAN_PAGE,
    branch::{
        commit::{OwnedKvOp, commit_branch_ops, lock_catalog, lock_overlay},
        diff_merge::{self, DiffReadStats},
    },
};
use branch::{
    BackfillOp, BackfillReport, BackfillStepReport, ChangePage, ChangeScanStats,
    DEFAULT_BACKFILL_BATCH, DEFAULT_PRUNE_BATCH, MAX_BRANCH_DEPTH, PruneOwner,
    codec::{State, decode_ref, encode_ref},
    keys::{self, HistoryChangeKind},
    view::{get_branch_from_snapshot, resolve_as_of_snapshot},
};
use contracts::branch::{
    AsOfPoint, BranchId, BranchRef, BranchStatus, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
    DiffPage, MAX_BRANCH_DIFF_LIMIT, MergeBranchReq, MergeReport,
};
use model::{Error, Result};
use volume::{Snapshot, Transaction};

impl BranchStore {
    /// Record a timestamp-to-generation index entry for `AsOfPoint::TimestampMs` time-travel.
    pub fn record_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let gen_num = snap.generation();
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        drop(snap);
        let mut ops = Vec::with_capacity(2);
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(timestamp_ms, gen_num).to_vec(),
            gen_num.to_be_bytes().to_vec(),
        ));
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        Ok(gen_num)
    }

    /// Write a key on `main`, saving a COW pre-image in `\x82branch_hist/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn put_main(&self, key: &[u8], value: &[u8]) -> Result<u64> {
        self.mutate_main(key, Some(value))
    }

    /// Delete a key on `main`, saving a COW pre-image in `\x82branch_hist/` and a generation-ordered
    /// change entry in `\x82branch_hgen/` in the exact same atomic batch.
    pub fn delete_main(&self, key: &[u8]) -> Result<u64> {
        self.mutate_main(key, None)
    }

    fn mutate_main(&self, key: &[u8], value: Option<&[u8]>) -> Result<u64> {
        if keys::is_internal_branch_key(key) {
            return Err(Error::InvalidArgument(
                if value.is_some() {
                    "cannot overwrite internal branch keyspace"
                } else {
                    "cannot delete internal branch keyspace"
                }
                .into(),
            ));
        }
        let now_ms = self.now_ms();
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let write_gen = snap.generation().saturating_add(1);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        let change = if value.is_some() {
            HistoryChangeKind::Put
        } else {
            HistoryChangeKind::Delete
        };
        let mut ops = Vec::with_capacity(6);
        ops.extend(record_main_preimage_ops(&snap, key, write_gen, change)?);
        ops.push(OwnedKvOp::Put(
            keys::MAIN_LAST_GEN.to_vec(),
            write_gen.to_be_bytes().to_vec(),
        ));
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(now_ms, write_gen).to_vec(),
            write_gen.to_be_bytes().to_vec(),
        ));
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        match value {
            Some(val) => ops.push(OwnedKvOp::Put(key.to_vec(), val.to_vec())),
            None => ops.push(OwnedKvOp::Delete(key.to_vec())),
        }
        drop(snap);
        commit_branch_ops(&self.store, self.bridge(), &ops, true)?;
        Ok(write_gen)
    }

    /// Create a new branch in a single atomic metadata transaction (`O(1)`, 0 data bytes copied).
    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        let now_ms = self.now_ms();

        let _catalog_guard = lock_catalog();
        let _parent_guard = req
            .parent_branch
            .as_ref()
            .filter(|parent| !parent.is_main())
            .map(lock_overlay);
        let snap = self.store.snapshot()?;
        let resolved_as_of_gen = match req.as_of {
            Some(AsOfPoint::Generation(g)) => {
                Some(resolve_as_of_snapshot(&snap, AsOfPoint::Generation(g))?)
            }
            Some(AsOfPoint::TimestampMs(ts)) => {
                Some(resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(ts))?)
            }
            Some(AsOfPoint::Latest) | None => None,
        };
        let meta_key = keys::branch_meta_key(&req.branch_id);
        if snap.get_with(&meta_key, |_| Ok(()))?.is_some() {
            return Err(Error::Conflict(
                format!("branch '{}' already exists", req.branch_id).into(),
            ));
        }
        let (parent_base_gen, base_target_overlay_gen) =
            validate_parent_chain_in_snap(&snap, req.parent_branch.as_ref())?;
        let current_gen = snap.generation();
        let base_generation = match resolved_as_of_gen {
            Some(g) => g,
            None => parent_base_gen.unwrap_or(current_gen),
        };
        let base_timestamp_ms = match req.as_of {
            Some(AsOfPoint::TimestampMs(ts)) => ts,
            _ => now_ms,
        };
        let base_main_write_gen = read_main_last_write_gen_snap(&snap)?.min(base_generation);
        let stamp_marker = branch::should_stamp_ready_marker(&snap)?;
        drop(snap);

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
        let encoded_state = state.encode().to_vec();
        let mut ops = Vec::with_capacity(5);
        ops.push(OwnedKvOp::Put(meta_key, encoded_ref));
        ops.push(OwnedKvOp::Put(
            keys::branch_pin_key(base_generation, &req.branch_id),
            encoded_state.clone(),
        ));
        ops.push(OwnedKvOp::Put(
            keys::branch_state_key(&req.branch_id),
            encoded_state,
        ));
        ops.push(OwnedKvOp::Put(
            keys::branch_ts_key(now_ms, base_generation).to_vec(),
            base_generation.to_be_bytes().to_vec(),
        ));
        if stamp_marker {
            ops.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }

        // Write-through fail-closed transition BEFORE committing the pin transaction so no
        // concurrent or subsequent block write can ever observe stale `ABSENT`.
        self.pin_cache.note_pin_created();
        let result = commit_branch_ops(&self.store, self.bridge(), &ops, true);
        if result.is_err() {
            // Commit aborted after pre-marking `PRESENT`; invalidate to `UNKNOWN` so the next
            // write re-verifies once and avoids staying stuck in `PRESENT`.
            self.pin_cache.note_pin_deleted();
        }
        result.map(|()| branch_ref)
    }

    /// Delete a branch using a durable deletion fence committed before overlay cleanup (B7).
    ///
    /// 1. Commit `BranchStatus::Deleted` into `\x82branch_meta/<id>` with `sync = true` BEFORE
    ///    removing any overlay keys so readers immediately stop resolving the branch (never
    ///    exposing underlying base values on partial cleanup).
    /// 2. Drain `\x82br/<id>\0*` and `\x82branch_ohist/<id>\0*` in bounded batches (idempotent and
    ///    resumable on retry or restart via [`Self::resume_pending_deletions`]).
    /// 3. Atomically delete pin, meta, and state markers.
    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        let _catalog_guard = lock_catalog();
        let _overlay_guard = lock_overlay(&req.branch_id);
        let snap_check = self.store.snapshot()?;
        if crate::backup::is_branch_worm_locked(&snap_check, req.branch_id.as_str())? {
            return Err(Error::Unauthorized);
        }
        drop(snap_check);
        let branch_ref = self.get_branch(&req.branch_id)?;
        if branch_ref.status == BranchStatus::Merging {
            return Err(Error::Conflict(
                "cannot delete a branch with an unfinished merge".into(),
            ));
        }
        if branch_ref.status != BranchStatus::Deleted {
            let active_branches = self.list_branches(None)?;
            for other in &active_branches {
                if other.branch_id != req.branch_id
                    && other.status != BranchStatus::Deleted
                    && other.parent_branch.as_ref() == Some(&req.branch_id)
                {
                    return Err(Error::Conflict(
                        format!(
                            "cannot delete branch '{}' while child branch '{}' is retained",
                            req.branch_id, other.branch_id
                        )
                        .into(),
                    ));
                }
            }

            // Durable fence: mark branch as Deleted in catalog BEFORE deleting any overlay keys.
            let mut fenced = branch_ref.clone();
            fenced.status = BranchStatus::Deleted;
            let meta_key = keys::branch_meta_key(&req.branch_id);
            let fence_ops = [OwnedKvOp::Put(meta_key, encode_ref(&fenced)?)];
            commit_branch_ops(&self.store, self.bridge(), &fence_ops, true)?;
        }

        self.finalize_fenced_branch_delete(&branch_ref)
    }

    /// Resume and finalize any branch deletions that were durably fenced (`BranchStatus::Deleted`)
    /// before a crash or interruption (B7). Safe to call on startup and idempotent on retries.
    ///
    /// Enforces the exact same active WORM-lock retention guard as [`Self::delete_branch`]: any
    /// branch protected by an active WORM lock is skipped without deletion, and an error on one
    /// branch never halts draining remaining pending branches (the first non-WORM error is
    /// returned after the scan finishes).
    pub fn resume_pending_deletions(&self) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        if !snap.may_contain_prefix(keys::META) {
            return Ok(0);
        }
        let mut pending = Vec::new();
        crate::scan_prefix_paged(&snap, keys::META).visit(|_, value| {
            let item = decode_ref(value)?;
            if item.status == BranchStatus::Deleted {
                pending.push(item);
            }
            Ok(())
        })?;
        drop(snap);

        let mut finalized = 0usize;
        let mut first_err: Option<Error> = None;
        for branch_ref in pending {
            let _overlay_guard = lock_overlay(&branch_ref.branch_id);
            match self.finalize_fenced_branch_delete(&branch_ref) {
                Ok(()) => finalized += 1,
                Err(Error::Unauthorized) => {
                    // Active WORM retention lock: skip without deleting and continue draining
                    // remaining non-WORM pending deletions.
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(finalized)
    }

    fn finalize_fenced_branch_delete(&self, branch_ref: &BranchRef) -> Result<()> {
        let snap_check = self.store.snapshot()?;
        if crate::backup::is_branch_worm_locked(&snap_check, branch_ref.branch_id.as_str())? {
            return Err(Error::Unauthorized);
        }
        drop(snap_check);

        // Remove all overlay and overlay-history keys in bounded batches while GC pins remain
        // intact until empty.
        for prefix in [
            keys::branch_overlay_prefix(&branch_ref.branch_id),
            keys::branch_ohist_branch_prefix(&branch_ref.branch_id),
        ] {
            self.delete_prefix_batches(&prefix)?;
        }

        // Atomically drop pin marker, fenced catalog tombstone, and state marker.
        let meta_key = keys::branch_meta_key(&branch_ref.branch_id);
        let snap = self.store.snapshot()?;
        let pin_key = if let Some(current) = snap.get_with(&meta_key, decode_ref)? {
            keys::branch_pin_key(current.base_generation, &branch_ref.branch_id)
        } else {
            keys::branch_pin_key(branch_ref.base_generation, &branch_ref.branch_id)
        };
        drop(snap);
        let final_ops = [
            OwnedKvOp::Delete(pin_key),
            OwnedKvOp::Delete(meta_key),
            OwnedKvOp::Delete(keys::branch_state_key(&branch_ref.branch_id)),
            OwnedKvOp::Delete(keys::branch_merge_binding_key(&branch_ref.branch_id)),
        ];
        commit_branch_ops(&self.store, self.bridge(), &final_ops, true)?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    /// Compute `O(|delta|)` typed differences between `source_branch` and `target_branch`.
    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        Ok(self.diff_branches_with_stats(req)?.0)
    }

    /// Compute `O(|delta|)` typed differences and return exact data-key read counters.
    pub fn diff_branches_with_stats(
        &self,
        req: &DiffBranchReq,
    ) -> Result<(DiffPage, DiffReadStats)> {
        req.validate()?;
        let before = self.store.logical_key_reads();
        let page = diff_merge::diff_branches(&self.store, &self.registry, req)?;
        Ok((
            page,
            DiffReadStats {
                logical_key_reads: self.store.logical_key_reads().saturating_sub(before),
            },
        ))
    }

    /// Merge `source_branch` into `target_branch` through registered per-service write-path appliers.
    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        Ok(self
            .merge_branch_with_page_size(req, MAX_BRANCH_DIFF_LIMIT)?
            .0)
    }

    /// Merge `source_branch` with an explicit page size (bounded to `1..=1000`) and return read stats.
    pub fn merge_branch_with_page_size(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
    ) -> Result<(MergeReport, DiffReadStats)> {
        self.merge_branch_checked(req, page_size, |_| Ok(()))
    }

    /// Routed callers validate merge-ID uniqueness across shards while the canonical execution
    /// lock is held. A single-store caller has no additional shards to check.
    pub fn merge_branch_checked(
        &self,
        req: &MergeBranchReq,
        page_size: usize,
        check_identity: impl FnOnce(&str) -> Result<()>,
    ) -> Result<(MergeReport, DiffReadStats)> {
        req.validate()?;
        let before = self.store.logical_key_reads();
        let report = diff_merge::merge_branch_with_page_size(
            &self.store,
            self.bridge(),
            &self.registry,
            req,
            self.now_ms(),
            page_size,
            check_identity,
        )?;
        Ok((
            report,
            DiffReadStats {
                logical_key_reads: self.store.logical_key_reads().saturating_sub(before),
            },
        ))
    }

    /// A retained merge identity is never reusable on another shard or incarnation.
    pub fn has_merge_id(&self, id: &str) -> Result<bool> {
        Ok(self
            .store
            .snapshot()?
            .get_with(&keys::branch_merge_key(id)?, |_| Ok(()))?
            .is_some())
    }

    /// Enumerate main-trunk keys changed strictly after `base_generation` via `\x82branch_hgen/`.
    ///
    /// Fails closed with retryable [`branch::BranchHistoryIndexPending`] until the format marker
    /// is committed.
    pub fn changed_since(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<ChangePage> {
        let snap = self.store.snapshot()?;
        branch::changed_since(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Identical to [`Self::changed_since`], also returning seek and index-key read counters.
    pub fn changed_since_counted(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(ChangePage, ChangeScanStats)> {
        let snap = self.store.snapshot()?;
        branch::changed_since_counted(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Execute one bounded, crash-resumable backfill batch from `\x82branch_hist/` to
    /// `\x82branch_hgen/` through this store's [`contracts::storage::KvDurabilityPort`].
    pub fn backfill_history_index_step(&self, batch_limit: usize) -> Result<BackfillStepReport> {
        let _catalog_guard = lock_catalog();
        branch::backfill_history_index_step_with(&self.store, batch_limit, |ops| {
            self.commit_backfill_ops(ops)
        })
    }

    /// Run resumable `\x82branch_hist/` -> `\x82branch_hgen/` backfill to completion.
    pub fn backfill_history_index(&self) -> Result<BackfillReport> {
        let _catalog_guard = lock_catalog();
        branch::backfill_history_index_with(&self.store, DEFAULT_BACKFILL_BATCH, |ops| {
            self.commit_backfill_ops(ops)
        })
    }

    /// Run open-time backfill only when pre-existing history or branch/timestamp metadata exists
    /// without the ready marker, guaranteeing zero writes on unbranched stores.
    pub fn backfill_history_index_if_needed(&self) -> Result<()> {
        let snap = self.store.snapshot()?;
        if !branch::needs_history_index_backfill(&snap)? {
            return Ok(());
        }
        drop(snap);
        self.backfill_history_index()?;
        Ok(())
    }

    /// Atomically prune Pool-owned `\x82branch_hist/` and `\x82branch_hgen/` entries with
    /// `write_gen <= max_gen_inclusive` (or all retained Pool history when `None`).
    ///
    /// Leaves RDB-owned (`\x83rdb/*`, which carries TOAST pointers) and Table-owned (`\x82tbl/*`)
    /// history untouched for their respective owners.
    pub fn prune_history_through(&self, max_gen_inclusive: Option<u64>) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        branch::prune_history_through_with(
            &self.store,
            PruneOwner::Pool,
            max_gen_inclusive,
            DEFAULT_PRUNE_BATCH,
            |keys_to_del| self.commit_delete_keys(keys_to_del),
        )
    }

    /// Atomically prune unpinned Pool-owned `\x82branch_hist/` and `\x82branch_hgen/` entries.
    ///
    /// Leaves RDB-owned (`\x83rdb/*`, which carries TOAST pointers) and Table-owned (`\x82tbl/*`)
    /// history untouched for their respective owners.
    pub fn prune_unpinned_history(&self) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        branch::prune_unpinned_history_with(
            &self.store,
            PruneOwner::Pool,
            DEFAULT_PRUNE_BATCH,
            |keys_to_del| self.commit_delete_keys(keys_to_del),
        )
    }

    fn commit_backfill_ops(&self, ops: &[BackfillOp]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let owned: Vec<OwnedKvOp> = ops
            .iter()
            .map(|op| match op {
                BackfillOp::Put(k, v) => OwnedKvOp::Put(k.clone(), v.clone()),
                BackfillOp::Delete(k) => OwnedKvOp::Delete(k.clone()),
            })
            .collect();
        commit_branch_ops(&self.store, self.bridge(), &owned, false)
    }

    fn commit_delete_keys(&self, keys_to_del: &[Vec<u8>]) -> Result<()> {
        if keys_to_del.is_empty() {
            return Ok(());
        }
        let owned: Vec<OwnedKvOp> = keys_to_del
            .iter()
            .map(|k| OwnedKvOp::Delete(k.clone()))
            .collect();
        commit_branch_ops(&self.store, self.bridge(), &owned, false)
    }

    fn delete_prefix_batches(&self, prefix: &[u8]) -> Result<()> {
        let batch_limit = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(4)
            .clamp(1, SCAN_PAGE);
        if !self.store.snapshot()?.may_contain_prefix(prefix) {
            return Ok(());
        }
        let mut pages = crate::PageCursorIter::from_fetcher(
            prefix,
            batch_limit,
            |after: Option<&[u8]>, limit: usize| {
                self.store.snapshot()?.scan_prefix(prefix, after, limit)
            },
        );
        while let Some(page) = pages.next_page()? {
            let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
            drop(page);
            let ops: Vec<OwnedKvOp> = keys_to_del.into_iter().map(OwnedKvOp::Delete).collect();
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }
}

pub(crate) fn record_main_preimage(
    tx: &mut Transaction<'_>,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<()> {
    let old = tx.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let (hist_key, hist_gen_key) = keys::branch_hist_pair_keys(user_key, write_gen)?;
    tx.put(&hist_key, &encoded)?;
    tx.put(&hist_gen_key, &change.encode())
}

pub(crate) fn record_main_preimage_ops(
    snap: &Snapshot,
    user_key: &[u8],
    write_gen: u64,
    change: HistoryChangeKind,
) -> Result<[OwnedKvOp; 2]> {
    let old = snap.get(user_key)?;
    let encoded = match old {
        Some(bytes) => keys::encode_live_value(&bytes)?,
        None => keys::encode_tombstone().to_vec(),
    };
    let (hist_key, hist_gen_key) = keys::branch_hist_pair_keys(user_key, write_gen)?;
    Ok([
        OwnedKvOp::Put(hist_key, encoded),
        OwnedKvOp::Put(hist_gen_key, change.encode().to_vec()),
    ])
}

fn validate_parent_chain_in_snap(
    snap: &Snapshot,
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
        let meta = get_branch_from_snapshot(snap, &cur)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("parent branch '{}' is not active", cur).into(),
            ));
        }
        if depth == 0 {
            first_base = Some(meta.base_generation);
            first_overlay_gen =
                read_internal_state_snap(snap, &cur, meta.base_generation)?.last_overlay_gen;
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
