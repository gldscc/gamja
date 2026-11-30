#![forbid(unsafe_code)]
//! `O(|delta|)` branch diff and atomic multi-strategy branch merge.

use super::{
    catalog::{
        WRITE_WAIT, get_branch_from_snapshot, get_branch_in_tx, read_internal_state_tx,
        read_main_last_write_gen_tx, record_main_preimage_if_pinned,
    },
    keys::{self, OverlayEntry},
    overlay::read_base_at,
};
use contracts::branch::{
    BranchDiffEntry, BranchDiffKind, BranchId, BranchRef, BranchStatus, DiffBranchReq,
    MAX_BRANCH_DIFF_LIMIT, MergeBranchReq, MergeConflict, MergeReport, MergeStrategy,
};
use model::{Error, Result};
use std::{cmp::Ordering, sync::Arc};
use volume::{Snapshot, Store, Transaction};

const SCAN_PAGE: usize = volume::tree::MAX_SCAN;
type OverlayRow = (Vec<u8>, Option<Vec<u8>>);
type PeekRow<'a> = (&'a [u8], Option<&'a [u8]>);

/// Scan ONLY `\x82br/<source>\0` and `\x82br/<target>\0` overlay key ranges (`O(|delta|)`).
pub(super) fn diff_branches(
    store: &Arc<Store>,
    req: &DiffBranchReq,
) -> Result<Vec<BranchDiffEntry>> {
    let snap = store.snapshot()?;
    let source_ref = get_branch_from_snapshot(&snap, &req.source_branch)?;
    let target_ref = get_branch_from_snapshot(&snap, &req.target_branch)?;
    if req.source_branch == req.target_branch {
        return Ok(Vec::new());
    }
    let prefix_bytes = req
        .prefix_hex
        .as_deref()
        .map(model::hex::decode_vec)
        .transpose()?
        .unwrap_or_default();
    let limit = req.limit.unwrap_or(MAX_BRANCH_DIFF_LIMIT);

    let mut src_iter = DeltaOverlayScanner::new(&snap, &req.source_branch, &prefix_bytes);
    let mut dst_iter = DeltaOverlayScanner::new(&snap, &req.target_branch, &prefix_bytes);
    let mut entries = Vec::new();

    while entries.len() < limit {
        enum TakeSide {
            Src,
            Dst,
            Both,
        }
        let side = match (src_iter.peek()?, dst_iter.peek()?) {
            (None, None) => break,
            (Some(_), None) => TakeSide::Src,
            (None, Some(_)) => TakeSide::Dst,
            (Some((sk, _)), Some((dk, _))) => match sk.cmp(dk) {
                Ordering::Less => TakeSide::Src,
                Ordering::Greater => TakeSide::Dst,
                Ordering::Equal => TakeSide::Both,
            },
        };
        let (user_key, src_val, dst_val) = match side {
            TakeSide::Src => {
                let (k, v) = src_iter.take()?;
                (k, Some(v), None)
            }
            TakeSide::Dst => {
                let (k, v) = dst_iter.take()?;
                (k, None, Some(v))
            }
            TakeSide::Both => {
                let (k, sv) = src_iter.take()?;
                let (_, dv) = dst_iter.take()?;
                (k, Some(sv), Some(dv))
            }
        };

        if let Some(diff) = classify_diff(
            &snap,
            &source_ref,
            &target_ref,
            &user_key,
            src_val.as_ref(),
            dst_val.as_ref(),
        )? {
            entries.push(diff);
        }
    }
    Ok(entries)
}

fn classify_diff(
    snap: &Snapshot,
    source_ref: &BranchRef,
    target_ref: &BranchRef,
    user_key: &[u8],
    src_val: Option<&Option<Vec<u8>>>,
    dst_val: Option<&Option<Vec<u8>>>,
) -> Result<Option<BranchDiffEntry>> {
    let key_hex = model::hex::encode(user_key);
    let entry = match (src_val, dst_val) {
        (Some(Some(s)), Some(Some(t))) => {
            if s == t {
                return Ok(None);
            }
            BranchDiffEntry {
                key_hex,
                kind: BranchDiffKind::Modified,
                source_size: Some(s.len() as u64),
                target_size: Some(t.len() as u64),
            }
        }
        (Some(Some(s)), Some(None)) => BranchDiffEntry {
            key_hex,
            kind: BranchDiffKind::Added,
            source_size: Some(s.len() as u64),
            target_size: None,
        },
        (Some(None), Some(Some(t))) => BranchDiffEntry {
            key_hex,
            kind: BranchDiffKind::Deleted,
            source_size: None,
            target_size: Some(t.len() as u64),
        },
        (Some(None), Some(None)) => return Ok(None),
        (Some(Some(s)), None) => {
            let base = read_base_at(snap, None, target_ref.base_generation, user_key)?;
            match base {
                Some(bv) if bv == *s => return Ok(None),
                Some(bv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Modified,
                    source_size: Some(s.len() as u64),
                    target_size: Some(bv.len() as u64),
                },
                None => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Added,
                    source_size: Some(s.len() as u64),
                    target_size: None,
                },
            }
        }
        (Some(None), None) => {
            let base = read_base_at(snap, None, target_ref.base_generation, user_key)?;
            BranchDiffEntry {
                key_hex,
                kind: BranchDiffKind::Deleted,
                source_size: None,
                target_size: base.map(|b| b.len() as u64),
            }
        }
        (None, Some(Some(t))) => {
            let base = read_base_at(snap, None, source_ref.base_generation, user_key)?;
            match base {
                Some(sv) if sv == *t => return Ok(None),
                Some(sv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Modified,
                    source_size: Some(sv.len() as u64),
                    target_size: Some(t.len() as u64),
                },
                None => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Deleted,
                    source_size: None,
                    target_size: Some(t.len() as u64),
                },
            }
        }
        (None, Some(None)) => {
            let base = read_base_at(snap, None, source_ref.base_generation, user_key)?;
            match base {
                Some(sv) => BranchDiffEntry {
                    key_hex,
                    kind: BranchDiffKind::Added,
                    source_size: Some(sv.len() as u64),
                    target_size: None,
                },
                None => return Ok(None),
            }
        }
        (None, None) => return Ok(None),
    };
    Ok(Some(entry))
}

/// Atomically merge `source_branch` into `target_branch` via `volume::Store` transaction.
pub(super) fn merge_branch(
    store: &Arc<Store>,
    req: &MergeBranchReq,
    now_ms: u64,
) -> Result<MergeReport> {
    let source_entries = collect_branch_overlay(store, &req.source_branch)?;
    store.transaction_wait(WRITE_WAIT, |tx| {
        let mut source_ref = get_branch_in_tx(tx, &req.source_branch)?;
        if source_ref.status != BranchStatus::Active {
            return Err(Error::Conflict(format!(
                "source branch '{}' is not active",
                req.source_branch
            )));
        }
        let source_state =
            read_internal_state_tx(tx, &req.source_branch, source_ref.base_generation)?;

        let mut target_branch_state = if req.target_branch.is_main() {
            None
        } else {
            let tref = get_branch_in_tx(tx, &req.target_branch)?;
            if tref.status != BranchStatus::Active {
                return Err(Error::Conflict(format!(
                    "target branch '{}' is not active",
                    req.target_branch
                )));
            }
            let tstate = read_internal_state_tx(tx, &req.target_branch, tref.base_generation)?;
            Some((tref, tstate))
        };

        if req.strategy == MergeStrategy::FastForward {
            check_fast_forward_precondition(
                tx,
                &req.target_branch,
                &source_ref,
                source_state,
                target_branch_state.as_ref(),
            )?;
        }

        let conflicts = detect_conflicts_in_tx(
            tx,
            &req.target_branch,
            source_ref.base_generation,
            &source_entries,
        )?;

        if req.strategy == MergeStrategy::FailOnConflict && !conflicts.is_empty() {
            return Ok(MergeReport {
                source_branch: req.source_branch.clone(),
                target_branch: req.target_branch.clone(),
                strategy: req.strategy,
                merged_keys: 0,
                deleted_keys: 0,
                overwritten_keys: 0,
                conflicts,
                committed_generation: None,
                merged_at_ms: now_ms,
            });
        }

        let write_gen = tx.generation().saturating_add(1);
        let mut merged_keys = 0u64;
        let mut deleted_keys = 0u64;
        let overwritten_keys = conflicts.len() as u64;

        if req.target_branch.is_main() {
            for (uk, val_opt) in &source_entries {
                record_main_preimage_if_pinned(tx, uk, write_gen)?;
                match val_opt {
                    Some(val) => {
                        tx.put(uk, val)?;
                        merged_keys = merged_keys.saturating_add(1);
                    }
                    None => {
                        tx.delete(uk)?;
                        deleted_keys = deleted_keys.saturating_add(1);
                    }
                }
            }
            tx.put(keys::BRANCH_MAIN_LAST_GEN_KEY, &write_gen.to_be_bytes())?;
            tx.put(
                &keys::branch_ts_key(now_ms, write_gen),
                &write_gen.to_be_bytes(),
            )?;
        } else if let Some((mut tref, mut tstate)) = target_branch_state.take() {
            for (uk, val_opt) in &source_entries {
                let okey = keys::branch_overlay_key(&req.target_branch, uk)?;
                if tx.get(&okey)?.is_none() {
                    tref.overlay_key_count = tref.overlay_key_count.saturating_add(1);
                }
                match val_opt {
                    Some(val) => {
                        tx.put(&okey, &keys::encode_live_value(val)?)?;
                        merged_keys = merged_keys.saturating_add(1);
                    }
                    None => {
                        tx.put(&okey, &keys::encode_tombstone())?;
                        deleted_keys = deleted_keys.saturating_add(1);
                    }
                }
            }
            tstate.last_overlay_gen = write_gen;
            let encoded_tref =
                serde_json::to_vec(&tref).map_err(|e| Error::Backend(Box::new(e)))?;
            tx.put(&keys::branch_meta_key(&req.target_branch), &encoded_tref)?;
            tx.put(
                &keys::branch_state_key(&req.target_branch),
                &tstate.encode(),
            )?;
        }

        source_ref.status = BranchStatus::Merged;
        let encoded_src =
            serde_json::to_vec(&source_ref).map_err(|e| Error::Backend(Box::new(e)))?;
        tx.put(&keys::branch_meta_key(&req.source_branch), &encoded_src)?;

        Ok(MergeReport {
            source_branch: req.source_branch.clone(),
            target_branch: req.target_branch.clone(),
            strategy: req.strategy,
            merged_keys,
            deleted_keys,
            overwritten_keys,
            conflicts: Vec::new(),
            committed_generation: Some(write_gen),
            merged_at_ms: now_ms,
        })
    })
}

fn check_fast_forward_precondition(
    tx: &mut Transaction<'_>,
    target_branch: &BranchId,
    source_ref: &BranchRef,
    source_state: super::catalog::BranchInternalState,
    target_state_opt: Option<&(BranchRef, super::catalog::BranchInternalState)>,
) -> Result<()> {
    if target_branch.is_main() {
        let current_main_gen = read_main_last_write_gen_tx(tx)?;
        if current_main_gen > source_state.base_main_write_gen {
            return Err(Error::Conflict(
                "fast-forward merge rejected: main changed since branch point".into(),
            ));
        }
        return Ok(());
    }
    let Some((tref, tstate)) = target_state_opt else {
        return Err(Error::NotFound);
    };
    let same_lineage = source_ref.parent_branch.as_ref() == Some(target_branch);
    let target_mutated = if same_lineage {
        tstate.last_overlay_gen > source_state.base_target_overlay_gen
    } else {
        tref.overlay_key_count > 0 || tstate.last_overlay_gen > 0
    };
    if target_mutated {
        return Err(Error::Conflict(
            "fast-forward merge rejected: target branch overlay changed since branch point".into(),
        ));
    }
    Ok(())
}

fn detect_conflicts_in_tx(
    tx: &mut Transaction<'_>,
    target_branch: &BranchId,
    source_base_gen: u64,
    source_entries: &[(Vec<u8>, Option<Vec<u8>>)],
) -> Result<Vec<MergeConflict>> {
    let mut conflicts = Vec::new();
    for (uk, src_val) in source_entries {
        let source_kind = if src_val.is_some() {
            BranchDiffKind::Modified
        } else {
            BranchDiffKind::Deleted
        };
        let source_size = src_val.as_ref().map(|v| v.len() as u64);

        if target_branch.is_main() {
            let hist_prefix = keys::branch_hist_prefix(uk)?;
            let after = keys::branch_hist_key(uk, source_base_gen)?;
            let scan = tx.scan(Some(&after), 1)?;
            if let Some((hk, _)) = scan.entries.first()
                && hk.starts_with(&hist_prefix)
            {
                let cur_target = tx.get(uk)?;
                if cur_target.as_deref() != src_val.as_deref() {
                    conflicts.push(MergeConflict {
                        key_hex: model::hex::encode(uk),
                        source_kind,
                        source_size,
                        target_size: cur_target.map(|v| v.len() as u64),
                        reason: "key modified on main since branch point".into(),
                    });
                }
            }
        } else {
            let okey = keys::branch_overlay_key(target_branch, uk)?;
            if let Some(raw_target) = tx.get(&okey)? {
                let target_val = match keys::decode_overlay_value(&raw_target)? {
                    OverlayEntry::Live(bytes) => Some(bytes),
                    OverlayEntry::Tombstone => None,
                };
                if target_val != src_val.as_deref() {
                    conflicts.push(MergeConflict {
                        key_hex: model::hex::encode(uk),
                        source_kind,
                        source_size,
                        target_size: target_val.map(|v| v.len() as u64),
                        reason: format!(
                            "overlapping key modified in both source and target '{}' overlays",
                            target_branch
                        ),
                    });
                }
            }
        }
    }
    Ok(conflicts)
}

fn collect_branch_overlay(store: &Arc<Store>, branch_id: &BranchId) -> Result<Vec<OverlayRow>> {
    let snap = store.snapshot()?;
    let prefix = keys::branch_overlay_prefix(branch_id);
    if !snap.may_contain_prefix(&prefix) {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(&prefix, cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            break;
        }
        for (k, v) in &page.entries {
            let Some(uk) = k.strip_prefix(prefix.as_slice()) else {
                return Ok(entries);
            };
            let decoded = match keys::decode_overlay_value(v)? {
                OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                OverlayEntry::Tombstone => None,
            };
            entries.push((uk.to_vec(), decoded));
        }
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    Ok(entries)
}

struct DeltaOverlayScanner<'a> {
    snap: &'a Snapshot,
    branch_prefix: Vec<u8>,
    scan_prefix: Vec<u8>,
    cursor: Option<Vec<u8>>,
    exhausted: bool,
    buf: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pos: usize,
}

impl<'a> DeltaOverlayScanner<'a> {
    fn new(snap: &'a Snapshot, branch_id: &BranchId, user_prefix: &[u8]) -> Self {
        if branch_id.is_main() {
            return Self {
                snap,
                branch_prefix: Vec::new(),
                scan_prefix: Vec::new(),
                cursor: None,
                exhausted: true,
                buf: Vec::new(),
                pos: 0,
            };
        }
        let branch_prefix = keys::branch_overlay_prefix(branch_id);
        let mut scan_prefix = Vec::with_capacity(branch_prefix.len() + user_prefix.len());
        scan_prefix.extend_from_slice(&branch_prefix);
        scan_prefix.extend_from_slice(user_prefix);
        let exhausted = !snap.may_contain_prefix(&scan_prefix);
        Self {
            snap,
            branch_prefix,
            scan_prefix,
            cursor: None,
            exhausted,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn refill(&mut self) -> Result<()> {
        if self.exhausted || self.pos < self.buf.len() {
            return Ok(());
        }
        self.buf.clear();
        self.pos = 0;
        let page = self
            .snap
            .scan_prefix(&self.scan_prefix, self.cursor.as_deref(), SCAN_PAGE)?;
        if page.entries.is_empty() {
            self.exhausted = true;
            return Ok(());
        }
        for (k, v) in &page.entries {
            let Some(uk) = k.strip_prefix(self.branch_prefix.as_slice()) else {
                self.exhausted = true;
                break;
            };
            let val = match keys::decode_overlay_value(v)? {
                OverlayEntry::Live(bytes) => Some(bytes.to_vec()),
                OverlayEntry::Tombstone => None,
            };
            self.buf.push((uk.to_vec(), val));
        }
        if page.next_cursor.is_none() {
            self.exhausted = true;
        } else {
            self.cursor = page.next_cursor.clone();
        }
        Ok(())
    }

    fn peek(&mut self) -> Result<Option<PeekRow<'_>>> {
        self.refill()?;
        Ok(self
            .buf
            .get(self.pos)
            .map(|(k, v)| (k.as_slice(), v.as_deref())))
    }

    fn take(&mut self) -> Result<OverlayRow> {
        self.refill()?;
        let item = std::mem::take(&mut self.buf[self.pos]);
        self.pos += 1;
        Ok(item)
    }
}
