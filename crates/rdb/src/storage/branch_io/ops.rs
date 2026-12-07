//! Read, prefix-scan, and atomic WAL commit operations over canonical `crates/branch` views.

use super::{
    RDB_COMMIT_SEQ_KEY, has_active_child_branch, read_branch_state_snap, read_main_last_gen_snap,
    read_persisted_commit_seq_snap,
};
use crate::storage::{keys::is_rdb_row_key, tuple::collect_toast_ptrs_raw};
use branch::{BranchView, View, keys as bkeys, pin_cache_for_store};
use contracts::{
    branch::{AsOfPoint, BranchId},
    slab::ExtentPtr,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{Result, time::now_ms};
use std::sync::Arc;
use volume::{KvOp, Snapshot, Store};

/// Clamp an RDB `AS OF SYSTEM TIME` generation to `Latest` when it is at or beyond the latest
/// known store/branch generation (preserving SQL `AS OF SYSTEM TIME <large_seq>` semantics while
/// keeping `crates/branch::View::open_branch` strict for direct branch API callers).
fn clamp_rdb_as_of(snapshot: &Snapshot, as_of: Option<AsOfPoint>) -> Result<Option<AsOfPoint>> {
    match as_of {
        Some(AsOfPoint::Generation(g)) => {
            let latest = read_main_last_gen_snap(snapshot)?
                .max(read_persisted_commit_seq_snap(snapshot)?)
                .max(snapshot.generation());
            if g >= latest || !snapshot.may_contain_prefix(bkeys::HIST) {
                Ok(Some(AsOfPoint::Latest))
            } else {
                Ok(Some(AsOfPoint::Generation(g)))
            }
        }
        other => Ok(other),
    }
}

/// Read a single key through optional COW branch overlay + `as_of` history via `crates/branch`.
pub fn read_key(
    store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    let as_of = clamp_rdb_as_of(snapshot, as_of)?;
    let is_main = branch_name.is_none();
    let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
    if is_main && is_latest {
        let view = BranchView::open(store, snapshot, None, None)?;
        return view.get_with(key, |bytes| Ok(bytes.to_vec()));
    }
    let bid = match branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    let view = View::open_branch(snapshot, &bid, as_of)?;
    Ok(view.get_key(snapshot, key)?.map(|b| b.to_vec()))
}

/// Scan all keys matching `prefix` through optional COW branch overlay + `as_of` history via `crates/branch`.
pub fn scan_prefix_all(
    store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let as_of = clamp_rdb_as_of(snapshot, as_of)?;
    let is_main = branch_name.is_none();
    let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
    if is_main && is_latest {
        let view = BranchView::open(store, snapshot, None, None)?;
        let mut out = Vec::new();
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = view.scan_prefix(prefix, cursor.as_deref(), volume::tree::MAX_SCAN)?;
            if page.is_empty() {
                break;
            }
            let page_len = page.len();
            cursor = page.last().map(|(k, _)| k.clone());
            out.extend(page);
            if page_len < volume::tree::MAX_SCAN {
                break;
            }
        }
        return Ok(out);
    }

    let bid = match branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    let view = View::open_branch(snapshot, &bid, as_of)?;
    let end = bkeys::prefix_end(prefix);
    let mut out = Vec::new();
    view.scan_merged_range(snapshot, prefix, end.as_deref(), None, true, |k, v| {
        out.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })?;
    Ok(out)
}

/// A logical KV mutation to be committed to either the main trunk (with pin-gated COW history)
/// or a COW branch overlay via `Store::commit_kv_ops`.
#[derive(Clone, Debug)]
pub enum LogicalMutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Post-commit TOAST ownership outcome returned by [`commit_branch_mutations`].
#[derive(Clone, Debug, Default)]
pub struct CommitOutcome {
    /// Previously committed TOAST `ExtentPtr`s that are now unreferenced (not retained by any
    /// active branch pin or parent overlay) and safe to release via `SlabPort::release_batch`.
    pub retired_toast_to_release: Vec<ExtentPtr>,
}

/// Atomically commit `mutations`, monotonic `RDB_COMMIT_SEQ_KEY`, and any transactional
/// `outbox_records` to `store` at `commit_seq` in a single atomic WAL batch.
pub fn commit_branch_mutations(
    store: &Arc<Store>,
    branch_name: Option<&str>,
    commit_seq: u64,
    mutations: &[LogicalMutation],
    outbox_records: &[(Vec<u8>, Vec<u8>)],
) -> Result<CommitOutcome> {
    commit_branch_mutations_durable(
        store,
        &NoopKvDurabilityPort,
        0,
        branch_name,
        commit_seq,
        mutations,
        outbox_records,
    )
}

/// Atomically commit `mutations`, monotonic `RDB_COMMIT_SEQ_KEY`, and any transactional
/// `outbox_records` through shard-scoped [`KvDurabilityPort`] (`TKV1`) at `commit_seq`.
pub fn commit_branch_mutations_durable(
    store: &Arc<Store>,
    durability: &dyn KvDurabilityPort,
    scope_id: u64,
    branch_name: Option<&str>,
    commit_seq: u64,
    mutations: &[LogicalMutation],
    outbox_records: &[(Vec<u8>, Vec<u8>)],
) -> Result<CommitOutcome> {
    if mutations.is_empty() && outbox_records.is_empty() {
        return Ok(CommitOutcome::default());
    }
    let pre_snap = store.snapshot()?;
    let ts_ms = now_ms();
    let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        Vec::with_capacity(mutations.len() * 2 + outbox_records.len() + 3);
    let mut retired_toast_to_release: Vec<ExtentPtr> = Vec::new();

    if let Some(bname) = branch_name {
        let bid = BranchId::parse(bname)?;
        let has_child = has_active_child_branch(&pre_snap, &bid)?;
        let mut state = read_branch_state_snap(&pre_snap, &bid)?;
        let overlay_gen = state.last_overlay_gen.saturating_add(1).max(commit_seq);
        for m in mutations {
            let key = match m {
                LogicalMutation::Put(k, _) | LogicalMutation::Delete(k) => k,
            };
            let okey = bkeys::branch_overlay_key(&bid, key)?;
            let prev_overlay = pre_snap.get_with(&okey, |v| Ok(v.to_vec()))?;
            if has_child {
                let ohist_key = bkeys::branch_ohist_key(&bid, key, overlay_gen)?;
                let ohist_val = match prev_overlay {
                    Some(raw) => raw,
                    None => bkeys::encode_absent().to_vec(),
                };
                owned_ops.push((ohist_key, Some(ohist_val)));
            } else if is_rdb_row_key(key)
                && let Some(prev_raw) = prev_overlay.as_deref()
                && let bkeys::OverlayEntry::Live(old_tuple) = bkeys::decode_overlay_value(prev_raw)?
            {
                retired_toast_to_release.extend(collect_toast_ptrs_raw(old_tuple)?);
            }
            match m {
                LogicalMutation::Put(_, v) => {
                    owned_ops.push((okey, Some(bkeys::encode_live_value(v)?)));
                }
                LogicalMutation::Delete(_) => {
                    owned_ops.push((okey, Some(bkeys::encode_tombstone().to_vec())));
                }
            }
        }
        state.last_overlay_gen = overlay_gen;
        owned_ops.push((bkeys::branch_state_key(&bid), Some(state.encode().to_vec())));
    } else if !mutations.is_empty() {
        let pin_cache = pin_cache_for_store(store.id());
        let pins_active = pin_cache.has_any_pins_snap(&pre_snap)?;
        for m in mutations {
            let key = match m {
                LogicalMutation::Put(k, _) | LogicalMutation::Delete(k) => k,
            };
            let prev = pre_snap.get_with(key, |v| Ok(v.to_vec()))?;
            if pins_active {
                let hist_key = bkeys::branch_hist_key(key, commit_seq)?;
                let hist_val = match prev {
                    Some(old) => bkeys::encode_live_value(&old)?,
                    None => bkeys::encode_tombstone().to_vec(),
                };
                owned_ops.push((hist_key, Some(hist_val)));
            } else if is_rdb_row_key(key)
                && let Some(old) = prev.as_deref()
            {
                retired_toast_to_release.extend(collect_toast_ptrs_raw(old)?);
            }
            match m {
                LogicalMutation::Put(k, v) => owned_ops.push((k.clone(), Some(v.clone()))),
                LogicalMutation::Delete(k) => owned_ops.push((k.clone(), None)),
            }
        }
        if pins_active {
            let ts_key = bkeys::branch_ts_key(ts_ms, commit_seq);
            owned_ops.push((ts_key.to_vec(), Some(commit_seq.to_be_bytes().to_vec())));
            let prev_main = read_main_last_gen_snap(&pre_snap)?;
            if commit_seq > prev_main {
                owned_ops.push((
                    bkeys::MAIN_LAST_GEN.to_vec(),
                    Some(commit_seq.to_be_bytes().to_vec()),
                ));
            }
        }
    }

    let prev_seq = read_persisted_commit_seq_snap(&pre_snap)?;
    if commit_seq > prev_seq {
        owned_ops.push((
            RDB_COMMIT_SEQ_KEY.to_vec(),
            Some(commit_seq.to_be_bytes().to_vec()),
        ));
    }

    for (outbox_key, outbox_val) in outbox_records {
        owned_ops.push((outbox_key.clone(), Some(outbox_val.clone())));
    }

    let kv_ops: Vec<KvOp<'_>> = owned_ops
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => KvOp::Put(k.as_slice(), bytes.as_slice()),
            None => KvOp::Delete(k.as_slice()),
        })
        .collect();
    crate::storage::commit_rdb_kv_ops_durable(store, durability, scope_id, &kv_ops)?;
    Ok(CommitOutcome {
        retired_toast_to_release,
    })
}

/// Multiset difference `committed_allocs \ live_in_writes`: releases any TOAST extent allocated
/// earlier in a transaction that was subsequently overwritten or deleted before `COMMIT`.
pub(crate) fn superseded_intra_tx_toast(
    writes: &std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    committed_allocs: &[ExtentPtr],
) -> Result<Vec<ExtentPtr>> {
    let mut live_counts: std::collections::HashMap<ExtentPtr, usize> =
        std::collections::HashMap::new();
    for (k, v) in writes {
        if is_rdb_row_key(k)
            && let Some(raw) = v.as_deref()
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                *live_counts.entry(ptr).or_insert(0) += 1;
            }
        }
    }
    let mut superseded = Vec::new();
    for &ptr in committed_allocs {
        if let Some(cnt) = live_counts.get_mut(&ptr)
            && *cnt > 0
        {
            *cnt -= 1;
        } else {
            superseded.push(ptr);
        }
    }
    Ok(superseded)
}
