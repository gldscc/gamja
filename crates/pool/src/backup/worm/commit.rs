#![forbid(unsafe_code)]
//! Cross-handle striped locking and atomic conditional `TKV1` / `Store` commits for WORM locks.

use crate::{SCAN_PAGE, WRITE_WAIT};
use contracts::storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, encode_tkv1_ops};
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard};
use volume::{KvGuard, KvOp, Store};

const WORM_LOCK_SHARDS: usize = 64;
static WORM_MUTATION_LOCKS: [CachePadded<Mutex<()>>; WORM_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; WORM_LOCK_SHARDS];

/// Bounded optimistic CAS retry budget for concurrent WORM lock state transitions.
pub(super) const MAX_WORM_CAS_RETRIES: usize = 8;

/// Acquire the process-wide striped mutex for `lock_id` so separate `WormLockStore` handles
/// serialize multi-step staging and prefix cleanup for the same lock without false contention
/// across unrelated lock IDs.
///
/// Lock ordering: always acquired AFTER the exclusive side of [`super::fence`] and BEFORE
/// `crate::branch::lock_catalog()` / `lock_overlay()`.
pub(super) fn lock_worm_id(lock_id: &str) -> MutexGuard<'static, ()> {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in lock_id.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    WORM_MUTATION_LOCKS[(hash as usize) & (WORM_LOCK_SHARDS - 1)].lock()
}

pub(super) fn commit_kv_ops_replicated(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    ops: &[KvOp<'_>],
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    durability.before_write(0)?;
    let encoded = encode_tkv1_ops(
        ops.iter().map(|op| match *op {
            KvOp::Put(k, v) => KvBatchOp::Put(k, v),
            KvOp::Delete(k) => KvBatchOp::Delete(k),
        }),
        ops.len().saturating_mul(64),
    )?;
    if !durability.commit_kv_ops(0, &encoded)? {
        store.commit_kv_ops(ops, WRITE_WAIT)?;
    }
    durability.after_commit(0, store.generation()?)
}

/// Atomically evaluate `guards` and apply `ops` through the replicated `KvDurabilityPort`
/// (falling back to `Store::commit_kv_ops_checked` when running unbridged/standalone).
///
/// Returns `Ok(true)` when committed, `Ok(false)` when a guard precondition failed.
pub(super) fn commit_conditional_kv_ops_replicated(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
) -> Result<bool> {
    if ops.is_empty() {
        return Ok(true);
    }
    durability.before_write(0)?;
    let mut batch_ops = Vec::with_capacity(guards.len().saturating_add(ops.len()));
    for guard in guards {
        batch_ops.push(match *guard {
            KvGuard::Absent(k) => KvBatchOp::AssertAbsent(k),
            KvGuard::Equal(k, v) => KvBatchOp::AssertEq(k, v),
        });
    }
    for op in ops {
        batch_ops.push(match *op {
            KvOp::Put(k, v) => KvBatchOp::Put(k, v),
            KvOp::Delete(k) => KvBatchOp::Delete(k),
        });
    }
    let encoded = encode_tkv1_ops(
        batch_ops,
        guards.len().saturating_add(ops.len()).saturating_mul(64),
    )?;
    let committed = match durability.commit_conditional_kv_ops(0, &encoded)? {
        KvCommitStatus::Committed => true,
        KvCommitStatus::ConditionFailed => false,
        KvCommitStatus::Unbridged => store.commit_kv_ops_checked(guards, ops, WRITE_WAIT)?,
    };
    if !committed {
        return Ok(false);
    }
    durability.after_commit(0, store.generation()?)?;
    Ok(true)
}

pub(super) fn fits_single_batch(
    store: &Store,
    staging: &[(Vec<u8>, Vec<u8>)],
    seal: &[(Vec<u8>, Vec<u8>)],
) -> bool {
    let limits = store.limits();
    let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
    let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);
    let total_ops = staging.len().saturating_add(seal.len());
    if total_ops > max_ops {
        return false;
    }
    let total_bytes: usize = staging
        .iter()
        .chain(seal.iter())
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    total_bytes <= max_bytes
}

pub(super) fn write_kv_batches(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    entries: &[(Vec<u8>, Vec<u8>)],
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let limits = store.limits();
    let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
    let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);

    let mut start = 0usize;
    while start < entries.len() {
        let mut end = start;
        let mut batch_bytes = 0usize;
        while end < entries.len() && (end - start) < max_ops {
            let row_bytes = entries[end].0.len().saturating_add(entries[end].1.len());
            if end > start && batch_bytes.saturating_add(row_bytes) > max_bytes {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(row_bytes);
            end += 1;
        }
        let ops: Vec<KvOp<'_>> = entries[start..end]
            .iter()
            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
            .collect();
        commit_kv_ops_replicated(store, durability, &ops)?;
        start = end;
    }
    Ok(())
}

pub(super) fn delete_prefix_batches(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    prefix: &[u8],
) -> Result<()> {
    let batch_limit = store
        .limits()
        .max_write_operations
        .saturating_sub(2)
        .clamp(1, SCAN_PAGE);
    if !store.snapshot()?.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut pages = crate::PageCursorIter::from_fetcher(
        prefix,
        batch_limit,
        |after: Option<&[u8]>, limit: usize| store.snapshot()?.scan_prefix(prefix, after, limit),
    );
    while let Some(page) = pages.next_page()? {
        let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
        drop(page);
        let ops: Vec<KvOp<'_>> = keys_to_del
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        commit_kv_ops_replicated(store, durability, &ops)?;
    }
    Ok(())
}
