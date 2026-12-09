#![forbid(unsafe_code)]
//! Atomic `TKV1` / `Store` commit SSOT for COW branches over [`contracts::storage::KvDurabilityPort`].

use crate::{WRITE_WAIT, approval::is_allowed_tkv1_kv_key};
use contracts::{
    branch::BranchId,
    storage::{KvBatchOp, KvDurabilityPort, encode_tkv1_ops},
};
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard};
use volume::{KvOp, Store};

const OVERLAY_LOCK_SHARDS: usize = 64;
static BRANCH_CATALOG_LOCK: Mutex<()> = Mutex::new(());
static BRANCH_OVERLAY_LOCKS: [CachePadded<Mutex<()>>; OVERLAY_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; OVERLAY_LOCK_SHARDS];

pub(crate) enum OwnedKvOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl OwnedKvOp {
    fn key(&self) -> &[u8] {
        match self {
            Self::Put(k, _) | Self::Delete(k) => k.as_slice(),
        }
    }

    fn as_kv_op(&self) -> KvOp<'_> {
        match self {
            Self::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
            Self::Delete(k) => KvOp::Delete(k.as_slice()),
        }
    }
}

pub(crate) fn lock_catalog() -> MutexGuard<'static, ()> {
    BRANCH_CATALOG_LOCK.lock()
}

pub(super) fn branch_lock_shard(branch_id: &BranchId) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in branch_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (OVERLAY_LOCK_SHARDS - 1)
}

pub(crate) fn lock_overlay(branch_id: &BranchId) -> MutexGuard<'static, ()> {
    BRANCH_OVERLAY_LOCKS[branch_lock_shard(branch_id)].lock()
}

pub(super) fn lock_two_overlays(
    a: &BranchId,
    b: &BranchId,
) -> (MutexGuard<'static, ()>, Option<MutexGuard<'static, ()>>) {
    let sa = branch_lock_shard(a);
    let sb = branch_lock_shard(b);
    if sa == sb {
        (BRANCH_OVERLAY_LOCKS[sa].lock(), None)
    } else if sa < sb {
        (
            BRANCH_OVERLAY_LOCKS[sa].lock(),
            Some(BRANCH_OVERLAY_LOCKS[sb].lock()),
        )
    } else {
        (
            BRANCH_OVERLAY_LOCKS[sb].lock(),
            Some(BRANCH_OVERLAY_LOCKS[sa].lock()),
        )
    }
}

fn encode_kv_ops_batch(ops: &[KvOp<'_>]) -> Result<Vec<u8>> {
    encode_tkv1_ops(
        ops.iter().map(|op| match *op {
            KvOp::Put(k, v) => KvBatchOp::Put(k, v),
            KvOp::Delete(k) => KvBatchOp::Delete(k),
        }),
        ops.len() * 64,
    )
}

fn apply_local_kv_ops(store: &Store, ops: &[KvOp<'_>], needs_cow: bool) -> Result<()> {
    if !needs_cow {
        let overlay_guard = store.begin_overlay_write_wait(WRITE_WAIT)?;
        return overlay_guard
            .commit_kv_ops(ops, WRITE_WAIT)
            .map_err(volume::KvCommitFailure::into_error);
    }
    store.transaction_wait(WRITE_WAIT, |tx| {
        for op in ops {
            match op {
                KvOp::Put(k, v) => tx.put(k, v)?,
                KvOp::Delete(k) => tx.delete(k)?,
            }
        }
        Ok(())
    })
}

/// Commit pure-KV branch overlay operations through `durability`, falling back to `Store` WAL when unbridged.
pub(super) fn commit_kv_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    ops: &[KvOp<'_>],
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    durability.before_write(0)?;
    let encoded = encode_kv_ops_batch(ops)?;
    if !durability.commit_kv_ops(0, &encoded)? {
        apply_local_kv_ops(store, ops, false)?;
    }
    durability.after_commit(0, store.generation()?)
}

/// Commit owned branch catalog/pre-image/merge operations through `durability` (with `TKV1` quorum replication
/// whenever all keys belong to `TKV1`-replicated namespaces, or gated local CoW transaction otherwise).
pub(super) fn commit_branch_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    ops: &[OwnedKvOp],
    needs_cow: bool,
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    durability.before_write(0)?;
    let kv_ops: Vec<KvOp<'_>> = ops.iter().map(OwnedKvOp::as_kv_op).collect();
    let tkv1_eligible = ops.iter().all(|op| is_allowed_tkv1_kv_key(op.key()));
    if tkv1_eligible {
        let encoded = encode_kv_ops_batch(&kv_ops)?;
        if !durability.commit_kv_ops(0, &encoded)? {
            apply_local_kv_ops(store, &kv_ops, needs_cow)?;
        }
    } else {
        apply_local_kv_ops(store, &kv_ops, needs_cow)?;
    }
    durability.after_commit(0, store.generation()?)
}
