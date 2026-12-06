#![forbid(unsafe_code)]
//! Durability bridge and atomic `TKV1` / `Store` commit SSOT for COW branches.

use crate::{
    WRITE_WAIT,
    approval::{Runtime, is_allowed_tkv1_kv_key},
};
use bytes::Bytes;
use contracts::{branch::BranchId, table::TKV1_MAGIC};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, MutexGuard};
use std::sync::Arc;
use volume::{KvOp, Store};

const OVERLAY_LOCK_SHARDS: usize = 64;
static BRANCH_CATALOG_LOCK: Mutex<()> = Mutex::new(());
static BRANCH_OVERLAY_LOCKS: [CachePadded<Mutex<()>>; OVERLAY_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; OVERLAY_LOCK_SHARDS];

const TKV1_OP_PUT: u8 = 1;
const TKV1_OP_DELETE: u8 = 2;

/// Extension hook routing COW branch catalog and overlay mutations through writer fencing
/// and Tier-1 quorum replication (`pool::approval::Runtime`).
pub trait BranchDurabilityBridge: Send + Sync {
    /// Gates a branch mutation before staging or committing.
    fn before_write(&self) -> Result<()> {
        Ok(())
    }

    /// Commits a `TKV1` raw-KV batch through Tier-1 quorum replication.
    ///
    /// Returns `Ok(true)` when the bridge replicated and projected the batch onto `store`,
    /// or `Ok(false)` to fall back to the local `Store` commit path.
    fn commit_kv_ops(&self, _encoded_ops: &[u8]) -> Result<bool> {
        Ok(false)
    }

    /// Invoked after a branch mutation commits at `generation`.
    fn after_commit(&self, _generation: u64) -> Result<()> {
        Ok(())
    }
}

/// Default standalone [`BranchDurabilityBridge`] falling back to local `volume::Store` writes.
#[derive(Debug, Default)]
pub struct NoopBranchBridge;

impl BranchDurabilityBridge for NoopBranchBridge {}

/// [`BranchDurabilityBridge`] backed by `pool::approval::Runtime` for Tier-1 fencing and replication.
#[derive(Clone)]
pub struct PoolApprovalBranchBridge {
    runtime: Arc<Runtime>,
}

impl PoolApprovalBranchBridge {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self { runtime }
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }
}

impl BranchDurabilityBridge for PoolApprovalBranchBridge {
    fn before_write(&self) -> Result<()> {
        self.runtime.require_writable()
    }

    fn commit_kv_ops(&self, encoded_ops: &[u8]) -> Result<bool> {
        self.runtime
            .commit_table_kv_batch(0, Bytes::copy_from_slice(encoded_ops))?;
        Ok(true)
    }
}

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

pub(super) fn lock_catalog() -> MutexGuard<'static, ()> {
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

pub(super) fn lock_overlay(branch_id: &BranchId) -> MutexGuard<'static, ()> {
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

fn encode_tkv1_from_kv_ops(ops: &[KvOp<'_>]) -> Result<Vec<u8>> {
    let count = u32::try_from(ops.len())
        .map_err(|_| Error::InvalidArgument("TKV1 batch operation count exceeds u32".into()))?;
    let total_bytes: usize = 8 + ops
        .iter()
        .map(|op| match op {
            KvOp::Put(k, v) => 1 + 4 + k.len() + 4 + v.len(),
            KvOp::Delete(k) => 1 + 4 + k.len(),
        })
        .sum::<usize>();
    let mut out = Vec::with_capacity(total_bytes);
    out.extend_from_slice(TKV1_MAGIC);
    out.extend_from_slice(&count.to_be_bytes());
    for op in ops {
        match op {
            KvOp::Put(k, v) => {
                let klen = u32::try_from(k.len())
                    .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32".into()))?;
                let vlen = u32::try_from(v.len())
                    .map_err(|_| Error::InvalidArgument("TKV1 value length exceeds u32".into()))?;
                out.push(TKV1_OP_PUT);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(k);
                out.extend_from_slice(&vlen.to_be_bytes());
                out.extend_from_slice(v);
            }
            KvOp::Delete(k) => {
                let klen = u32::try_from(k.len())
                    .map_err(|_| Error::InvalidArgument("TKV1 key length exceeds u32".into()))?;
                out.push(TKV1_OP_DELETE);
                out.extend_from_slice(&klen.to_be_bytes());
                out.extend_from_slice(k);
            }
        }
    }
    Ok(out)
}

fn apply_local_kv_ops(store: &Store, ops: &[KvOp<'_>], needs_cow: bool) -> Result<()> {
    if !needs_cow {
        let overlay_guard = store.begin_overlay_write_wait(WRITE_WAIT)?;
        return overlay_guard.commit_kv_ops(ops, WRITE_WAIT);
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

/// Commit pure-KV branch overlay operations through `bridge`, falling back to `Store` WAL when unbridged.
pub(super) fn commit_kv_ops(
    store: &Store,
    bridge: &dyn BranchDurabilityBridge,
    ops: &[KvOp<'_>],
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    bridge.before_write()?;
    let encoded = encode_tkv1_from_kv_ops(ops)?;
    if !bridge.commit_kv_ops(&encoded)? {
        apply_local_kv_ops(store, ops, false)?;
    }
    bridge.after_commit(store.generation()?)
}

/// Commit owned branch catalog/pre-image/merge operations through `bridge` (with `TKV1` quorum replication
/// whenever all keys belong to `TKV1`-replicated namespaces, or gated local CoW transaction otherwise).
pub(super) fn commit_branch_ops(
    store: &Store,
    bridge: &dyn BranchDurabilityBridge,
    ops: &[OwnedKvOp],
    needs_cow: bool,
) -> Result<()> {
    if ops.is_empty() {
        return Ok(());
    }
    bridge.before_write()?;
    let kv_ops: Vec<KvOp<'_>> = ops.iter().map(OwnedKvOp::as_kv_op).collect();
    let tkv1_eligible = ops.iter().all(|op| is_allowed_tkv1_kv_key(op.key()));
    if tkv1_eligible {
        let encoded = encode_tkv1_from_kv_ops(&kv_ops)?;
        if !bridge.commit_kv_ops(&encoded)? {
            apply_local_kv_ops(store, &kv_ops, needs_cow)?;
        }
    } else {
        apply_local_kv_ops(store, &kv_ops, needs_cow)?;
    }
    bridge.after_commit(store.generation()?)
}
