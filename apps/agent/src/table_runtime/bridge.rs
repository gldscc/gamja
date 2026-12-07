//! Tier 1 `pool::approval::Runtime` durability bridge for `table::TableEngine`.

use contracts::table::{TableConflict, TableId};
use model::Result;
use pool::approval::{Bytes, Runtime};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use table::engine::{DurabilityBridge, WriteContext};

/// Bridges `TableEngine` read-fences and durable mutations onto the agent's Tier 1 `Runtime`.
pub struct PoolDurabilityBridge {
    runtime: Arc<Runtime>,
    routes_kv_to_runtime: bool,
    read_fences_total: AtomicU64,
    writes_admitted_total: AtomicU64,
    writes_committed_total: AtomicU64,
    last_commit_generation: AtomicU64,
}

impl PoolDurabilityBridge {
    /// Creates a durability bridge bound to the agent's shared `pool::approval::Runtime`.
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self::with_kv_routing(runtime, true)
    }

    /// Creates a durability bridge that routes KV batches through `runtime` only when `store`
    /// matches `runtime`'s backing `Store`; independent [`pool::MicroStoreShard`] stores commit
    /// directly onto their own shard WAL/Store so multi-disk writes never leak onto Disk 0.
    pub fn for_store(runtime: Arc<Runtime>, store: &volume::Store) -> Self {
        let same_store = runtime.pool().raw_store().id() == store.id();
        Self::with_kv_routing(runtime, same_store)
    }

    fn with_kv_routing(runtime: Arc<Runtime>, routes_kv_to_runtime: bool) -> Self {
        Self {
            runtime,
            routes_kv_to_runtime,
            read_fences_total: AtomicU64::new(0),
            writes_admitted_total: AtomicU64::new(0),
            writes_committed_total: AtomicU64::new(0),
            last_commit_generation: AtomicU64::new(0),
        }
    }

    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn read_fences_total(&self) -> u64 {
        self.read_fences_total.load(Ordering::Relaxed)
    }

    pub fn writes_admitted_total(&self) -> u64 {
        self.writes_admitted_total.load(Ordering::Relaxed)
    }

    pub fn writes_committed_total(&self) -> u64 {
        self.writes_committed_total.load(Ordering::Relaxed)
    }

    pub fn last_commit_generation(&self) -> u64 {
        self.last_commit_generation.load(Ordering::Relaxed)
    }
}

impl DurabilityBridge for PoolDurabilityBridge {
    fn read_fence(&self, _table_id: TableId, _pk_bytes: Option<&[u8]>) -> Result<()> {
        if self.runtime.is_follower() {
            return Err(TableConflict::ReplicaIsFollower.into());
        }
        self.runtime.read_fence()?;
        self.read_fences_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn before_write(&self, _ctx: &WriteContext) -> Result<()> {
        self.runtime.require_writable()?;
        self.writes_admitted_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn commit_kv_ops(&self, table_id: TableId, encoded_ops: &[u8]) -> Result<bool> {
        if !self.routes_kv_to_runtime {
            return Ok(false);
        }
        self.runtime
            .commit_table_kv_batch(table_id.0, Bytes::copy_from_slice(encoded_ops))?;
        Ok(true)
    }

    fn after_commit(&self, _ctx: &WriteContext, generation: u64) -> Result<()> {
        self.writes_committed_total.fetch_add(1, Ordering::Relaxed);
        self.last_commit_generation
            .fetch_max(generation, Ordering::AcqRel);
        Ok(())
    }
}
