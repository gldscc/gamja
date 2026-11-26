//! Tier 1 `pool::approval::Runtime` durability bridge for `table::TableEngine`.

use contracts::table::TableId;
use model::{Error, Result};
use pool::approval::{Bytes, Runtime};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use table::engine::{DurabilityBridge, WriteContext};

/// Bridges `TableEngine` read-fences and durable mutations onto the agent's Tier 1 `Runtime`.
pub struct PoolDurabilityBridge {
    runtime: Arc<Runtime>,
    read_fences_total: AtomicU64,
    writes_admitted_total: AtomicU64,
    writes_committed_total: AtomicU64,
    last_commit_generation: AtomicU64,
}

impl PoolDurabilityBridge {
    /// Creates a durability bridge bound to the agent's shared `pool::approval::Runtime`.
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self {
            runtime,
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
            return Err(Error::Conflict(
                "Tier 1 replica is a Follower; consistent reads must route to the active Primary"
                    .into(),
            ));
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
