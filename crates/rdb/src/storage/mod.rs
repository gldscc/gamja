//! Storage substrate for `crates/rdb`: deterministic multi-disk `RdbStoreRouter`,
//! order-preserving binary keys, compact `GJRDT1` tuples with `SlabFabric` TOAST,
//! and zero-copy `0ms` COW SQL branching + `AS OF SYSTEM TIME` via `crates/branch`.

pub mod branch_io;
pub mod gc_roots;
pub mod keys;
pub mod tuple;

pub use gc_roots::{RdbExtentRootVisitor, visit_rdb_snapshot_extents};

use model::Result;
use std::sync::Arc;
use volume::Store;

/// Deterministic multi-disk shard router for `crates/rdb`.
///
/// Implemented by `apps/agent/src/runtime/rdb.rs` over `pool::MicroStoreRouter`
/// (with zero `self.primary` fallback) and by [`SingleStoreRouter`] for single-disk/unit tests.
pub trait RdbStoreRouter: Send + Sync {
    /// Resolve the healthy [`volume::Store`] owning the logical database/table shard key.
    fn store_for_shard(&self, shard_key: &[u8]) -> Result<Arc<Store>>;

    /// Return all locally mounted healthy shard stores for startup recovery
    /// (`commit_seq` monotonic hydration and persisted SQS outbox drain).
    fn all_stores(&self) -> Vec<Arc<Store>> {
        Vec::new()
    }
}

/// Deterministic shard key for a `(root_db_id, table_oid)` storage domain.
///
/// COW child branches route onto their root ancestor's shard so `0ms` branch creation
/// and `crates/branch::OverlayView` reads share the exact underlying `volume::Store`.
pub fn shard_key_for_table(root_db_id: u32, table_oid: u32) -> [u8; 8] {
    let mut key = [0u8; 8];
    key[..4].copy_from_slice(&root_db_id.to_be_bytes());
    key[4..].copy_from_slice(&table_oid.to_be_bytes());
    key
}

/// Single-store router for standalone single-disk nodes and unit tests.
#[derive(Clone)]
pub struct SingleStoreRouter {
    store: Arc<Store>,
}

impl SingleStoreRouter {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

impl RdbStoreRouter for SingleStoreRouter {
    fn store_for_shard(&self, _shard_key: &[u8]) -> Result<Arc<Store>> {
        Ok(Arc::clone(&self.store))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        vec![Arc::clone(&self.store)]
    }
}
