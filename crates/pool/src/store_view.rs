//! Read-only snapshot and telemetry capabilities over a `volume::Store`.
//!
//! These sealed read-only ports let `apps/*` observers and catalogs inspect point-in-time KV
//! state, device health, and memory accounting without holding a raw mutable [`volume::Store`]
//! handle or bypassing shard-scoped replicated [`contracts::storage::KvDurabilityPort`].
#![forbid(unsafe_code)]

use crate::{
    MicroStoreShard, Pool,
    approval::{Owner, Runtime},
};
use model::Result;
use volume::{
    MemoryTelemetry, Snapshot, Store, budget::MemoryLease, device::Stats, telemetry::Counters,
    transaction::Activity,
};

/// Read-only point-in-time KV snapshot capability over a storage shard.
pub trait ReadSnapshotPort: Send + Sync {
    fn snapshot(&self) -> Result<Snapshot>;
    fn generation(&self) -> Result<u64>;
    fn store_id(&self) -> [u8; 16];
}

/// Read-only storage health, telemetry, and memory-lease accounting view.
pub trait StoreTelemetryView: Send + Sync {
    fn store_id(&self) -> [u8; 16];
    fn is_fenced(&self) -> bool;
    fn is_draining(&self) -> bool;
    fn stats(&self) -> Result<Stats>;
    fn probe_stats(&self) -> Result<Stats>;
    fn nonblocking_probe_stats(&self) -> Result<Stats>;
    fn telemetry(&self) -> Counters;
    fn memory_telemetry(&self) -> MemoryTelemetry;
    fn activity(&self) -> Activity;
    fn reusable_free_segments(&self) -> u64;
    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease>;
}

impl ReadSnapshotPort for Store {
    fn snapshot(&self) -> Result<Snapshot> {
        Store::snapshot(self)
    }

    fn generation(&self) -> Result<u64> {
        Store::generation(self)
    }

    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }
}

impl StoreTelemetryView for Store {
    fn store_id(&self) -> [u8; 16] {
        Store::id(self)
    }

    fn is_fenced(&self) -> bool {
        Store::is_fenced(self)
    }

    fn is_draining(&self) -> bool {
        Store::is_draining(self)
    }

    fn stats(&self) -> Result<Stats> {
        Store::stats(self)
    }

    fn probe_stats(&self) -> Result<Stats> {
        Store::probe_stats(self)
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        Store::nonblocking_probe_stats(self)
    }

    fn telemetry(&self) -> Counters {
        Store::telemetry(self)
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        Store::memory_telemetry(self)
    }

    fn activity(&self) -> Activity {
        Store::activity(self)
    }

    fn reusable_free_segments(&self) -> u64 {
        Store::reusable_free_segments(self)
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        Store::reserve_memory(self, bytes)
    }
}

impl ReadSnapshotPort for Pool {
    fn snapshot(&self) -> Result<Snapshot> {
        self.store.snapshot()
    }

    fn generation(&self) -> Result<u64> {
        self.store.generation()
    }

    fn store_id(&self) -> [u8; 16] {
        self.store.id()
    }
}

impl StoreTelemetryView for Pool {
    fn store_id(&self) -> [u8; 16] {
        self.store.id()
    }

    fn is_fenced(&self) -> bool {
        self.store.is_fenced()
    }

    fn is_draining(&self) -> bool {
        self.store.is_draining()
    }

    fn stats(&self) -> Result<Stats> {
        self.store.stats()
    }

    fn probe_stats(&self) -> Result<Stats> {
        self.store.probe_stats()
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        self.store.nonblocking_probe_stats()
    }

    fn telemetry(&self) -> Counters {
        self.store.telemetry()
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        self.store.memory_telemetry()
    }

    fn activity(&self) -> Activity {
        self.store.activity()
    }

    fn reusable_free_segments(&self) -> u64 {
        self.store.reusable_free_segments()
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        self.store.reserve_memory(bytes)
    }
}

impl ReadSnapshotPort for Runtime {
    fn snapshot(&self) -> Result<Snapshot> {
        self.pool().snapshot()
    }

    fn generation(&self) -> Result<u64> {
        self.pool().generation()
    }

    fn store_id(&self) -> [u8; 16] {
        self.pool().id()
    }
}

impl StoreTelemetryView for Runtime {
    fn store_id(&self) -> [u8; 16] {
        self.pool().id()
    }

    fn is_fenced(&self) -> bool {
        self.pool().is_fenced()
    }

    fn is_draining(&self) -> bool {
        self.pool().is_draining()
    }

    fn stats(&self) -> Result<Stats> {
        self.pool().stats()
    }

    fn probe_stats(&self) -> Result<Stats> {
        self.pool().probe_stats()
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        self.pool().nonblocking_probe_stats()
    }

    fn telemetry(&self) -> Counters {
        self.pool().telemetry()
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        self.pool().memory_telemetry()
    }

    fn activity(&self) -> Activity {
        self.pool().activity()
    }

    fn reusable_free_segments(&self) -> u64 {
        self.pool().reusable_free_segments()
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        self.pool().reserve_memory(bytes)
    }
}

impl ReadSnapshotPort for Owner {
    fn snapshot(&self) -> Result<Snapshot> {
        self.pool().snapshot()
    }

    fn generation(&self) -> Result<u64> {
        self.pool().generation()
    }

    fn store_id(&self) -> [u8; 16] {
        self.pool().id()
    }
}

impl StoreTelemetryView for Owner {
    fn store_id(&self) -> [u8; 16] {
        self.pool().id()
    }

    fn is_fenced(&self) -> bool {
        self.pool().is_fenced()
    }

    fn is_draining(&self) -> bool {
        self.pool().is_draining()
    }

    fn stats(&self) -> Result<Stats> {
        self.pool().stats()
    }

    fn probe_stats(&self) -> Result<Stats> {
        self.pool().probe_stats()
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        self.pool().nonblocking_probe_stats()
    }

    fn telemetry(&self) -> Counters {
        self.pool().telemetry()
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        self.pool().memory_telemetry()
    }

    fn activity(&self) -> Activity {
        self.pool().activity()
    }

    fn reusable_free_segments(&self) -> u64 {
        self.pool().reusable_free_segments()
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        self.pool().reserve_memory(bytes)
    }
}

impl MicroStoreShard {
    /// Encode and commit a pure-KV batch through this shard's replicated [`contracts::storage::KvDurabilityPort`].
    pub fn commit_replicated_kv(
        &self,
        scope_id: u64,
        ops: &[contracts::storage::KvBatchOp<'_>],
    ) -> Result<()> {
        self.kv_durability()
            .commit_replicated_batch(scope_id, ops, 128)
    }

    /// Return a read-only [`ReadSnapshotPort`] view of this shard's storage root.
    pub fn read_snapshot(&self) -> std::sync::Arc<dyn ReadSnapshotPort> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn ReadSnapshotPort>
    }

    /// Return a read-only [`StoreTelemetryView`] of this shard's storage root.
    pub fn telemetry_view(&self) -> std::sync::Arc<dyn StoreTelemetryView> {
        std::sync::Arc::clone(self.owner.runtime()) as std::sync::Arc<dyn StoreTelemetryView>
    }
}

impl ReadSnapshotPort for MicroStoreShard {
    fn snapshot(&self) -> Result<Snapshot> {
        self.store.snapshot()
    }

    fn generation(&self) -> Result<u64> {
        self.store.generation()
    }

    fn store_id(&self) -> [u8; 16] {
        self.store.id()
    }
}

impl StoreTelemetryView for MicroStoreShard {
    fn store_id(&self) -> [u8; 16] {
        self.store.id()
    }

    fn is_fenced(&self) -> bool {
        self.store.is_fenced()
    }

    fn is_draining(&self) -> bool {
        self.store.is_draining()
    }

    fn stats(&self) -> Result<Stats> {
        self.store.stats()
    }

    fn probe_stats(&self) -> Result<Stats> {
        self.store.probe_stats()
    }

    fn nonblocking_probe_stats(&self) -> Result<Stats> {
        self.store.nonblocking_probe_stats()
    }

    fn telemetry(&self) -> Counters {
        self.store.telemetry()
    }

    fn memory_telemetry(&self) -> MemoryTelemetry {
        self.store.memory_telemetry()
    }

    fn activity(&self) -> Activity {
        self.store.activity()
    }

    fn reusable_free_segments(&self) -> u64 {
        self.store.reusable_free_segments()
    }

    fn reserve_memory(&self, bytes: usize) -> Result<MemoryLease> {
        self.store.reserve_memory(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MicroStoreRouter;
    use model::{DatasetId, Error, ObjectCondition};
    use std::sync::Arc;
    use volume::Limits;

    #[test]
    fn read_views_and_object_service_sentinel_rejector_work_end_to_end() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("store-view.img");
        drop(Pool::create_image(&img, 32 << 20, Limits::default())?);
        let owner = Arc::new(Owner::open_for_serving(&[img], None, Limits::default())?);
        let router = MicroStoreRouter::for_primary_owner(Arc::clone(&owner))?;
        let shard = router.primary_shard();

        let snap_port = shard.read_snapshot();
        let telem = shard.telemetry_view();
        assert_eq!(snap_port.store_id(), owner.id());
        assert_eq!(telem.store_id(), owner.id());
        assert!(!telem.is_fenced());
        assert!(!telem.is_draining());
        assert!(snap_port.generation()? > 0);
        let _lease = telem.reserve_memory(1024)?;

        let prefix = "__";
        let sse_key = format!("{prefix}gamja_sse_key");
        let cu_key = format!("{prefix}cu_secret");

        let mut smuggled = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        smuggled.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"e","metadata":{{"{sse_key}":"x"}},"modified":1,"version":1}}"#
            )
            .as_bytes(),
        );
        let err = owner.user_objects().put_object_bytes(
            DatasetId(7),
            "obj",
            b"payload",
            ObjectCondition::Any,
            &smuggled,
        );
        assert!(matches!(err, Err(Error::InvalidArgument(_))));

        let mut smuggled_cu = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        smuggled_cu.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"e","metadata":{{"{cu_key}":"y"}},"modified":1,"version":1}}"#
            )
            .as_bytes(),
        );
        let err_cu = owner.pool().user_objects().put_object_bytes(
            DatasetId(7),
            "obj2",
            b"payload",
            ObjectCondition::Any,
            &smuggled_cu,
        );
        assert!(matches!(err_cu, Err(Error::InvalidArgument(_))));
        Ok(())
    }
}
