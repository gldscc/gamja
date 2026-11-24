//! Streaming workload API over a new local native `pool::Pool` image.
use crate::{Result, settings::Settings};
use model::{DatasetId, Result as StorageResult, UploadRequest};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

pub struct Backend {
    pool: pool::Pool,
    storage: Arc<pool::Objects>,
}

impl Backend {
    pub fn initialize(path: &Path, settings: &Settings) -> Result<()> {
        drop(pool::Pool::create_image(
            path.join("pool.img"),
            settings.capacity_bytes,
            settings.native_limits()?,
        )?);
        Ok(())
    }

    pub fn open(path: &Path, settings: &Settings) -> Result<Self> {
        let pool = pool::Pool::open(&[path.join("pool.img")], settings.native_limits()?)?;
        let storage = pool.objects();
        Ok(Self { pool, storage })
    }

    pub fn upload(
        &self,
        request: &UploadRequest,
        input: &mut dyn Read,
    ) -> StorageResult<pool::UploadOutcome> {
        self.storage.upload(request, input)
    }

    pub fn read_range(
        &self,
        dataset: DatasetId,
        key: &str,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> StorageResult<()> {
        self.storage
            .read_range(dataset, key, offset, length, output)
            .map(|_| ())
    }

    pub fn stats(&self) -> Result<Value> {
        let stats = self.pool.blob().stats()?;
        Ok(json!({
            "unique_chunks": stats.unique_chunks,
            "logical_chunk_bytes": stats.logical_chunk_bytes,
            "stored_chunk_bytes": stats.stored_chunk_bytes,
            "manifest_blocks": stats.manifest_blocks,
            "manifest_references": stats.manifest_references,
            "pending_operations": stats.pending_operations,
            "prepared_operations": stats.prepared_operations,
            "committed_operations": stats.committed_operations,
            "aborted_operations": stats.aborted_operations,
        }))
    }

    pub fn native_counters(&self) -> Result<Value> {
        let stats = self.pool.stats()?;
        let store = self.pool.raw_store();
        let memory = store.budget_stats();
        let limits = store.limits();
        Ok(json!({
            "group": hex(&stats.id),
            "generation": stats.generation,
            "app_root": stats.app_root.map(|root| json!({
                "device": root.device,
                "segment": root.segment,
                "generation": root.generation,
                "offset": root.offset,
            })),
            "append_only": stats.append_only,
            "buffered_io": stats.buffered_io,
            "fenced": stats.fenced,
            "page_bytes": volume::PAGE_BYTES,
            "segment_bytes": volume::SEGMENT_BYTES,
            "devices": stats.devices.iter().map(|device| json!({
                "id": device.id,
                "uuid": hex(&device.uuid),
                "capacity": device.capacity,
                "observed_capacity": device.observed_capacity,
                "committed_tail": device.committed_tail,
                "append_tail": device.append_tail,
                "logical_sector": device.logical_sector,
                "physical_sector": device.physical_sector,
                "image": device.image,
            })).collect::<Vec<_>>(),
            "requested_memory": {
                "used_bytes": memory.used_bytes,
                "peak_bytes": memory.peak_bytes,
                "cache_bytes": memory.cache_bytes,
                "limits": {
                    "memory_bytes": limits.memory_bytes,
                    "cache_bytes": limits.cache_bytes,
                    "max_read_views": limits.max_read_views,
                    "max_write_waiters": limits.max_write_waiters,
                    "max_write_operations": limits.max_write_operations,
                    "max_write_bytes": limits.max_write_bytes,
                    "max_result_bytes": limits.max_result_bytes,
                    "max_transfer_bytes": limits.max_transfer_bytes,
                }
            }
        }))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
