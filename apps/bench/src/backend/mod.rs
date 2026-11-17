//! Same streaming workload API over an explicit reference store or a new local native image.
use crate::{Result, settings::Settings};
use blob::BlobStore;
use metadata::MetadataStore;
use model::{DatasetId, Result as StorageResult, UploadRequest};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
};
use storage::Storage;
type ReferenceStorage = Storage<Arc<MetadataStore>, Arc<BlobStore>>;
pub enum Backend {
    Reference {
        storage: ReferenceStorage,
        blob: Arc<BlobStore>,
    },
    Native {
        pool: pool::Pool,
        storage: Arc<pool::Objects>,
    },
}
impl Backend {
    pub fn initialize(path: &Path, settings: &Settings) -> Result<()> {
        if settings.native {
            drop(pool::Pool::create_image(
                path.join("pool.img"),
                settings
                    .capacity_bytes
                    .ok_or("native image capacity missing")?,
                settings.native_limits()?,
            )?);
        } else {
            let metadata =
                MetadataStore::create(path.join("metadata.redb"), settings.metadata_cache_bytes)?;
            let blob = BlobStore::create(path.join("blob"))?;
            drop(metadata);
            drop(blob);
        }
        Ok(())
    }
    pub fn open(path: &Path, settings: &Settings) -> Result<Self> {
        if settings.native {
            let pool = pool::Pool::open(&[path.join("pool.img")], settings.native_limits()?)?;
            let storage = pool.objects();
            Ok(Self::Native { pool, storage })
        } else {
            let metadata = Arc::new(MetadataStore::open(
                path.join("metadata.redb"),
                settings.metadata_cache_bytes,
            )?);
            let blob = Arc::new(BlobStore::open(path.join("blob"))?);
            Ok(Self::Reference {
                storage: Storage::new(metadata, blob.clone()),
                blob,
            })
        }
    }
    pub fn upload(
        &self,
        request: &UploadRequest,
        input: &mut dyn Read,
    ) -> StorageResult<storage::UploadOutcome> {
        match self {
            Self::Reference { storage, .. } => storage.upload(request, input),
            Self::Native { storage, .. } => storage.upload(request, input),
        }
    }
    pub fn read_range(
        &self,
        dataset: DatasetId,
        key: &str,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> StorageResult<()> {
        match self {
            Self::Reference { storage, .. } => storage
                .read_range(dataset, key, offset, length, output)
                .map(|_| ()),
            Self::Native { storage, .. } => storage
                .read_range(dataset, key, offset, length, output)
                .map(|_| ()),
        }
    }
    pub fn stats(&self) -> Result<Value> {
        Ok(match self {
            Self::Reference { blob, .. } => {
                let stats = blob.stats()?;
                json!({"unique_chunks":stats.unique_chunks,"logical_chunk_bytes":stats.logical_chunk_bytes,"stored_chunk_bytes":stats.stored_chunk_bytes,"pack_bytes":stats.pack_bytes,"index_bytes":stats.index_bytes,"manifest_bytes":stats.manifest_bytes,"prepared_manifests":stats.prepared_manifests,"committed_manifests":stats.committed_manifests,"aborted_operations":stats.aborted_operations})
            }
            Self::Native { pool, .. } => {
                let stats = pool.blob().stats()?;
                json!({"unique_chunks":stats.unique_chunks,"logical_chunk_bytes":stats.logical_chunk_bytes,"stored_chunk_bytes":stats.stored_chunk_bytes,"manifest_blocks":stats.manifest_blocks,"manifest_references":stats.manifest_references,"pending_operations":stats.pending_operations,"prepared_operations":stats.prepared_operations,"committed_operations":stats.committed_operations,"aborted_operations":stats.aborted_operations})
            }
        })
    }
    pub fn native_counters(&self) -> Result<Option<Value>> {
        let Self::Native { pool, .. } = self else {
            return Ok(None);
        };
        let stats = pool.stats()?;
        let store = pool.raw_store();
        let memory = store.budget_stats();
        let limits = store.limits();
        Ok(Some(
            json!({"group":hex(&stats.id),"generation":stats.generation,"app_root":stats.app_root.map(|root|json!({"device":root.device,"segment":root.segment,"generation":root.generation,"offset":root.offset})),"append_only":stats.append_only,"buffered_io":stats.buffered_io,"fenced":stats.fenced,"page_bytes":volume::PAGE_BYTES,"segment_bytes":volume::SEGMENT_BYTES,"devices":stats.devices.iter().map(|device|json!({"id":device.id,"uuid":hex(&device.uuid),"capacity":device.capacity,"observed_capacity":device.observed_capacity,"committed_tail":device.committed_tail,"append_tail":device.append_tail,"logical_sector":device.logical_sector,"physical_sector":device.physical_sector,"image":device.image})).collect::<Vec<_>>(),"requested_memory":{"used_bytes":memory.used_bytes,"peak_bytes":memory.peak_bytes,"cache_bytes":memory.cache_bytes,"limits":{"memory_bytes":limits.memory_bytes,"cache_bytes":limits.cache_bytes,"max_read_views":limits.max_read_views,"max_write_waiters":limits.max_write_waiters,"max_write_operations":limits.max_write_operations,"max_write_bytes":limits.max_write_bytes,"max_result_bytes":limits.max_result_bytes,"max_transfer_bytes":limits.max_transfer_bytes}}}),
        ))
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
