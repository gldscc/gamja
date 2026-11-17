use crate::{format::corrupt, manifest, recovery::Generation, service::BlobStore};
use model::Result;
use std::{fs, path::Path};
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlobStats {
    pub unique_chunks: u64,
    pub logical_chunk_bytes: u64,
    pub stored_chunk_bytes: u64,
    pub pack_bytes: u64,
    pub index_bytes: u64,
    pub manifest_bytes: u64,
    pub prepared_manifests: u64,
    pub committed_manifests: u64,
    pub aborted_operations: u64,
}
#[derive(Debug, Clone)]
pub struct GcStats {
    pub before: BlobStats,
    pub after: BlobStats,
    pub reclaimed_pack_bytes: u64,
    pub retained_chunks: u64,
    pub reused_pack_bytes: u64,
    pub rewritten_chunk_bytes: u64,
}

impl BlobStore {
    pub fn stats(&self) -> Result<BlobStats> {
        let _permit = self.enter()?;
        let data = self.generation()?;
        self.inspect(&data)
    }
    pub(super) fn inspect(&self, data: &Generation) -> Result<BlobStats> {
        let mut stats = BlobStats::default();
        data.index.for_each(|_, _, location| {
            stats.unique_chunks += 1;
            stats.logical_chunk_bytes += u64::from(location.logical);
            stats.stored_chunk_bytes += u64::from(location.stored);
            Ok(())
        })?;
        stats.pack_bytes = directory_bytes(&data.packs)?;
        stats.index_bytes = directory_bytes(&data.root.join("index"))?;
        for item in fs::read_dir(self.root.join("manifests"))? {
            let item = item?;
            if !item.file_type()?.is_file() {
                return Err(corrupt("unexpected Manifest directory entry"));
            }
            stats.manifest_bytes += item.metadata()?.len();
            let name = item.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".manifest") {
                let manifest = manifest::Reader::open(&item.path())?;
                let receipt = manifest.receipt;
                if self
                    .marker(receipt.dataset_id, receipt.operation_id, true)?
                    .is_some()
                {
                    stats.committed_manifests += 1
                } else if self
                    .marker(receipt.dataset_id, receipt.operation_id, false)?
                    .is_none()
                {
                    stats.prepared_manifests += 1
                }
            } else if name.ends_with(".aborted") {
                stats.aborted_operations += 1
            }
        }
        Ok(stats)
    }
}
fn directory_bytes(path: &Path) -> Result<u64> {
    let mut bytes = 0u64;
    for item in fs::read_dir(path)? {
        let item = item?;
        if !item.file_type()?.is_file() {
            return Err(corrupt("unexpected data-generation entry"));
        }
        bytes = bytes
            .checked_add(item.metadata()?.len())
            .ok_or_else(|| corrupt("directory size overflow"))?;
    }
    Ok(bytes)
}
