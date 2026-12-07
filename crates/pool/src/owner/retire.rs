//! Bounded dataset retirement storage reclamation primitives for `Bucket`, `Registry`, and `Share`.

use super::{Pool, dataset_shard};
use contracts::{BlobPort, NamespacePort};
use model::{DatasetId, ObjectCondition, Result};
use std::time::Duration;

const RETIRE_COMMIT_WAIT: Duration = Duration::from_secs(5);

/// Exact residual key counts for a dataset across metadata, blob, filesystem, and catalogue layers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatasetResidualCounts {
    pub metadata_keys: usize,
    pub blob_keys: usize,
    pub filesystem_keys: usize,
    pub catalogue_present: bool,
}

impl DatasetResidualCounts {
    pub fn is_zero(&self) -> bool {
        self.metadata_keys == 0
            && self.blob_keys == 0
            && self.filesystem_keys == 0
            && !self.catalogue_present
    }
}

impl Pool {
    /// Evict all in-memory `Pool::files` and `MetadataStore` caches associated with `dataset`.
    pub fn evict_dataset_caches(&self, dataset: DatasetId) {
        self.files.remove(dataset_shard(dataset), &dataset);
        self.metadata.evict_dataset(dataset);
    }

    /// Drain up to `limit` live objects from `dataset` and synchronously reclaim their blob
    /// manifests and slab `ExtentPtr`s.
    pub fn drain_dataset_objects_batch(&self, dataset: DatasetId, limit: usize) -> Result<usize> {
        let limit = limit.clamp(1, 64);
        let page = self.metadata.list_objects(dataset, "", None, limit)?;
        let mut drained = 0usize;
        for info in page.objects {
            let receipt = match self.metadata.describe_object(dataset, &info.key) {
                Ok((committed, _)) => Some(committed.receipt),
                Err(model::Error::NotFound) => None,
                Err(err) => return Err(err),
            };
            match self
                .metadata
                .delete_object(dataset, &info.key, ObjectCondition::Any)
            {
                Ok(_) | Err(model::Error::NotFound) => {}
                Err(err) => return Err(err),
            }
            if let Some(receipt) = receipt {
                let _ = self.blob.reclaim_receipt(&receipt);
            }
            drained += 1;
        }
        Ok(drained)
    }

    /// Purge up to `limit` remaining `NativeBlob` manifest/stage/retired entries for `dataset`,
    /// releasing any referenced slab `ExtentPtr`s.
    pub fn purge_dataset_blobs_batch(&self, dataset: DatasetId, limit: usize) -> Result<usize> {
        self.blob.purge_dataset_batch(dataset, limit)
    }

    /// Purge up to `limit` remaining `MetadataStore` entries (including `OBJECTS`, `OPERATIONS`,
    /// `PUBLICATIONS`, `OUTBOX`, and `OP_COUNTERS`) for `dataset`.
    pub fn purge_dataset_metadata_batch(&self, dataset: DatasetId, limit: usize) -> Result<usize> {
        self.metadata.purge_dataset_batch(dataset, limit)
    }

    /// Evict `Pool::files` cache and purge up to `limit` raw KV keys under `filesystem/<dataset>`
    /// plus `catalogue_key(dataset)` once all filesystem namespace keys reach `0`.
    pub fn purge_filesystem_dataset_batch(
        &self,
        dataset: DatasetId,
        limit: usize,
    ) -> Result<usize> {
        let limit = limit.clamp(1, 128);
        self.files.remove(dataset_shard(dataset), &dataset);
        let ns = crate::filesystem::namespace(dataset);
        let prefix = kv::Database::native_namespace_prefix(&ns)?;
        let snap = self.store.snapshot()?;
        let page = snap.scan_prefix(&prefix, None, limit)?;
        if !page.entries.is_empty() {
            let ops: Vec<volume::KvOp<'_>> = page
                .entries
                .iter()
                .map(|(k, _)| volume::KvOp::Delete(k.as_slice()))
                .collect();
            self.store.commit_kv_ops(&ops, RETIRE_COMMIT_WAIT)?;
            return Ok(ops.len());
        }
        let cat_key = crate::filesystem::catalogue_key(dataset);
        if snap.get(&cat_key)?.is_some() {
            self.store
                .commit_kv_ops(&[volume::KvOp::Delete(&cat_key)], RETIRE_COMMIT_WAIT)?;
            return Ok(1);
        }
        Ok(0)
    }

    /// Count all remaining KV keys for `dataset` across metadata, blob, filesystem, and catalogue.
    pub fn dataset_residual_counts(&self, dataset: DatasetId) -> Result<DatasetResidualCounts> {
        let metadata_keys = self.metadata.dataset_key_count(dataset)?;
        let blob_keys = self.blob.dataset_key_count(dataset)?;
        let ns = crate::filesystem::namespace(dataset);
        let prefix = kv::Database::native_namespace_prefix(&ns)?;
        let snap = self.store.snapshot()?;
        let mut filesystem_keys = 0usize;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(&prefix, after.as_deref(), 128)?;
            filesystem_keys += page.entries.len();
            match page.next_cursor.as_ref() {
                Some(cursor) => after = Some(cursor.clone()),
                None => break,
            }
        }
        let cat_key = crate::filesystem::catalogue_key(dataset);
        let catalogue_present = snap.get(&cat_key)?.is_some();
        Ok(DatasetResidualCounts {
            metadata_keys,
            blob_keys,
            filesystem_keys,
            catalogue_present,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::FileKind;

    #[test]
    fn filesystem_final_close_immediately_reclaims_slab_extents() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("reclaim-on-close.img");
        let pool = Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
        let fs = pool.filesystem(DatasetId(42), true).unwrap();
        let ino = fs
            .create_node(1, "unlinked.bin", FileKind::File, &Default::default(), None)
            .unwrap();
        let payload = vec![0xABu8; 256 * 1024];
        fs.write(ino, 0, &payload).unwrap();
        fs.open_inode(ino).unwrap();

        let blob_keys_live = pool.blob().dataset_key_count(DatasetId(42)).unwrap();
        assert!(blob_keys_live > 0, "expected live blob manifest keys");
        let live_bytes_before = pool
            .blob()
            .fabric()
            .map(|f| f.cas_index().live_bytes())
            .unwrap_or(0);
        assert!(live_bytes_before > 0, "expected live slab extents");

        // Unlink while open: extents remain live until last open handle closes.
        fs.remove(1, "unlinked.bin").unwrap();
        assert_eq!(fs.getattr(ino).unwrap().nlink, 0);
        assert!(
            pool.blob()
                .fabric()
                .map(|f| f.cas_index().live_bytes())
                .unwrap_or(0)
                > 0
        );

        // Final close synchronously reclaims inode, block index, manifest, and slab extents
        // without calling `reap_orphans` or GC.
        fs.close_inode(ino).unwrap();
        assert!(matches!(
            fs.getattr(ino),
            Err(filesystem::model::Error::Stale)
        ));
        assert_eq!(pool.blob().dataset_key_count(DatasetId(42)).unwrap(), 0);
        assert_eq!(
            pool.blob()
                .fabric()
                .map(|f| f.cas_index().live_bytes())
                .unwrap_or(0),
            0,
            "all slab refcounts must drop to 0 immediately on final close"
        );
    }
}
