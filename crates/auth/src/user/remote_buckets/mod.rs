//! Canonical remote S3 bucket [`Storage`] and [`UserCatalog`] adapter bridging
//! `contracts::containers::Directory` and `contracts::ObjectService`.
//!
//! Uses lock-free TTL-cached container lists (`ContainerListCache` backed by `ArcSwapOption`)
//! and canonical `contracts::object_meta` encoding with zero protocol-crate dependencies.

mod delegate;
#[cfg(test)]
mod tests;
mod usage;

pub use crate::user::remote_files::{ContainerListCache, SHARE_CACHE_TTL as BUCKET_CACHE_TTL};
#[doc(hidden)]
pub use model::Result as StorageResult;

use crate::user::{
    Catalog as UserCatalog, Entry, Page,
    storage::{Directory as ListingDir, MoveOutcome, Node, Share, Storage},
};
use contracts::{
    ObjectService,
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    object_meta,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Stateless remote S3 bucket adapter implementing [`UserCatalog`] and [`Storage`].
pub struct RemoteBucketStorage {
    catalog: Arc<dyn ContainerDirectory>,
    objects: Arc<dyn ObjectService>,
    buckets_cache: ContainerListCache,
    shares_cache: ContainerListCache,
}

impl RemoteBucketStorage {
    /// Creates a new remote bucket adapter backed by `catalog` and `objects`.
    pub fn new(catalog: Arc<dyn ContainerDirectory>, objects: Arc<dyn ObjectService>) -> Self {
        Self {
            catalog,
            objects,
            buckets_cache: ContainerListCache::new(ContainerKind::Bucket, BUCKET_CACHE_TTL),
            shares_cache: ContainerListCache::new(ContainerKind::Share, BUCKET_CACHE_TTL),
        }
    }

    /// Invalidates cached bucket and share container lists so the next lookup refreshes.
    pub fn invalidate_cache(&self) {
        self.buckets_cache.invalidate();
        self.shares_cache.invalidate();
    }

    /// Updates the bucket-list cache TTL (for example in tests or runtime tuning).
    pub fn set_cache_ttl(&self, ttl: Duration) {
        self.buckets_cache.set_ttl(ttl);
    }

    /// Returns the underlying container directory handle.
    pub fn catalog(&self) -> &Arc<dyn ContainerDirectory> {
        &self.catalog
    }

    /// Returns the underlying object service handle.
    pub fn objects(&self) -> &Arc<dyn ObjectService> {
        &self.objects
    }

    fn resolve_bucket(&self, bucket: &str) -> Result<(Container, bool)> {
        let (buckets, from_cache) = self.buckets_cache.get_or_load(self.catalog.as_ref())?;
        if let Some(found) = buckets
            .iter()
            .find(|c| c.name == bucket || c.id == bucket)
            .cloned()
        {
            return Ok((found, from_cache));
        }
        if from_cache {
            let fresh = self.buckets_cache.refresh(self.catalog.as_ref())?;
            if let Some(found) = fresh
                .iter()
                .find(|c| c.name == bucket || c.id == bucket)
                .cloned()
            {
                return Ok((found, false));
            }
        }
        Err(Error::NotFound)
    }

    fn enter_bucket(&self, bucket: &str) -> Result<(Container, Box<dyn Send + Sync>)> {
        let (c, from_cache) = self.resolve_bucket(bucket)?;
        match self.catalog.enter(DatasetId(c.dataset)) {
            Ok(lease) => Ok((c, lease)),
            Err(Error::NotFound | Error::Conflict(_)) if from_cache => {
                self.buckets_cache.invalidate();
                let (fresh, _) = self.resolve_bucket(bucket)?;
                let lease = self.catalog.enter(DatasetId(fresh.dataset))?;
                Ok((fresh, lease))
            }
            Err(err) => Err(err),
        }
    }

    fn root_share_dataset(&self) -> Option<u64> {
        let (shares, _) = self.shares_cache.get_or_load(self.catalog.as_ref()).ok()?;
        shares.iter().find(|c| c.slot == 0).map(|c| c.dataset)
    }

    fn version(&self, dataset: DatasetId, key: &str, expected: &str) -> Result<ObjectInfo> {
        let info = self.objects.head_object(dataset, key)?;
        if info.version.to_string() != expected {
            return Err(Error::Conflict("object changed".into()));
        }
        Ok(info)
    }
}

fn copy_object_metadata(source: &ObjectInfo) -> Result<Vec<u8>> {
    let mut attributes = object_meta::decode_object(source)?;
    attributes.modified = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    object_meta::encode(&attributes)
}

fn object_node(info: ObjectInfo) -> Node {
    Node {
        name: info.key.rsplit('/').next().unwrap_or("download").into(),
        kind: "file".into(),
        size: info.size,
        modified_unix_seconds: info.modified_unix_seconds.unwrap_or(0).min(i64::MAX as u64) as i64,
        mode: 0,
        uid: 0,
        gid: 0,
        version: info.version.to_string(),
    }
}

struct ObjectRangeReader<'a> {
    cancel: &'a AtomicBool,
    objects: &'a dyn ObjectService,
    object: ObjectInfo,
    offset: u64,
}

impl Read for ObjectRangeReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let count = (self.object.size - self.offset)
            .min(out.len() as u64)
            .min(64 * 1024) as usize;
        if count == 0 {
            return Ok(0);
        }
        let mut cursor = std::io::Cursor::new(&mut out[..count]);
        self.objects
            .get_range(&self.object, self.offset, count as u64, &mut cursor)
            .map_err(std::io::Error::other)?;
        if cursor.position() != count as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short object read",
            ));
        }
        self.offset += count as u64;
        Ok(count)
    }
}

impl UserCatalog for RemoteBucketStorage {
    fn buckets(&self) -> Vec<String> {
        self.buckets_cache
            .get_or_load(self.catalog.as_ref())
            .map(|(buckets, _)| buckets.iter().map(|c| c.name.clone()).collect())
            .unwrap_or_default()
    }

    fn list(&self, bucket: &str, prefix: &str, after: Option<&str>, limit: usize) -> Result<Page> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        let page = self
            .objects
            .list_objects(DatasetId(c.dataset), prefix, after, limit)?;
        Ok(Page {
            objects: page
                .objects
                .into_iter()
                .map(|o| Entry {
                    key: o.key,
                    size: o.size,
                    modified_unix_seconds: o.modified_unix_seconds,
                    version: Some(o.version.to_string()),
                    content_hash: o.content_hash.map(|h| model::hex::encode(&h.0)),
                })
                .collect(),
            next_cursor: page.next_cursor,
        })
    }
}

impl Storage for RemoteBucketStorage {
    fn supports_mkdir(&self, bucket: &str) -> bool {
        let Ok((c, _)) = self.resolve_bucket(bucket) else {
            return false;
        };
        Some(c.dataset) != self.root_share_dataset()
    }

    fn shares(&self) -> Vec<Share> {
        self.buckets_cache
            .get_or_load(self.catalog.as_ref())
            .map(|(buckets, _)| {
                buckets
                    .iter()
                    .map(|c| Share {
                        id: c.name.clone(),
                        name: c.name.clone(),
                        host: String::new(),
                        port: 0,
                        read_only: false,
                        export_path: "/".into(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<ListingDir> {
        Err(Error::InvalidArgument("use the object catalog"))
    }

    fn stat(&self, bucket: &str, key: &str) -> Result<Node> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        self.objects
            .head_object(DatasetId(c.dataset), key)
            .map(object_node)
    }

    fn download(&self, bucket: &str, key: &str, version: &str, out: &mut dyn Write) -> Result<()> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        self.objects.get_range(&info, 0, info.size, out)
    }

    fn upload(&self, bucket: &str, key: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(bucket, key, input, "application/octet-stream")
    }

    fn upload_typed(
        &self,
        bucket: &str,
        key: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        let metadata = object_meta::encode_upload_metadata(content_type)?;
        match self.objects.head_object(DatasetId(c.dataset), key) {
            Ok(_) => return Err(Error::Conflict("object already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        self.objects
            .put_object(
                DatasetId(c.dataset),
                key,
                input,
                ObjectCondition::Missing,
                &metadata,
            )
            .map(object_node)
    }

    fn mkdir(&self, bucket: &str, path: &str) -> Result<()> {
        if !self.supports_mkdir(bucket) {
            return Err(Error::InvalidArgument(
                "empty POSIX directories use the file-share interface",
            ));
        }
        let key = format!("{}/", path.trim_end_matches('/'));
        self.upload(bucket, &key, &mut std::io::empty())?;
        Ok(())
    }

    fn replace(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        let metadata = object_meta::encode_upload_metadata(content_type)?;
        self.objects
            .put_object(
                DatasetId(c.dataset),
                key,
                input,
                ObjectCondition::Version(info.version),
                &metadata,
            )
            .map(object_node)
    }

    fn delete(&self, bucket: &str, key: &str, version: &str) -> Result<()> {
        let (c, _lease) = self.enter_bucket(bucket)?;
        let info = self.version(DatasetId(c.dataset), key, version)?;
        self.objects
            .delete_object(info.dataset_id, key, ObjectCondition::Version(info.version))
    }

    fn copy(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        let (src, _src_lease) = self.enter_bucket(bucket)?;
        let (dst, _dst_lease) = self.enter_bucket(target_share)?;
        let info = self.version(DatasetId(src.dataset), key, version)?;
        match self.objects.head_object(DatasetId(dst.dataset), target) {
            Ok(_) => return Err(Error::Conflict("destination already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        let metadata = copy_object_metadata(&info)?;
        let mut reader = ObjectRangeReader {
            cancel,
            objects: self.objects.as_ref(),
            object: info,
            offset: 0,
        };
        self.objects
            .put_object(
                DatasetId(dst.dataset),
                target,
                &mut reader,
                ObjectCondition::Missing,
                &metadata,
            )
            .map(object_node)
    }

    fn move_item(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(bucket, key, version, target_share, target, cancel)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(MoveOutcome {
                source_removed: false,
            });
        }
        let source_removed = match self.delete(bucket, key, version) {
            Ok(()) | Err(Error::NotFound) => true,
            Err(Error::Conflict(_)) => false,
            Err(e) => return Err(e),
        };
        Ok(MoveOutcome { source_removed })
    }
}
