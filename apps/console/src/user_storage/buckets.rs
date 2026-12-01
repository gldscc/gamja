use super::{
    shares::{CONTAINER_CACHE_TTL, ContainerListCache},
    unmeasured_space,
};
use crate::encode_hex;
use auth::user::{
    Catalog as UserCatalog, Entry, Page,
    storage::{Directory as ListingDir, MoveOutcome, Node, Share, Storage},
};
use contracts::{
    ObjectService,
    containers::{Container, Directory as ContainerDirectory, Kind as ContainerKind},
    usage::{MAX_USAGE_SPACES, StorageSpaceKind, StorageSpaceUsage},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub struct RemoteBucketStorage {
    catalog: Arc<dyn ContainerDirectory>,
    objects: Arc<dyn ObjectService>,
    buckets_cache: ContainerListCache,
    shares_cache: ContainerListCache,
}

impl RemoteBucketStorage {
    pub fn new(catalog: Arc<dyn ContainerDirectory>, objects: Arc<dyn ObjectService>) -> Self {
        Self {
            catalog,
            objects,
            buckets_cache: ContainerListCache::new(ContainerKind::Bucket, CONTAINER_CACHE_TTL),
            shares_cache: ContainerListCache::new(ContainerKind::Share, CONTAINER_CACHE_TTL),
        }
    }

    /// Invalidates cached bucket and share container lists so the next lookup refreshes.
    pub fn invalidate_cache(&self) {
        self.buckets_cache.invalidate();
        self.shares_cache.invalidate();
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

    /// Collect bounded logical usage telemetry across S3 buckets.
    /// Never fabricates zeros when a bucket cannot be scanned (`logical_bytes: None`).
    pub fn collect_usage(
        &self,
        filter: Option<&[String]>,
        max_items_per_bucket: usize,
    ) -> Result<(Vec<StorageSpaceUsage>, bool)> {
        let (cached, from_cache) = self.buckets_cache.get_or_load(self.catalog.as_ref())?;
        let mut containers: Vec<Container> = match filter {
            Some(allowed) => cached
                .iter()
                .filter(|c| allowed.iter().any(|a| a == &c.name || a == &c.id))
                .cloned()
                .collect(),
            None => cached.to_vec(),
        };
        let mut list_truncated = false;
        if containers.len() > MAX_USAGE_SPACES {
            containers.truncate(MAX_USAGE_SPACES);
            list_truncated = true;
        }
        let mut spaces = Vec::with_capacity(containers.len());
        let mut saw_stale = false;
        for c in containers {
            let usage = self.measure_bucket(&c, max_items_per_bucket, &mut saw_stale);
            spaces.push(usage);
        }
        if saw_stale && from_cache {
            self.buckets_cache.invalidate();
        }
        Ok((spaces, list_truncated))
    }

    fn measure_bucket(
        &self,
        container: &Container,
        max_items: usize,
        saw_stale: &mut bool,
    ) -> StorageSpaceUsage {
        let dataset = DatasetId(container.dataset);
        let _lease = match self.catalog.enter(dataset) {
            Ok(lease) => lease,
            Err(Error::NotFound | Error::Conflict(_)) => {
                *saw_stale = true;
                return unmeasured_space(StorageSpaceKind::Bucket, container);
            }
            Err(_) => {
                return unmeasured_space(StorageSpaceKind::Bucket, container);
            }
        };
        let mut after: Option<String> = None;
        let mut scanned = 0usize;
        let mut logical_bytes = 0u64;
        let mut item_count = 0u64;
        let mut latest_ms: Option<u64> = None;
        let mut truncated = false;

        loop {
            let Ok(page) = self.objects.list_objects(dataset, "", after.as_deref(), 64) else {
                if scanned == 0 {
                    return unmeasured_space(StorageSpaceKind::Bucket, container);
                }
                truncated = true;
                break;
            };
            for (idx, obj) in page.objects.iter().enumerate() {
                scanned += 1;
                logical_bytes = logical_bytes.saturating_add(obj.size);
                item_count = item_count.saturating_add(1);
                if let Some(secs) = obj.modified_unix_seconds {
                    let ms = secs.saturating_mul(1000);
                    latest_ms = Some(latest_ms.map_or(ms, |cur| cur.max(ms)));
                }
                if scanned >= max_items {
                    truncated = idx + 1 < page.objects.len() || page.next_cursor.is_some();
                    return StorageSpaceUsage {
                        kind: StorageSpaceKind::Bucket,
                        id: container.name.clone(),
                        name: container.name.clone(),
                        dataset: Some(container.dataset),
                        logical_bytes: Some(logical_bytes),
                        stored_bytes: None,
                        item_count: Some(item_count),
                        truncated,
                        read_only: container.read_only,
                        owner: None,
                        updated_at_ms: latest_ms,
                    };
                }
            }
            match page.next_cursor {
                Some(cursor) if !page.objects.is_empty() => after = Some(cursor),
                _ => break,
            }
        }

        StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: container.name.clone(),
            name: container.name.clone(),
            dataset: Some(container.dataset),
            logical_bytes: Some(logical_bytes),
            stored_bytes: None,
            item_count: Some(item_count),
            truncated,
            read_only: container.read_only,
            owner: None,
            updated_at_ms: latest_ms,
        }
    }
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
                    content_hash: o.content_hash.map(|h| encode_hex(&h.0)),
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
        let metadata = s3::object::console_upload_metadata(content_type)?;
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
        let metadata = s3::object::console_upload_metadata(content_type)?;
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
        let metadata = s3::object::console_copy_metadata(&info)?;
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

#[cfg(test)]
impl RemoteBucketStorage {
    pub(super) fn set_buckets_ttl(&self, ttl: std::time::Duration) {
        self.buckets_cache.set_ttl(ttl);
    }
}
