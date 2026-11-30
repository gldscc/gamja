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
mod tests {
    use super::*;
    use contracts::containers::Create;
    use model::{ChunkId, FileReference, ObjectPage, RwLockExt};
    use std::{
        collections::BTreeMap,
        sync::{RwLock, atomic::AtomicUsize},
    };

    struct CountingBucketCatalog {
        buckets: RwLock<Vec<Container>>,
        shares: RwLock<Vec<Container>>,
        enter_conflicts: RwLock<Vec<u64>>,
        bucket_calls: AtomicUsize,
        share_calls: AtomicUsize,
    }

    impl CountingBucketCatalog {
        fn new(buckets: Vec<Container>, shares: Vec<Container>) -> Self {
            Self {
                buckets: RwLock::new(buckets),
                shares: RwLock::new(shares),
                enter_conflicts: RwLock::new(Vec::new()),
                bucket_calls: AtomicUsize::new(0),
                share_calls: AtomicUsize::new(0),
            }
        }

        fn bucket_calls(&self) -> usize {
            self.bucket_calls.load(Ordering::Acquire)
        }

        fn share_calls(&self) -> usize {
            self.share_calls.load(Ordering::Acquire)
        }
    }

    impl ContainerDirectory for CountingBucketCatalog {
        fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
            Ok(match kind {
                ContainerKind::Bucket => {
                    self.bucket_calls.fetch_add(1, Ordering::AcqRel);
                    self.buckets.read_or_recover().clone()
                }
                ContainerKind::Share => {
                    self.share_calls.fetch_add(1, Ordering::AcqRel);
                    self.shares.read_or_recover().clone()
                }
            })
        }

        fn create(&self, _: Create) -> Result<Container> {
            Err(Error::Unauthorized)
        }

        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> Result<()> {
            Err(Error::Unauthorized)
        }

        fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            if self.enter_conflicts.read_or_recover().contains(&dataset.0) {
                return Err(Error::Conflict("dataset closing".into()));
            }
            if !self
                .buckets
                .read_or_recover()
                .iter()
                .any(|c| c.dataset == dataset.0)
            {
                return Err(Error::NotFound);
            }
            Ok(Box::new(()))
        }
    }

    struct StubBucketObjects {
        rows: BTreeMap<u64, Vec<String>>,
    }

    impl ObjectService for StubBucketObjects {
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            let exists = self
                .rows
                .get(&dataset.0)
                .is_some_and(|keys| keys.iter().any(|k| k == key));
            if !exists {
                return Err(Error::NotFound);
            }
            ObjectInfo::from_file(
                dataset,
                key.into(),
                FileReference {
                    export_id: [1; 16],
                    inode: 1,
                    generation: 1,
                    change: 1,
                },
                12,
                Some(ChunkId::from_bytes(b"obj")),
                Vec::new(),
                Some(10),
            )
        }

        fn put_object(
            &self,
            _: DatasetId,
            _: &str,
            _: &mut dyn Read,
            _: ObjectCondition,
            _: &[u8],
        ) -> Result<ObjectInfo> {
            Err(Error::Unauthorized)
        }

        fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Ok(())
        }

        fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
            Err(Error::Unauthorized)
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<ObjectPage> {
            let objects = self
                .rows
                .get(&dataset.0)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|k| {
                    ObjectInfo::from_file(
                        dataset,
                        k,
                        FileReference {
                            export_id: [1; 16],
                            inode: 1,
                            generation: 1,
                            change: 1,
                        },
                        12,
                        Some(ChunkId::from_bytes(b"obj")),
                        Vec::new(),
                        Some(10),
                    )
                    .unwrap()
                })
                .collect();
            Ok(ObjectPage {
                objects,
                next_cursor: None,
            })
        }

        fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
            Err(Error::Unauthorized)
        }
    }

    fn bucket(name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind: ContainerKind::Bucket,
            name: name.into(),
            id: name.into(),
            dataset,
            revision: 1,
            slot,
            read_only: false,
        }
    }

    #[test]
    fn bucket_cache_hits_invalidates_and_recovers_on_not_found() {
        let catalog = Arc::new(CountingBucketCatalog::new(
            vec![bucket("alpha", 1, 0)],
            vec![Container {
                kind: ContainerKind::Share,
                name: "root".into(),
                id: "share-root".into(),
                dataset: 99,
                revision: 1,
                slot: 0,
                read_only: false,
            }],
        ));
        let mut rows = BTreeMap::new();
        rows.insert(1, vec!["hello.txt".into()]);
        rows.insert(2, vec!["new.txt".into()]);
        rows.insert(3, vec!["moved.txt".into()]);
        let storage = RemoteBucketStorage::new(
            Arc::clone(&catalog) as Arc<dyn ContainerDirectory>,
            Arc::new(StubBucketObjects { rows }),
        );

        assert_eq!(storage.buckets(), vec!["alpha".to_owned()]);
        assert_eq!(storage.shares().len(), 1);
        assert!(storage.supports_mkdir("alpha"));
        assert_eq!(
            storage.stat("alpha", "hello.txt").unwrap().name,
            "hello.txt"
        );
        assert_eq!(
            UserCatalog::list(&storage, "alpha", "", None, 16)
                .unwrap()
                .objects
                .len(),
            1
        );
        assert_eq!(catalog.bucket_calls(), 1);
        assert_eq!(catalog.share_calls(), 1);

        // Explicit invalidation refreshes both bucket and share container lists.
        storage.invalidate_cache();
        assert!(storage.supports_mkdir("alpha"));
        assert_eq!(catalog.bucket_calls(), 2);
        assert_eq!(catalog.share_calls(), 2);

        // TTL expiry refreshes bucket list on next call.
        storage.buckets_cache.set_ttl(std::time::Duration::ZERO);
        assert_eq!(storage.buckets(), vec!["alpha".to_owned()]);
        assert_eq!(catalog.bucket_calls(), 3);
        storage.buckets_cache.set_ttl(CONTAINER_CACHE_TTL);

        // Newly created bucket missing from warm cache triggers immediate refresh.
        catalog
            .buckets
            .write_or_recover()
            .push(bucket("beta", 2, 1));
        assert_eq!(storage.stat("beta", "new.txt").unwrap().name, "new.txt");
        assert_eq!(catalog.bucket_calls(), 4);

        // Deleted/reassigned bucket fails enter with Conflict -> invalidates & retries once.
        catalog.enter_conflicts.write_or_recover().push(2);
        {
            let mut buckets = catalog.buckets.write_or_recover();
            buckets[1] = bucket("beta", 3, 1);
        }
        assert_eq!(storage.stat("beta", "moved.txt").unwrap().name, "moved.txt");
        assert_eq!(catalog.bucket_calls(), 5);

        // Deleted bucket returns NotFound after cache refresh.
        catalog
            .buckets
            .write_or_recover()
            .retain(|b| b.name != "beta");
        assert!(matches!(
            storage.stat("beta", "moved.txt"),
            Err(Error::NotFound)
        ));
        assert_eq!(catalog.bucket_calls(), 6);
    }
}
