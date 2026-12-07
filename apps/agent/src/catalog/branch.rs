//! Pool `BranchStore`/`BranchOverlayView` bridge and `BranchObjectRouter` for `apps/agent`.

use contracts::{
    ObjectService,
    branch::{AsOfPoint, BRANCH_ENVELOPE_PREFIX, BranchId, BranchSelector},
    puts::VerifiedBufferedPut,
    shard::ReadReply,
};
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, PreparedReceipt, Result};
use objects::{
    BranchedObjectService, ObjectBranchStore, ObjectBranchView, SyncBlobPort, SyncNamespacePort,
    decode_branch_object_key, encode_branch_object_key,
};
use parking_lot::Mutex;
use pool::{
    MicroStoreRouter,
    branch::{BranchOverlayView, BranchStore},
};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::Arc,
};
use volume::Store;

/// [`ObjectBranchView`] backed by Wave 1's [`pool::branch::BranchOverlayView`].
pub struct PoolObjectBranchView(BranchOverlayView);

impl ObjectBranchView for PoolObjectBranchView {
    fn branch_id(&self) -> &BranchId {
        self.0.branch_id()
    }

    fn as_of_generation(&self) -> u64 {
        self.0.as_of_generation()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.0.get(key)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.0.put(key, value)
    }

    fn put_receipt(&self, key: &[u8], receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<()> {
        self.0.put_receipt(key, receipt, app_meta)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.0.delete(key)
    }

    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.0.scan_merged(prefix, after, limit)
    }
}

/// [`ObjectBranchStore`] backed by Wave 1's [`pool::branch::BranchStore`].
#[derive(Clone)]
pub struct PoolObjectBranchStore {
    store: Arc<Store>,
    catalog: BranchStore,
}

impl PoolObjectBranchStore {
    pub fn new(store: Arc<Store>) -> Self {
        let catalog = BranchStore::new(Arc::clone(&store));
        Self { store, catalog }
    }
}

impl ObjectBranchStore for PoolObjectBranchStore {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let view = BranchOverlayView::open(Arc::clone(&self.store), branch_id, as_of)?;
        Ok(Arc::new(PoolObjectBranchView(view)))
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.catalog.resolve_as_of(as_of)
    }
}

enum BranchBackend {
    Single(Arc<BranchedObjectService>),
    Sharded {
        router: Arc<MicroStoreRouter>,
        inner: Arc<dyn ObjectService>,
        shards: Mutex<HashMap<u32, Arc<BranchedObjectService>>>,
    },
}

impl BranchBackend {
    fn resolve(&self, dataset: DatasetId) -> Result<Arc<BranchedObjectService>> {
        match self {
            Self::Single(svc) => Ok(Arc::clone(svc)),
            Self::Sharded {
                router,
                inner,
                shards,
            } => {
                let shard = router.shard_for_dataset_healthy(dataset)?;
                let mut guard = shards.lock();
                if let Some(existing) = guard.get(&shard.shard_id) {
                    return Ok(Arc::clone(existing));
                }
                let branch_store: Arc<dyn ObjectBranchStore> =
                    Arc::new(PoolObjectBranchStore::new(Arc::clone(&shard.store)));
                let svc = Arc::new(BranchedObjectService::new(
                    Arc::clone(inner),
                    branch_store,
                    shard.pool.blob(),
                    shard.pool.metadata(),
                ));
                guard.insert(shard.shard_id, Arc::clone(&svc));
                Ok(svc)
            }
        }
    }
}

/// Zero-overhead `ObjectService` router: `main` requests bypass at `0ns`; `\x1ebr\x1e`
/// branch-qualified requests route through [`BranchedObjectService`] + [`PoolObjectBranchStore`].
pub struct BranchObjectRouter {
    inner: Arc<dyn ObjectService>,
    backend: BranchBackend,
}

impl BranchObjectRouter {
    pub fn new(
        inner: Arc<dyn ObjectService>,
        store: Arc<Store>,
        blob: Arc<dyn SyncBlobPort>,
        namespace: Arc<dyn SyncNamespacePort>,
    ) -> Self {
        let branch_store: Arc<dyn ObjectBranchStore> = Arc::new(PoolObjectBranchStore::new(store));
        let branched = Arc::new(BranchedObjectService::new(
            Arc::clone(&inner),
            branch_store,
            blob,
            namespace,
        ));
        Self {
            inner,
            backend: BranchBackend::Single(branched),
        }
    }

    /// Multi-disk constructor resolving `(store, blob, metadata)` per [`DatasetId`] from `router`.
    pub fn with_microstore(inner: Arc<dyn ObjectService>, router: Arc<MicroStoreRouter>) -> Self {
        Self {
            inner: Arc::clone(&inner),
            backend: BranchBackend::Sharded {
                router,
                inner,
                shards: Mutex::new(HashMap::new()),
            },
        }
    }

    fn split_key(key: &str) -> Result<Option<(BranchSelector, &str)>> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return Ok(None);
        }
        decode_branch_object_key(key)
    }
}

impl ObjectService for BranchObjectRouter {
    contracts::delegate_object_service!(self => self.inner; cloning, publication);
    contracts::delegate_object_service!(
        self, key => when !key.starts_with(BRANCH_ENVELOPE_PREFIX) => self.inner;
        verified_frames,
        prepare_put,
    );

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self.inner.open_read(dataset, key);
        }
        match decode_branch_object_key(key) {
            Ok(Some((sel, inner_key))) => {
                let branched = match self.backend.resolve(dataset) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e)),
                };
                branched
                    .open_read_branch(dataset, inner_key, Some(&sel))
                    .map(|res| {
                        res.map(|mut reply| {
                            reply.object.key = key.to_owned();
                            reply
                        })
                    })
            }
            Ok(None) => self.inner.open_read(dataset, key),
            Err(e) => Some(Err(e)),
        }
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => {
                let mut info = self.backend.resolve(dataset)?.head_object_branch(
                    dataset,
                    inner_key,
                    Some(&sel),
                )?;
                info.key = key.to_owned();
                Ok(info)
            }
            None => self.inner.head_object(dataset, key),
        }
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => {
                let mut info = self.backend.resolve(dataset)?.put_object_branch(
                    dataset,
                    inner_key,
                    input,
                    condition,
                    metadata,
                    Some(&sel),
                )?;
                info.key = key.to_owned();
                Ok(info)
            }
            None => self
                .inner
                .put_object(dataset, key, input, condition, metadata),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self
                .inner
                .put_object_bytes(dataset, key, input, condition, metadata);
        }
        let mut slice = input;
        self.put_object(dataset, key, &mut slice, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if !key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self
                .inner
                .put_verified_buffered(dataset, key, input, condition, metadata);
        }
        let mut slice = input.as_slice();
        self.put_object(dataset, key, &mut slice, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        match Self::split_key(&object.key)? {
            Some((sel, inner_key)) => {
                let mut clean = object.clone();
                clean.key = inner_key.to_owned();
                self.backend.resolve(object.dataset_id)?.get_range_branch(
                    &clean,
                    offset,
                    length,
                    output,
                    Some(&sel),
                )
            }
            None => self.inner.get_range(object, offset, length, output),
        }
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        match Self::split_key(key)? {
            Some((sel, inner_key)) => self.backend.resolve(dataset)?.delete_object_branch(
                dataset,
                inner_key,
                condition,
                Some(&sel),
            ),
            None => self.inner.delete_object(dataset, key, condition),
        }
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let Some((sel, inner_prefix)) = Self::split_key(prefix)? else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        let inner_after = match after {
            Some(a) => match Self::split_key(a)? {
                Some((_, ia)) => Some(ia.to_owned()),
                None => Some(a.to_owned()),
            },
            None => None,
        };
        let mut page = self.backend.resolve(dataset)?.list_objects_branch(
            dataset,
            inner_prefix,
            inner_after.as_deref(),
            limit,
            Some(&sel),
        )?;
        for obj in &mut page.objects {
            obj.key = encode_branch_object_key(&sel, &obj.key)?;
        }
        if let Some(cur) = page.next_cursor.as_mut() {
            *cur = encode_branch_object_key(&sel, cur)?;
        }
        Ok(page)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        if let Some((sel, inner_src)) = Self::split_key(source)? {
            let inner_dst = Self::split_key(destination)?.map_or(destination, |(_, d)| d);
            return self.backend.resolve(dataset)?.rename_object_branch(
                dataset,
                inner_src,
                inner_dst,
                Some(&sel),
            );
        }
        self.inner.rename_object(dataset, source, destination)
    }
}
