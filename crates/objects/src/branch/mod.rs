//! Zero-copy COW branch overlay and `BranchSelector` adapter for object storage.

mod list;
mod read;
mod write;

use contracts::{
    ObjectService,
    branch::{AsOfPoint, BranchId, BranchSelector},
    shard::ReadReply,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PreparedReceipt, Result};
use std::{
    io::{Read, Write},
    sync::Arc,
};

use super::branch_codec::dataset_obj_key;
pub use super::branch_codec::{
    BRANCH_ENVELOPE_PREFIX, MAX_INLINE_BRANCH_OBJECT_BYTES, SyncBlobPort, SyncNamespacePort,
    decode_branch_object_key, encode_branch_object_key,
};

/// Synchronous branch overlay operations backed by `pool::branch::BranchOverlayView`.
pub trait ObjectBranchView: Send + Sync {
    fn branch_id(&self) -> &BranchId;
    fn as_of_generation(&self) -> u64;
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn put(&self, key: &[u8], value: &[u8]) -> Result<()>;
    fn put_receipt(&self, key: &[u8], receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<()>;
    fn delete(&self, key: &[u8]) -> Result<()>;
    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
}

/// Branch catalog port opening [`ObjectBranchView`] instances.
pub trait ObjectBranchStore: Send + Sync {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>>;

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64>;
}

/// Returns `true` when `selector` targets the live `"main"` trunk (`0ns` fast path).
pub fn is_main_latest_selector(selector: Option<&BranchSelector>) -> bool {
    selector.is_none_or(BranchSelector::is_main_latest)
}

/// Branch-aware object adapter combining a base [`ObjectService`] (`main`) with [`ObjectBranchStore`].
#[derive(Clone)]
pub struct BranchedObjectService {
    pub(super) inner: Arc<dyn ObjectService>,
    pub(super) branch_store: Arc<dyn ObjectBranchStore>,
    pub(super) blob: Option<Arc<dyn SyncBlobPort>>,
    pub(super) namespace: Option<Arc<dyn SyncNamespacePort>>,
}

impl BranchedObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, branch_store: Arc<dyn ObjectBranchStore>) -> Self {
        Self {
            inner,
            branch_store,
            blob: None,
            namespace: None,
        }
    }

    pub fn with_blob(
        mut self,
        blob: Arc<dyn SyncBlobPort>,
        namespace: Arc<dyn SyncNamespacePort>,
    ) -> Self {
        self.blob = Some(blob);
        self.namespace = Some(namespace);
        self
    }

    pub fn inner(&self) -> &Arc<dyn ObjectService> {
        &self.inner
    }

    pub fn branch_store(&self) -> &Arc<dyn ObjectBranchStore> {
        &self.branch_store
    }

    pub(super) fn open_branch_view(
        &self,
        selector: &BranchSelector,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        self.branch_store
            .open_view(&branch_id, Some(selector.as_of_point()))
    }

    pub(super) fn check_condition(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        selector: &BranchSelector,
    ) -> Result<()> {
        if condition == ObjectCondition::Any {
            return Ok(());
        }
        let current = match self.head_object_branch(dataset, key, Some(selector)) {
            Ok(info) => Some(info),
            Err(Error::NotFound) => None,
            Err(err) => return Err(err),
        };
        match condition {
            ObjectCondition::Any => Ok(()),
            ObjectCondition::Missing if current.is_some() => {
                Err(Error::Conflict("object already exists on branch".into()))
            }
            ObjectCondition::Missing => Ok(()),
            ObjectCondition::Version(expected) => {
                if current
                    .as_ref()
                    .is_some_and(|info| info.version == expected)
                {
                    Ok(())
                } else {
                    Err(Error::Conflict("branch object version changed".into()))
                }
            }
        }
    }

    /// Pin this service to a fixed [`BranchSelector`] implementing [`ObjectService`].
    pub fn scoped(self: &Arc<Self>, selector: BranchSelector) -> ScopedBranchObjects {
        ScopedBranchObjects {
            service: Arc::clone(self),
            selector,
        }
    }
}

/// [`ObjectService`] view pinned to one [`BranchSelector`].
#[derive(Clone)]
pub struct ScopedBranchObjects {
    service: Arc<BranchedObjectService>,
    selector: BranchSelector,
}

impl ObjectService for ScopedBranchObjects {
    contracts::delegate_object_service!(
        self => when is_main_latest_selector(Some(&self.selector)) => self.service.inner;
        shard,
        cloning,
        verified_frames,
        publication,
        prepare_put,
    );

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        self.service
            .open_read_branch(dataset, key, Some(&self.selector))
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.service
            .head_object_branch(dataset, key, Some(&self.selector))
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.service.put_object_branch(
            dataset,
            key,
            input,
            condition,
            application_metadata,
            Some(&self.selector),
        )
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.service
            .get_range_branch(object, offset, length, output, Some(&self.selector))
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.service
            .delete_object_branch(dataset, key, condition, Some(&self.selector))
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.service
            .list_objects_branch(dataset, prefix, after, limit, Some(&self.selector))
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        if is_main_latest_selector(Some(&self.selector)) {
            return self
                .service
                .inner
                .rename_object(dataset, source, destination);
        }
        let info = self
            .service
            .head_object_branch(dataset, source, Some(&self.selector))?;
        let mut buf = Vec::with_capacity(info.size as usize);
        self.service
            .get_range_branch(&info, 0, info.size, &mut buf, Some(&self.selector))?;
        let mut cursor = std::io::Cursor::new(&buf);
        self.service.put_object_branch(
            dataset,
            destination,
            &mut cursor,
            ObjectCondition::Any,
            &info.application_metadata,
            Some(&self.selector),
        )?;
        self.service.delete_object_branch(
            dataset,
            source,
            ObjectCondition::Any,
            Some(&self.selector),
        )
    }
}

pub(super) fn resolve_non_main_selector(
    selector: Option<&BranchSelector>,
) -> Option<&BranchSelector> {
    if is_main_latest_selector(selector) {
        return None;
    }
    selector
}

pub(super) fn validate_branch_key(dataset: DatasetId, key: &str) -> Result<Vec<u8>> {
    dataset_obj_key(dataset, key)
}
