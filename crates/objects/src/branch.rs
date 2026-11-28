//! Zero-copy COW branch overlay and `BranchSelector` adapter for object storage.

use contracts::{
    ObjectService,
    branch::{AsOfPoint, BranchId, BranchSelector},
    shard::{ReadBody, ReadReply, ReadRequest},
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PreparedReceipt, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::Arc,
};

pub use super::branch_codec::{
    BRANCH_ENVELOPE_PREFIX, MAX_INLINE_BRANCH_OBJECT_BYTES, SyncBlobPort, SyncNamespacePort,
    decode_branch_object_key, encode_branch_object_key,
};
use super::branch_codec::{
    BranchObjectEntry, InlineReadBody, ReceiptReadBody, dataset_obj_key, dataset_obj_prefix,
    decode_branch_entry, encode_deleted_entry, encode_inline_entry, encode_receipt_entry_meta,
    entry_to_object_info, now_secs,
};

const MAX_BRANCH_SCAN_PAGE: usize = 256;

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
    inner: Arc<dyn ObjectService>,
    branch_store: Arc<dyn ObjectBranchStore>,
    blob: Option<Arc<dyn SyncBlobPort>>,
    namespace: Option<Arc<dyn SyncNamespacePort>>,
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

    fn open_branch_view(&self, selector: &BranchSelector) -> Result<Arc<dyn ObjectBranchView>> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        self.branch_store
            .open_view(&branch_id, Some(selector.as_of_point()))
    }

    fn check_condition(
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

    pub fn head_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        if is_main_latest_selector(selector) {
            return self.inner.head_object(dataset, key);
        }
        let Some(sel) = selector else {
            return self.inner.head_object(dataset, key);
        };
        let view = self.open_branch_view(sel)?;
        let okey = dataset_obj_key(dataset, key)?;
        if let Some(raw) = view.get(&okey)? {
            let entry = decode_branch_entry(&raw)?;
            return entry_to_object_info(dataset, key, view.as_of_generation(), &entry)?
                .ok_or(Error::NotFound);
        }
        self.inner.head_object(dataset, key)
    }

    pub fn open_read_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Option<Result<ReadReply>> {
        if is_main_latest_selector(selector) {
            return self.inner.open_read(dataset, key);
        }
        let Some(sel) = selector else {
            return self.inner.open_read(dataset, key);
        };
        Some((|| {
            let view = self.open_branch_view(sel)?;
            let okey = dataset_obj_key(dataset, key)?;
            if let Some(raw) = view.get(&okey)? {
                let entry = decode_branch_entry(&raw)?;
                let object = entry_to_object_info(dataset, key, view.as_of_generation(), &entry)?
                    .ok_or(Error::NotFound)?;
                let body: Box<dyn ReadBody> = match entry {
                    BranchObjectEntry::Deleted => return Err(Error::NotFound),
                    BranchObjectEntry::LiveInline { payload, .. } => Box::new(InlineReadBody {
                        object: object.clone(),
                        payload: Arc::new(payload),
                    }),
                    BranchObjectEntry::LiveReceipt { receipt, .. } => {
                        let blob = self.blob.as_ref().ok_or_else(|| {
                            Error::InvalidArgument("blob port required for receipt branch read")
                        })?;
                        Box::new(ReceiptReadBody {
                            blob: Arc::clone(blob),
                            receipt,
                        })
                    }
                };
                return Ok(ReadReply { object, body });
            }
            contracts::shard::open_local(
                &self.inner,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )
        })())
    }

    pub fn get_range_branch(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        if is_main_latest_selector(selector) {
            return self.inner.get_range(object, offset, length, output);
        }
        let Some(sel) = selector else {
            return self.inner.get_range(object, offset, length, output);
        };
        let end = offset
            .checked_add(length)
            .filter(|&e| e <= object.size)
            .ok_or(Error::InvalidArgument("read exceeds object size"))?;
        let view = self.open_branch_view(sel)?;
        let okey = dataset_obj_key(object.dataset_id, &object.key)?;
        if let Some(raw) = view.get(&okey)? {
            match decode_branch_entry(&raw)? {
                BranchObjectEntry::Deleted => return Err(Error::NotFound),
                BranchObjectEntry::LiveInline { payload, .. } => {
                    if (end as usize) > payload.len() {
                        return Err(Error::Corruption("branch inline payload truncated".into()));
                    }
                    output.write_all(&payload[offset as usize..end as usize])?;
                    return Ok(());
                }
                BranchObjectEntry::LiveReceipt { receipt, .. } => {
                    let blob = self.blob.as_ref().ok_or_else(|| {
                        Error::InvalidArgument("blob port required for receipt branch read")
                    })?;
                    return blob.read_range(&receipt, offset, length, output);
                }
            }
        }
        self.inner.get_range(object, offset, length, output)
    }

    pub fn put_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        if is_main_latest_selector(selector) {
            return self
                .inner
                .put_object(dataset, key, input, condition, application_metadata);
        }
        let Some(sel) = selector else {
            return self
                .inner
                .put_object(dataset, key, input, condition, application_metadata);
        };
        if sel.as_of_ms.is_some() {
            return Err(Error::InvalidArgument(
                "cannot mutate historical as_of branch view",
            ));
        }
        let branch_id = sel.branch_id()?.unwrap_or_else(BranchId::main);
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch",
            ));
        }
        model::validate_application_metadata(application_metadata)?;
        let view = self.open_branch_view(sel)?;
        self.check_condition(dataset, key, condition, sel)?;
        let okey = dataset_obj_key(dataset, key)?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut exceed_inline = false;
        loop {
            let n = input.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_INLINE_BRANCH_OBJECT_BYTES {
                exceed_inline = true;
                buf.extend_from_slice(&chunk[..n]);
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let modified = Some(now_secs());
        if !exceed_inline {
            let hash = model::ChunkId::from_bytes(&buf);
            let size = buf.len() as u64;
            let encoded =
                encode_inline_entry(size, modified, Some(hash), application_metadata, &buf)?;
            view.put(&okey, &encoded)?;
            let entry = BranchObjectEntry::LiveInline {
                size,
                modified_secs: modified,
                content_hash: Some(hash),
                application_metadata: application_metadata.to_vec(),
                payload: buf,
            };
            return entry_to_object_info(dataset, key, view.as_of_generation().max(1), &entry)?
                .ok_or(Error::NotFound);
        }

        let (Some(blob), Some(ns)) = (&self.blob, &self.namespace) else {
            return Err(Error::InvalidArgument(
                "large branch object write requires BlobPort",
            ));
        };
        let op = ns.allocate_operation(dataset)?;
        let mut reader = std::io::Cursor::new(buf).chain(input);
        let receipt = blob.prepare(dataset, op, &mut reader)?;
        let meta_hdr = encode_receipt_entry_meta(modified, application_metadata)?;
        view.put_receipt(&okey, &receipt, &meta_hdr)?;
        let entry = BranchObjectEntry::LiveReceipt {
            modified_secs: modified,
            application_metadata: application_metadata.to_vec(),
            receipt,
        };
        entry_to_object_info(dataset, key, view.as_of_generation().max(1), &entry)?
            .ok_or(Error::NotFound)
    }

    pub fn delete_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        if is_main_latest_selector(selector) {
            return self.inner.delete_object(dataset, key, condition);
        }
        let Some(sel) = selector else {
            return self.inner.delete_object(dataset, key, condition);
        };
        if sel.as_of_ms.is_some() {
            return Err(Error::InvalidArgument(
                "cannot mutate historical as_of branch view",
            ));
        }
        let branch_id = sel.branch_id()?.unwrap_or_else(BranchId::main);
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch",
            ));
        }
        let view = self.open_branch_view(sel)?;
        self.check_condition(dataset, key, condition, sel)?;
        let okey = dataset_obj_key(dataset, key)?;
        view.put(&okey, &encode_deleted_entry())
    }

    pub fn list_objects_branch(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectPage> {
        if is_main_latest_selector(selector) {
            return self.inner.list_objects(dataset, prefix, after, limit);
        }
        let Some(sel) = selector else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        if limit == 0 || limit > contracts::MAX_OBJECT_BATCH {
            return Err(Error::InvalidArgument("object list limit must be 1..=128"));
        }
        let view = self.open_branch_view(sel)?;
        let ds_prefix = dataset_obj_prefix(dataset);
        let mut scan_prefix = Vec::with_capacity(ds_prefix.len() + prefix.len());
        scan_prefix.extend_from_slice(&ds_prefix);
        scan_prefix.extend_from_slice(prefix.as_bytes());
        let after_key = match after {
            Some(a) => Some(dataset_obj_key(dataset, a)?),
            None => None,
        };

        let mut overlay_map = BTreeMap::new();
        let mut o_cursor = after_key;
        loop {
            let overlay_rows =
                view.scan_prefix(&scan_prefix, o_cursor.as_deref(), MAX_BRANCH_SCAN_PAGE)?;
            if overlay_rows.is_empty() {
                break;
            }
            let batch_len = overlay_rows.len();
            for (raw_k, raw_v) in overlay_rows {
                o_cursor = Some(raw_k.clone());
                if let Some(key_bytes) = raw_k.strip_prefix(ds_prefix.as_slice())
                    && let Ok(key_str) = std::str::from_utf8(key_bytes)
                {
                    let entry = decode_branch_entry(&raw_v)?;
                    overlay_map.insert(key_str.to_owned(), entry);
                }
            }
            if batch_len < MAX_BRANCH_SCAN_PAGE {
                break;
            }
        }

        let mut merged: BTreeMap<String, ObjectInfo> = BTreeMap::new();
        let mut main_after = after.map(str::to_owned);
        let fetch_target = limit.saturating_add(overlay_map.len()).min(128).max(limit);
        loop {
            let page =
                self.inner
                    .list_objects(dataset, prefix, main_after.as_deref(), fetch_target)?;
            if page.objects.is_empty() {
                break;
            }
            for obj in page.objects {
                main_after = Some(obj.key.clone());
                if !overlay_map.contains_key(&obj.key) {
                    merged.insert(obj.key.clone(), obj);
                }
            }
            if page.next_cursor.is_none() || merged.len() > limit {
                break;
            }
        }

        for (key_str, entry) in overlay_map {
            if let Some(info) =
                entry_to_object_info(dataset, &key_str, view.as_of_generation(), &entry)?
            {
                merged.insert(key_str, info);
            } else {
                merged.remove(&key_str);
            }
        }

        let mut objects: Vec<ObjectInfo> = merged.into_values().take(limit + 1).collect();
        let has_more = objects.len() > limit;
        if has_more {
            objects.truncate(limit);
        }
        let next_cursor = if has_more {
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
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
