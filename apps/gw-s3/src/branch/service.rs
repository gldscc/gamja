//! [`ObjectService`] decorator translating per-request [`BranchSelector`] scopes into
//! `\x1ebr\x1e` branch key envelopes with zero hot-path overhead on `main/latest`.

use contracts::{
    ObjectCloning, ObjectPublication, ObjectService,
    branch::{BranchSelector, MAIN_BRANCH},
    frames::VerifiedFrameSource,
    puts::{PutPreparation, VerifiedBufferedPut},
    shard::{ReadReply, ShardService},
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

pub(super) const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

pub(super) fn encode_branch_key_envelope(selector: &BranchSelector, key: &str) -> Result<String> {
    selector.validate()?;
    if key.contains('\x1e') {
        return Err(Error::InvalidArgument(
            "object key must not contain control separator",
        ));
    }
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    Ok(format!(
        "{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e{key}"
    ))
}

pub(super) fn strip_branch_prefix<'a>(raw_key: &'a str, selector: &BranchSelector) -> &'a str {
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    let expected = format!("{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e");
    raw_key.strip_prefix(&expected).unwrap_or(raw_key)
}

fn active_selector() -> Option<Arc<BranchSelector>> {
    s3::current_request_scope::<BranchSelector>().filter(|sel| !sel.is_main_latest())
}

fn reject_if_as_of(selector: &BranchSelector) -> Result<()> {
    if selector.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical x-gamja-as-of branch view",
        ));
    }
    Ok(())
}

/// Transparent [`ObjectService`] decorator routing active branch scopes through `\x1ebr\x1e`
/// key envelopes while leaving `main/latest` requests on a zero-allocation fast path.
pub struct BranchingObjectService {
    inner: Arc<dyn ObjectService>,
}

impl BranchingObjectService {
    pub fn new(inner: Arc<dyn ObjectService>) -> Self {
        Self { inner }
    }
}

impl ObjectService for BranchingObjectService {
    fn shard(&self) -> Option<&dyn ShardService> {
        if active_selector().is_some() {
            None
        } else {
            self.inner.shard()
        }
    }

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        let Some(sel) = active_selector() else {
            return self.inner.open_read(dataset, key);
        };
        let env_key = match encode_branch_key_envelope(&sel, key) {
            Ok(k) => k,
            Err(err) => return Some(Err(err)),
        };
        self.inner.open_read(dataset, &env_key).map(|res| {
            res.map(|mut reply| {
                reply.object.key = key.to_owned();
                reply
            })
        })
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        if active_selector().is_some() {
            None
        } else {
            self.inner.cloning()
        }
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        if active_selector().is_some() {
            None
        } else {
            self.inner.verified_frames(object)
        }
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.inner
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let Some(sel) = active_selector() else {
            return self.inner.head_object(dataset, key);
        };
        let env_key = encode_branch_key_envelope(&sel, key)?;
        let mut info = self.inner.head_object(dataset, &env_key)?;
        info.key = key.to_owned();
        Ok(info)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let Some(sel) = active_selector() else {
            return self
                .inner
                .put_object(dataset, key, input, condition, metadata);
        };
        reject_if_as_of(&sel)?;
        let env_key = encode_branch_key_envelope(&sel, key)?;
        let mut info = self
            .inner
            .put_object(dataset, &env_key, input, condition, metadata)?;
        info.key = key.to_owned();
        Ok(info)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let Some(sel) = active_selector() else {
            return Arc::clone(&self.inner).prepare_put(dataset, key, bytes);
        };
        reject_if_as_of(&sel)?;
        let _ = encode_branch_key_envelope(&sel, key)?;
        Ok(None)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let Some(sel) = active_selector() else {
            return self
                .inner
                .put_object_bytes(dataset, key, input, condition, metadata);
        };
        reject_if_as_of(&sel)?;
        let env_key = encode_branch_key_envelope(&sel, key)?;
        let mut info = self
            .inner
            .put_object_bytes(dataset, &env_key, input, condition, metadata)?;
        info.key = key.to_owned();
        Ok(info)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let Some(sel) = active_selector() else {
            return self
                .inner
                .put_verified_buffered(dataset, key, input, condition, metadata);
        };
        reject_if_as_of(&sel)?;
        let env_key = encode_branch_key_envelope(&sel, key)?;
        let mut info = self
            .inner
            .put_verified_buffered(dataset, &env_key, input, condition, metadata)?;
        info.key = key.to_owned();
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.get_range(object, offset, length, output);
        };
        if object.key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self.inner.get_range(object, offset, length, output);
        }
        let mut encoded = object.clone();
        encoded.key = encode_branch_key_envelope(&sel, &object.key)?;
        self.inner.get_range(&encoded, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.delete_object(dataset, key, condition);
        };
        reject_if_as_of(&sel)?;
        let env_key = encode_branch_key_envelope(&sel, key)?;
        self.inner.delete_object(dataset, &env_key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let Some(sel) = active_selector() else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        let env_prefix = encode_branch_key_envelope(&sel, prefix)?;
        let env_after = after
            .map(|cursor| encode_branch_key_envelope(&sel, cursor))
            .transpose()?;
        let mut page =
            self.inner
                .list_objects(dataset, &env_prefix, env_after.as_deref(), limit)?;
        for obj in &mut page.objects {
            obj.key = strip_branch_prefix(&obj.key, &sel).to_owned();
        }
        if let Some(cursor) = page.next_cursor.as_mut() {
            *cursor = strip_branch_prefix(cursor, &sel).to_owned();
        }
        Ok(page)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.rename_object(dataset, source, destination);
        };
        reject_if_as_of(&sel)?;
        let env_src = encode_branch_key_envelope(&sel, source)?;
        let env_dst = encode_branch_key_envelope(&sel, destination)?;
        self.inner.rename_object(dataset, &env_src, &env_dst)
    }
}

impl ObjectPublication for BranchingObjectService {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or(Error::InvalidArgument("publication service unavailable"))?;
        let Some(sel) = active_selector() else {
            return pub_svc.lookup_publication(request);
        };
        let mut encoded = request.clone();
        encoded.key = encode_branch_key_envelope(&sel, &request.key)?;
        let mut found = pub_svc.lookup_publication(&encoded)?;
        if let Some(info) = found.as_mut() {
            info.key = request.key.clone();
        }
        Ok(found)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or(Error::InvalidArgument("publication service unavailable"))?;
        let Some(sel) = active_selector() else {
            return pub_svc.put_object_once(request, input);
        };
        reject_if_as_of(&sel)?;
        let mut encoded = request.clone();
        encoded.key = encode_branch_key_envelope(&sel, &request.key)?;
        let mut info = pub_svc.put_object_once(&encoded, input)?;
        info.key = request.key.clone();
        Ok(info)
    }
}
