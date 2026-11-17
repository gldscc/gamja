//! Every actual storage worker holds admission through completion, including cancellation.
use super::Catalog;
use contracts::{ObjectPublication, ObjectService, containers::Directory};
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result};
use std::{
    io::{Read, Write},
    sync::Arc,
};
pub(crate) struct Objects {
    pub catalog: Arc<Catalog>,
    pub inner: Arc<dyn ObjectService>,
}
struct AdmittedRead {
    body: Box<dyn contracts::shard::ReadBody>,
    _lease: Box<dyn Send + Sync>,
}
impl contracts::shard::ReadBody for AdmittedRead {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.copy(offset, length, output)
    }
    fn supports_frames(&self) -> bool {
        self.body.supports_frames()
    }
    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.frames(offset, length, sink)
    }
}
impl Objects {
    fn route(&self, dataset: DatasetId) -> Result<Arc<dyn ObjectService>> {
        if let Some(c) = self
            .catalog
            .containers(contracts::containers::Kind::Share)?
            .into_iter()
            .find(|c| c.dataset == dataset.0 && c.slot != 0)
        {
            return Ok(Arc::new(objects::FileObjects::new(
                self.catalog.filesystem(&c)?,
            )?));
        }
        Ok(self.inner.clone())
    }
    fn check(&self, dataset: DatasetId, key: &str) -> Result<()> {
        if Some(dataset.0) == self.catalog.legacy_dataset()
            && self.catalog.reserved(key.split('/').next().unwrap_or(""))
        {
            return Err(model::Error::Conflict(
                "path is an NFS share mountpoint".into(),
            ));
        }
        Ok(())
    }
}
impl ObjectService for Objects {
    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some((|| {
            let lease = self.catalog.enter(dataset)?;
            let service = self.route(dataset)?;
            let mut read = contracts::shard::open_local(
                &service,
                contracts::shard::ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )?;
            read.body = Box::new(AdmittedRead {
                body: read.body,
                _lease: lease,
            });
            Ok(read)
        })())
    }
    fn verified_frames(
        &self,
        _object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        Some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let _lease = self.catalog.enter(dataset)?;
        self.route(dataset)?.head_object(dataset, key)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let _lease = self.catalog.enter(dataset)?;
        self.check(dataset, key)?;
        self.route(dataset)?
            .put_object(dataset, key, input, condition, metadata)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let _lease = self.catalog.enter(object.dataset_id)?;
        self.route(object.dataset_id)?
            .get_range(object, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let _lease = self.catalog.enter(dataset)?;
        self.check(dataset, key)?;
        self.route(dataset)?.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let _lease = self.catalog.enter(dataset)?;
        self.route(dataset)?
            .list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let _lease = self.catalog.enter(dataset)?;
        self.check(dataset, source)?;
        self.check(dataset, destination)?;
        self.route(dataset)?
            .rename_object(dataset, source, destination)
    }
}
impl ObjectPublication for Objects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let _lease = self.catalog.enter(r.dataset_id)?;
        self.route(r.dataset_id)?
            .publication()
            .ok_or(model::Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(r)
    }
    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        let _lease = self.catalog.enter(r.dataset_id)?;
        self.check(r.dataset_id, &r.key)?;
        self.route(r.dataset_id)?
            .publication()
            .ok_or(model::Error::InvalidArgument("publication unavailable"))?
            .put_object_once(r, input)
    }
}

impl contracts::frames::VerifiedFrameSource for Objects {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let _lease = self.catalog.enter(object.dataset_id)?;
        let service = self.route(object.dataset_id)?;
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(
                object,
                offset,
                length,
                &mut contracts::frames::CopyWriter(sink),
            )
        }
    }
}
