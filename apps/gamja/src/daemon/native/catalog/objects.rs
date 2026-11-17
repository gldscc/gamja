//! Every actual storage worker holds admission through completion, including cancellation.
use super::Catalog;
use contracts::{ObjectPublication, ObjectService};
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
    _lease: super::admission::Lease,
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
    fn enter_route(
        &self,
        dataset: DatasetId,
    ) -> Result<(super::admission::Lease, Arc<dyn ObjectService>)> {
        let super::AdmittedRoute { lease, route } = self.catalog.enter_route(dataset)?;
        Ok((lease, route.unwrap_or_else(|| self.inner.clone())))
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
            let (lease, service) = self.enter_route(dataset)?;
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
        let (_lease, service) = self.enter_route(dataset)?;
        service.head_object(dataset, key)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check(dataset, key)?;
        service.put_object(dataset, key, input, condition, metadata)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(object.dataset_id)?;
        service.get_range(object, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check(dataset, key)?;
        service.delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let (_lease, service) = self.enter_route(dataset)?;
        service.list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check(dataset, source)?;
        self.check(dataset, destination)?;
        service.rename_object(dataset, source, destination)
    }
}
impl ObjectPublication for Objects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        service
            .publication()
            .ok_or(model::Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(r)
    }
    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        self.check(r.dataset_id, &r.key)?;
        service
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
        let (_lease, service) = self.enter_route(object.dataset_id)?;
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
