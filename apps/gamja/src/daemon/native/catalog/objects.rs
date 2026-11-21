//! Every actual storage worker holds admission through completion, including cancellation.
use super::Catalog;
use contracts::{
    ObjectPublication, ObjectService,
    puts::{BufferedPutGuard, PutPreparation},
};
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
struct AdmittedPut {
    body: Box<dyn contracts::puts::PreparingPut>,
    _lease: super::admission::Lease,
}
impl contracts::puts::PreparingPut for AdmittedPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.body.feed(bytes)
    }
    fn publish<'a>(
        self: Box<Self>,
        mut put: contracts::puts::VerifiedPut,
        worker: &'a dyn contracts::puts::PutWorker,
    ) -> contracts::puts::PutFuture<'a, ObjectInfo> {
        let Self { body, _lease } = *self;
        put.hold = Box::new((put.hold, _lease));
        body.publish(put, worker)
    }
}

struct AdmittedBufferedPut {
    catalog: Option<Arc<Catalog>>,
    dataset: DatasetId,
    _lease: super::admission::Lease,
}

impl BufferedPutGuard for AdmittedBufferedPut {
    fn check(&self) -> Result<()> {
        if let Some(catalog) = &self.catalog {
            let active = catalog.active.read().unwrap();
            // A remote override cannot move this local target, but a failed publication can
            // make the whole explicit map unavailable.
            catalog
                .explicit_object_range(&active, self.dataset)?
                .ok_or(model::Error::NotFound)?;
        }
        Ok(())
    }
}
impl Objects {
    fn open(
        &self,
        request: contracts::shard::ReadRequest<'_>,
        read: fn(
            &Arc<dyn ObjectService>,
            contracts::shard::ReadRequest<'_>,
        ) -> Result<contracts::shard::ReadReply>,
    ) -> Result<contracts::shard::ReadReply> {
        let (lease, service) = self.enter_route(request.dataset)?;
        let mut reply = read(&service, request)?;
        reply.body = Box::new(AdmittedRead {
            body: reply.body,
            _lease: lease,
        });
        Ok(reply)
    }
    fn enter_route(
        &self,
        dataset: DatasetId,
    ) -> Result<(super::admission::Lease, Arc<dyn ObjectService>)> {
        let super::AdmittedRoute { lease, route, .. } = self.catalog.enter_route(dataset)?;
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
        Some(self.open(
            contracts::shard::ReadRequest {
                dataset,
                key,
                expected_version: None,
            },
            contracts::shard::open_local,
        ))
    }
    fn open_whole_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some(self.open(
            contracts::shard::ReadRequest {
                dataset,
                key,
                expected_version: None,
            },
            contracts::shard::read_whole,
        ))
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
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let super::AdmittedRoute {
            lease,
            route,
            explicit_range,
        } = self.catalog.enter_route(dataset)?;
        let service = route.unwrap_or_else(|| self.inner.clone());
        self.check(dataset, key)?;
        match service.prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(body)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(AdmittedPut {
                    body,
                    _lease: lease,
                }))))
            }
            Some(PutPreparation::Buffered(plan)) => Ok(Some(PutPreparation::Buffered(
                plan.guarded(Box::new(AdmittedBufferedPut {
                    catalog: explicit_range.then(|| self.catalog.clone()),
                    dataset,
                    _lease: lease,
                }))?,
            ))),
            None => Ok(None),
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
        let (_lease, service) = self.enter_route(dataset)?;
        self.check(dataset, key)?;
        service.put_object_bytes(dataset, key, input, condition, metadata)
    }
    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: contracts::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check(dataset, key)?;
        service.put_verified_buffered(dataset, key, input, condition, metadata)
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
