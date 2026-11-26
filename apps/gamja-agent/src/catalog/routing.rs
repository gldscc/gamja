use super::{AdmissionLease, Catalog};
use contracts::{
    ObjectPublication, ObjectService,
    frames::{CopyWriter, FrameSink, VerifiedFrameSource},
    puts::{
        BufferedPutGuard, PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut,
        VerifiedPut,
    },
    shard::{ReadBody, ReadReply, ReadRequest, open_local},
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

/// Routes ordinary bucket objects and shared NFS root filesystem objects.
pub struct UserObjectRouter {
    pub ordinary: Arc<dyn ObjectService>,
    pub shared: Option<(DatasetId, Arc<dyn ObjectService>)>,
}

impl UserObjectRouter {
    fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
        if let Some((id, service)) = &self.shared
            && *id == dataset
        {
            return service;
        }
        &self.ordinary
    }
}

impl ObjectService for UserObjectRouter {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        self.route(dataset).open_read(dataset, key)
    }

    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        Some(self)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.route(dataset).head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object(dataset, key, input, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        self.route(dataset).clone().prepare_put(dataset, key, bytes)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_verified_buffered(dataset, key, input, condition, metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.route(object.dataset_id)
            .get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.route(dataset).delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.route(dataset)
            .list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.route(dataset)
            .rename_object(dataset, source, destination)
    }
}

impl ObjectPublication for UserObjectRouter {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .put_object_once(request, input)
    }
}

impl VerifiedFrameSource for UserObjectRouter {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        let service = self.route(object.dataset_id);
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(object, offset, length, &mut CopyWriter(sink))
        }
    }
}

/// Catalog-admitted object service wrapper enforcing admission leases and mountpoint collision guards.
pub struct AdmittedObjects {
    pub catalog: Arc<Catalog>,
    pub inner: Arc<dyn ObjectService>,
}

struct AdmittedRead {
    body: Box<dyn ReadBody>,
    _lease: AdmissionLease,
}

impl ReadBody for AdmittedRead {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.copy(offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.body.supports_frames()
    }

    fn frames(self: Box<Self>, offset: u64, length: u64, sink: &mut dyn FrameSink) -> Result<()> {
        let Self { body, _lease } = *self;
        let _lease = _lease;
        body.frames(offset, length, sink)
    }
}

struct AdmittedPut {
    body: Box<dyn PreparingPut>,
    _lease: AdmissionLease,
}

impl PreparingPut for AdmittedPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        self.body.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        mut put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        let Self { body, _lease } = *self;
        put.hold = Box::new((put.hold, _lease));
        body.publish(put, worker)
    }
}

struct AdmittedBufferedGuard {
    _lease: AdmissionLease,
}

impl BufferedPutGuard for AdmittedBufferedGuard {
    fn check(&self) -> Result<()> {
        Ok(())
    }
}

impl AdmittedObjects {
    fn enter_route(&self, dataset: DatasetId) -> Result<(AdmissionLease, Arc<dyn ObjectService>)> {
        let (lease, route) = self.catalog.enter_route(dataset)?;
        Ok((lease, route.unwrap_or_else(|| self.inner.clone())))
    }

    fn check_key(&self, dataset: DatasetId, key: &str) -> Result<()> {
        if Some(dataset.0) == self.catalog.root_nfs_dataset()
            && self.catalog.reserved(key.split('/').next().unwrap_or(""))
        {
            return Err(Error::Conflict("path is an NFS share mountpoint".into()));
        }
        Ok(())
    }
}

impl ObjectService for AdmittedObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        Some((|| {
            let (lease, service) = self.enter_route(dataset)?;
            let mut reply = open_local(
                &service,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )?;
            reply.body = Box::new(AdmittedRead {
                body: reply.body,
                _lease: lease,
            });
            Ok(reply)
        })())
    }

    fn verified_frames(&self, _object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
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
        self.check_key(dataset, key)?;
        service.put_object(dataset, key, input, condition, metadata)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let (lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
        match service.prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(body)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(AdmittedPut {
                    body,
                    _lease: lease,
                }))))
            }
            Some(PutPreparation::Buffered(plan)) => Ok(Some(PutPreparation::Buffered(
                plan.guarded(Box::new(AdmittedBufferedGuard { _lease: lease }))?,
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
        self.check_key(dataset, key)?;
        service.put_object_bytes(dataset, key, input, condition, metadata)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(dataset)?;
        self.check_key(dataset, key)?;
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
        self.check_key(dataset, key)?;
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
        self.check_key(dataset, source)?;
        self.check_key(dataset, destination)?;
        service.rename_object(dataset, source, destination)
    }
}

impl ObjectPublication for AdmittedObjects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        service
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .lookup_publication(r)
    }

    fn put_object_once(&self, r: &PublicationRequest, input: &mut dyn Read) -> Result<ObjectInfo> {
        let (_lease, service) = self.enter_route(r.dataset_id)?;
        self.check_key(r.dataset_id, &r.key)?;
        service
            .publication()
            .ok_or(Error::InvalidArgument("publication unavailable"))?
            .put_object_once(r, input)
    }
}

impl VerifiedFrameSource for AdmittedObjects {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        let (_lease, service) = self.enter_route(object.dataset_id)?;
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(object, offset, length, &mut CopyWriter(sink))
        }
    }
}
