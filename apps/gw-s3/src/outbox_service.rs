#![forbid(unsafe_code)]
//! [`ObjectService`] wrapper driving the zero-ms S3 outbox emitter.

use super::S3OutboxEmitter;
use contracts::{
    ObjectPublication, ObjectService,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
};
use model::{DatasetId, ObjectCondition, ObjectInfo, PublicationRequest, Result};
use std::{io::Read, sync::Arc};

/// Transparent [`ObjectService`] wrapper emitting zero-ms outbox events on durable mutations.
pub struct OutboxObjectService {
    inner: Arc<dyn ObjectService>,
    emitter: Arc<S3OutboxEmitter>,
}

impl OutboxObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, emitter: Arc<S3OutboxEmitter>) -> Self {
        Self { inner, emitter }
    }
}

struct OutboxPreparingPut {
    inner: Box<dyn PreparingPut>,
    emitter: Arc<S3OutboxEmitter>,
    dataset: DatasetId,
    key: String,
}

impl PreparingPut for OutboxPreparingPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        self.inner.ingest(bytes, control)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        let Self {
            inner,
            emitter,
            dataset,
            key,
        } = *self;
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            emitter.try_emit_put(dataset, &key, info.info());
            Ok(info)
        })
    }
}

impl ObjectService for OutboxObjectService {
    contracts::delegate_object_service!(self => self.inner;
        shard,
        open_read,
        cloning,
        verified_frames,
        publication_as_self,
        head_object,
        get_range,
        list_objects,
        rename_object,
    );

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let info = self
            .inner
            .put_object(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, info.info());
        Ok(info)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        match self.inner.clone().prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(prep)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(OutboxPreparingPut {
                    inner: prep,
                    emitter: Arc::clone(&self.emitter),
                    dataset,
                    key: key.to_owned(),
                }))))
            }
            Some(PutPreparation::Buffered(_)) | None => Ok(None),
        }
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, info.info());
        Ok(info)
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, info.info());
        Ok(info)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)?;
        self.emitter.try_emit_delete(dataset, key);
        Ok(())
    }
}

impl ObjectPublication for OutboxObjectService {
    contracts::delegate_object_publication!(
        self => self.inner, "publication service unavailable".into();
        lookup_publication,
    );

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or(model::Error::InvalidArgument(
                "publication service unavailable".into(),
            ))?;
        let info = pub_svc.put_object_once(request, input)?;
        self.emitter
            .try_emit_put(request.dataset_id, &request.key, info.info());
        Ok(info)
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or(model::Error::InvalidArgument(
                "publication service unavailable".into(),
            ))?;
        let info = pub_svc.put_composed_once(request, domain, sources)?;
        self.emitter
            .try_emit_put(request.dataset_id, &request.key, &info);
        Ok(info)
    }
}
