#![forbid(unsafe_code)]
//! [`ObjectService`] wrapper driving the zero-ms S3 outbox emitter and ransomware hook.

use super::{S3OutboxEmitter, ShieldOutboxHook};
use crate::shield::{
    GatewayShieldDetector, RecentWriterTracker, ShieldProbeReader, ShieldSampleProbe,
};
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
    shield: Option<ShieldOutboxHook>,
}

impl OutboxObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, emitter: Arc<S3OutboxEmitter>) -> Self {
        Self {
            inner,
            emitter,
            shield: None,
        }
    }

    pub fn with_shield(
        mut self,
        detector: Arc<GatewayShieldDetector>,
        writers: Arc<RecentWriterTracker>,
    ) -> Self {
        self.shield = Some(ShieldOutboxHook { detector, writers });
        self
    }

    pub fn shield(&self) -> Option<&Arc<GatewayShieldDetector>> {
        self.shield.as_ref().map(|h| &h.detector)
    }

    fn is_overwrite_before_put(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> bool {
        match condition {
            ObjectCondition::Missing => false,
            ObjectCondition::Version(_) => true,
            ObjectCondition::Any => {
                if self
                    .shield
                    .as_ref()
                    .is_some_and(|h| h.detector.is_enabled())
                {
                    self.inner.head_object(dataset, key).is_ok()
                } else {
                    false
                }
            }
        }
    }
}

struct OutboxPreparingPut {
    inner: Box<dyn PreparingPut>,
    emitter: Arc<S3OutboxEmitter>,
    dataset: DatasetId,
    key: String,
    shield: Option<ShieldOutboxHook>,
    existed_before: bool,
    probe: Option<ShieldSampleProbe>,
}

impl PreparingPut for OutboxPreparingPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        if let Some(probe) = &mut self.probe {
            probe.observe(bytes);
        }
        self.inner.feed(bytes)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo> {
        let Self {
            inner,
            emitter,
            dataset,
            key,
            shield,
            existed_before,
            probe,
        } = *self;
        let is_overwrite = match put.condition {
            ObjectCondition::Missing => false,
            ObjectCondition::Version(_) => true,
            ObjectCondition::Any => existed_before,
        };
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            emitter.try_emit_put(dataset, &key, &info);
            if let Some(hook) = shield
                && let Some(probe) = probe
            {
                hook.on_put_probe(&emitter, dataset, &key, &probe, is_overwrite);
            }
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
    ) -> Result<ObjectInfo> {
        let info = if let Some(hook) = self.shield.as_ref().filter(|h| h.detector.is_enabled()) {
            let is_overwrite = self.is_overwrite_before_put(dataset, key, condition);
            let mut reader = ShieldProbeReader::new(input);
            let info = self
                .inner
                .put_object(dataset, key, &mut reader, condition, metadata)?;
            hook.on_put_probe(&self.emitter, dataset, key, &reader.probe, is_overwrite);
            info
        } else {
            self.inner
                .put_object(dataset, key, input, condition, metadata)?
        };
        self.emitter.try_emit_put(dataset, key, &info);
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
                let existed_before =
                    self.is_overwrite_before_put(dataset, key, ObjectCondition::Any);
                let enabled = self
                    .shield
                    .as_ref()
                    .is_some_and(|h| h.detector.is_enabled());
                Ok(Some(PutPreparation::Ingest(Box::new(OutboxPreparingPut {
                    inner: prep,
                    emitter: Arc::clone(&self.emitter),
                    dataset,
                    key: key.to_owned(),
                    shield: enabled.then(|| self.shield.clone()).flatten(),
                    existed_before,
                    probe: enabled.then(ShieldSampleProbe::new),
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
    ) -> Result<ObjectInfo> {
        let is_overwrite = self.is_overwrite_before_put(dataset, key, condition);
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, &info);
        if let Some(hook) = self.shield.as_ref().filter(|h| h.detector.is_enabled()) {
            hook.on_put_slice(&self.emitter, dataset, key, input, is_overwrite);
        }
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
        let is_overwrite = self.is_overwrite_before_put(dataset, key, condition);
        let enabled = self
            .shield
            .as_ref()
            .is_some_and(|h| h.detector.is_enabled());
        let mut magic_probe = enabled.then(ShieldSampleProbe::new);
        if let Some(probe) = &mut magic_probe {
            probe.observe(input.as_slice());
        }
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, &info);
        if let Some(hook) = self.shield.as_ref().filter(|_| enabled)
            && let Some(probe) = &magic_probe
        {
            hook.on_put_probe(&self.emitter, dataset, key, probe, is_overwrite);
        }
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
        if let Some(hook) = &self.shield {
            hook.on_delete(&self.emitter, dataset, key);
        }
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
    ) -> Result<ObjectInfo> {
        let pub_svc = self
            .inner
            .publication()
            .ok_or(model::Error::InvalidArgument(
                "publication service unavailable".into(),
            ))?;
        let info = if let Some(hook) = &self.shield {
            let is_overwrite =
                self.is_overwrite_before_put(request.dataset_id, &request.key, request.condition);
            let mut reader = ShieldProbeReader::new(input);
            let info = pub_svc.put_object_once(request, &mut reader)?;
            hook.on_put_probe(
                &self.emitter,
                request.dataset_id,
                &request.key,
                &reader.probe,
                is_overwrite,
            );
            info
        } else {
            pub_svc.put_object_once(request, input)?
        };
        self.emitter
            .try_emit_put(request.dataset_id, &request.key, &info);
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
