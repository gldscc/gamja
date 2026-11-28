#![forbid(unsafe_code)]
//! `ObjectService` wrapper and `__gamja_shield` `StateStore` adapter for `gamja-agent`.

use super::shield::{AgentShieldRuntime, DEFAULT_AGENT_PRINCIPAL, current_principal};
use contracts::{
    ObjectCloning, ObjectPublication, ObjectService, StateMutation, StatePage, StateStore,
    StateValue,
    events::CloudEvent,
    frames::{CopyWriter, FrameSink, VerifiedFrameSource},
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
    security_shield::{QuarantinedPrincipal, ShieldPolicy},
    shard::{ReadReply, ShardService},
    state::RecordVisit,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

struct MagicCaptureReader<'a> {
    inner: &'a mut dyn Read,
    sample: [u8; 1024],
    len: usize,
}

impl<'a> MagicCaptureReader<'a> {
    fn new(inner: &'a mut dyn Read) -> Self {
        Self {
            inner,
            sample: [0u8; 1024],
            len: 0,
        }
    }

    fn sample(&self) -> &[u8] {
        &self.sample[..self.len]
    }
}

impl Read for MagicCaptureReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if self.len < self.sample.len() && n > 0 {
            let take = (self.sample.len() - self.len).min(n);
            self.sample[self.len..self.len + take].copy_from_slice(&buf[..take]);
            self.len += take;
        }
        Ok(n)
    }
}

struct ShieldPreparingPut {
    inner: Box<dyn PreparingPut>,
    shield: Arc<AgentShieldRuntime>,
    dataset: DatasetId,
    key: String,
    principal: String,
    magic: [u8; 16],
    magic_len: usize,
}

impl PreparingPut for ShieldPreparingPut {
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
        if self.magic_len < self.magic.len() && !bytes.is_empty() {
            let take = (self.magic.len() - self.magic_len).min(bytes.len());
            self.magic[self.magic_len..self.magic_len + take].copy_from_slice(&bytes[..take]);
            self.magic_len += take;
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
            shield,
            dataset,
            key,
            principal,
            magic,
            magic_len,
        } = *self;
        let is_overwrite = put.condition != ObjectCondition::Missing;
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            shield.observe_put(
                &principal,
                dataset,
                &key,
                &magic[..magic_len],
                &info,
                is_overwrite,
            );
            Ok(info)
        })
    }
}

/// [`ObjectService`] wrapper feeding committed FastCDC/Zstd sizes into [`pool::shield::ShieldDetector`].
pub struct ShieldObjectService {
    inner: Arc<dyn ObjectService>,
    shield: Arc<AgentShieldRuntime>,
}

impl ShieldObjectService {
    pub fn new(inner: Arc<dyn ObjectService>, shield: Arc<AgentShieldRuntime>) -> Self {
        Self { inner, shield }
    }

    fn active_principal(&self) -> Option<String> {
        current_principal()
    }

    fn check_write(&self) -> Result<String> {
        let principal = self
            .active_principal()
            .unwrap_or_else(|| DEFAULT_AGENT_PRINCIPAL.to_owned());
        self.shield.quarantine().check_write_allowed(&principal)?;
        Ok(principal)
    }

    fn check_read(&self) -> Result<()> {
        if let Some(principal) = self.active_principal() {
            self.shield.quarantine().check_read_allowed(&principal)?;
        }
        Ok(())
    }
}

impl ObjectService for ShieldObjectService {
    fn shard(&self) -> Option<&dyn ShardService> {
        self.inner.shard()
    }

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        if let Err(err) = self.check_read() {
            return Some(Err(err));
        }
        self.inner.open_read(dataset, key)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.inner.cloning().map(|_| self as &dyn ObjectCloning)
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.inner
            .verified_frames(object)
            .map(|_| self as &dyn VerifiedFrameSource)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.inner
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.check_read()?;
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let mut reader = MagicCaptureReader::new(input);
        let info = self
            .inner
            .put_object(dataset, key, &mut reader, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            reader.sample(),
            &info,
            condition != ObjectCondition::Missing,
        );
        Ok(info)
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let principal = self.check_write()?;
        match self.inner.clone().prepare_put(dataset, key, bytes)? {
            Some(PutPreparation::Ingest(prep)) => {
                Ok(Some(PutPreparation::Ingest(Box::new(ShieldPreparingPut {
                    inner: prep,
                    shield: Arc::clone(&self.shield),
                    dataset,
                    key: key.to_owned(),
                    principal,
                    magic: [0u8; 16],
                    magic_len: 0,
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
        let principal = self.check_write()?;
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            &input[..input.len().min(1024)],
            &info,
            condition != ObjectCondition::Missing,
        );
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
        let principal = self.check_write()?;
        let mut sample = [0u8; 1024];
        let slice = input.as_slice();
        let sample_len = slice.len().min(sample.len());
        sample[..sample_len].copy_from_slice(&slice[..sample_len]);
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.shield.observe_put(
            &principal,
            dataset,
            key,
            &sample[..sample_len],
            &info,
            condition != ObjectCondition::Missing,
        );
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.check_read()?;
        self.inner.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let principal = self.check_write()?;
        self.inner.delete_object(dataset, key, condition)?;
        self.shield.observe_delete(&principal, dataset, key);
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.check_read()?;
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let _principal = self.check_write()?;
        self.inner.rename_object(dataset, source, destination)
    }
}

impl ObjectCloning for ShieldObjectService {
    fn domain_id(&self) -> [u8; 16] {
        self.inner
            .cloning()
            .map_or([0; 16], ObjectCloning::domain_id)
    }

    fn max_bytes(&self) -> u64 {
        self.inner.cloning().map_or(0, ObjectCloning::max_bytes)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let _principal = self.check_write()?;
        self.inner
            .cloning()
            .ok_or(Error::InvalidArgument("object cloning unavailable"))?
            .clone_object(domain, source, target, condition, metadata)
    }
}

impl ObjectPublication for ShieldObjectService {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.inner
            .publication()
            .ok_or(Error::InvalidArgument("publication service unavailable"))?
            .lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let principal = self.check_write()?;
        let pub_svc = self
            .inner
            .publication()
            .ok_or(Error::InvalidArgument("publication service unavailable"))?;
        let mut reader = MagicCaptureReader::new(input);
        let info = pub_svc.put_object_once(request, &mut reader)?;
        self.shield.observe_put(
            &principal,
            request.dataset_id,
            &request.key,
            reader.sample(),
            &info,
            request.condition != ObjectCondition::Missing,
        );
        Ok(info)
    }
}

impl VerifiedFrameSource for ShieldObjectService {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> Result<()> {
        self.check_read()?;
        if let Some(source) = self.inner.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            self.inner
                .get_range(object, offset, length, &mut CopyWriter(sink))
        }
    }
}

/// [`StateStore`] adapter exposing `__gamja_shield` over `:7000` for gateways and ops.
pub struct ShieldStateHandler {
    runtime: Arc<AgentShieldRuntime>,
}

impl ShieldStateHandler {
    pub fn new(runtime: Arc<AgentShieldRuntime>) -> Self {
        Self { runtime }
    }
}

impl StateStore for ShieldStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        match key {
            "status" => {
                let raw = serde_json::to_vec(&self.runtime.status_reply())
                    .map_err(|e| Error::Backend(Box::new(e)))?;
                Ok(Some(StateValue::from(raw)))
            }
            "policy" => {
                let raw = serde_json::to_vec(&self.runtime.detector().policy())
                    .map_err(|e| Error::Backend(Box::new(e)))?;
                Ok(Some(StateValue::from(raw)))
            }
            "quarantine_list" => {
                let raw = serde_json::to_vec(&self.runtime.quarantine().list())
                    .map_err(|e| Error::Backend(Box::new(e)))?;
                Ok(Some(StateValue::from(raw)))
            }
            "events" => {
                let raw = serde_json::to_vec(&self.runtime.recent_events())
                    .map_err(|e| Error::Backend(Box::new(e)))?;
                Ok(Some(StateValue::from(raw)))
            }
            _ => Ok(None),
        }
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            "policy" => {
                let policy: ShieldPolicy = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ShieldPolicy JSON"))?;
                self.runtime.detector().update_policy(policy)
            }
            "quarantine_list" => {
                let records: Vec<QuarantinedPrincipal> = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid quarantine_list JSON"))?;
                self.runtime.quarantine().replace_list(records)
            }
            "quarantine" => {
                let record: QuarantinedPrincipal = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid QuarantinedPrincipal JSON"))?;
                self.runtime.quarantine().quarantine(record)
            }
            "event" => {
                let event = CloudEvent::from_json_bytes(bytes)?;
                self.runtime.record_external_event(event)
            }
            _ => Err(Error::InvalidArgument("unsupported __gamja_shield key")),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(principal) = key.strip_prefix("quarantine/") {
            let _ = self.runtime.quarantine().unquarantine(principal);
            return Ok(());
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_shield remove key",
        ))
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        let keys = self
            .runtime
            .quarantine()
            .list()
            .into_iter()
            .map(|r| format!("quarantine/{}", r.principal_id))
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_shield",
        ))
    }
}
