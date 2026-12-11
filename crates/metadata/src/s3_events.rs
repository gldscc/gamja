//! Durable commit-time S3 object-event outbox hook for [`MetadataStore`].
//!
//! Stages `\x82s3evt/<seq:020>` entries inside the exact same `kv::WriteTransaction` as object
//! publication, native clone/compose, approval checkpoint, or delete — zero extra transaction,
//! zero second commit, zero extra fsync. Buckets without active subscribers write zero keys.

use crate::MetadataStore;
use contracts::{
    object_meta,
    s3_events::{
        DEFAULT_S3_EVENT_PRINCIPAL, ObjectCreatedKind, ObjectRemovedKind, S3_EVENT_CURSOR_PREFIX,
        S3_EVENT_KEY_PREFIX, S3EventSeqGuard, S3EventSequencer, S3EventSubscriberLookup,
        S3ObjectEvent, S3ObjectEventKind, decode_s3_event_cursor_value, decode_s3_event_key,
        encode_s3_event_key, encode_s3_object_event, should_emit_s3_event_key,
    },
};
use model::{CommittedObject, DatasetId, OperationId, Result, cache::ShardedCache, time::now_ms};
use std::sync::{Arc, OnceLock};

const PRINCIPAL_CACHE_CAPACITY: usize = 16_384;
const PRINCIPAL_CACHE_SHARDS: usize = 16;

/// Per-`MetadataStore` durable S3 object-event outbox state.
pub(crate) struct S3EventOutboxState {
    subscribers: OnceLock<Arc<dyn S3EventSubscriberLookup>>,
    sequencer: Arc<S3EventSequencer>,
    /// Bounded `(dataset_id, operation_id) -> principal` handoff for approval-journal small PUTs
    /// whose commit runs on the background checkpoint thread.
    principals: ShardedCache<(u64, u128), String>,
}

impl S3EventOutboxState {
    pub(crate) fn new(initial_next_seq: u64) -> Self {
        Self {
            subscribers: OnceLock::new(),
            sequencer: Arc::new(S3EventSequencer::new(initial_next_seq)),
            principals: ShardedCache::with_shards(PRINCIPAL_CACHE_CAPACITY, PRINCIPAL_CACHE_SHARDS),
        }
    }

    pub(crate) fn recover_from_store(store: &volume::Store) -> Result<Self> {
        let mut max_seq = 0u64;
        let snapshot = store.snapshot()?;
        if snapshot.may_contain_prefix(S3_EVENT_KEY_PREFIX) {
            for entry in snapshot.scan_prefix_iter(S3_EVENT_KEY_PREFIX, volume::tree::MAX_SCAN) {
                let (key, _) = entry?;
                if let Some(seq) = decode_s3_event_key(&key) {
                    max_seq = max_seq.max(seq);
                }
            }
        }
        if snapshot.may_contain_prefix(S3_EVENT_CURSOR_PREFIX) {
            for entry in snapshot.scan_prefix_iter(S3_EVENT_CURSOR_PREFIX, 64) {
                let (_, val) = entry?;
                if let Ok(seq) = decode_s3_event_cursor_value(val.as_slice()) {
                    max_seq = max_seq.max(seq);
                }
            }
        }
        Ok(Self::new(max_seq.saturating_add(1)))
    }

    pub(crate) fn attach_subscribers(&self, lookup: Arc<dyn S3EventSubscriberLookup>) {
        let _ = self.subscribers.set(lookup);
    }

    pub(crate) fn sequencer(&self) -> Arc<S3EventSequencer> {
        Arc::clone(&self.sequencer)
    }

    #[inline]
    pub(crate) fn subscribed_bucket(&self, dataset: DatasetId) -> Option<Arc<str>> {
        self.subscribers.get()?.subscribed_bucket_name(dataset)
    }

    #[inline]
    pub(crate) fn has_subscribers(&self, dataset: DatasetId) -> bool {
        self.subscribed_bucket(dataset).is_some()
    }

    pub(crate) fn current_principal(&self) -> String {
        self.subscribers
            .get()
            .and_then(|s| s.current_principal())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_S3_EVENT_PRINCIPAL.to_owned())
    }

    pub(crate) fn record_principal(
        &self,
        dataset: DatasetId,
        operation_id: OperationId,
        principal: String,
    ) {
        if !principal.is_empty() {
            self.principals
                .insert((dataset.0, operation_id.0), principal);
        }
    }

    pub(crate) fn take_principal(&self, dataset: DatasetId, operation_id: OperationId) -> String {
        self.principals
            .remove(&(dataset.0, operation_id.0))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| DEFAULT_S3_EVENT_PRINCIPAL.to_owned())
    }
}

fn extract_etag(application_metadata: &[u8], content_hash: &[u8; 32]) -> Option<String> {
    if let Ok(Some(meta)) = object_meta::decode(application_metadata)
        && !meta.etag.is_empty()
    {
        return Some(meta.etag);
    }
    Some(model::hex::encode(content_hash))
}

impl MetadataStore {
    /// Attach the per-node subscriber lookup so subscribed user buckets emit durable `\x82s3evt/`
    /// records atomically with every object publication, clone/compose, checkpoint, or delete.
    pub fn attach_s3_event_subscribers(&self, lookup: Arc<dyn S3EventSubscriberLookup>) {
        self.s3_events.attach_subscribers(lookup);
    }

    /// Return this shard's monotonic [`S3EventSequencer`] for safe dispatcher upper-bound snapshots.
    pub fn s3_event_sequencer(&self) -> Arc<S3EventSequencer> {
        self.s3_events.sequencer()
    }

    /// Lock-free check whether `dataset` currently has at least one active S3 event subscriber.
    #[inline]
    pub fn has_s3_event_subscribers(&self, dataset: DatasetId) -> bool {
        self.s3_events.has_subscribers(dataset)
    }

    /// Remember the caller principal for an approval-journal small PUT so the checkpoint thread
    /// attributes the durable `\x82s3evt/` record to the originating principal.
    pub fn record_s3_event_principal(&self, dataset: DatasetId, operation_id: OperationId) {
        if let Some(principal) = self
            .s3_events
            .subscribers
            .get()
            .and_then(|s| s.current_principal())
        {
            self.s3_events
                .record_principal(dataset, operation_id, principal);
        }
    }

    /// Release all in-flight sequences staged during the just-finished approval checkpoint batch.
    pub fn release_checkpoint_s3_event_guards(&self) {
        self.s3_events.sequencer.release_checkpoint_in_flight();
    }

    /// Stage a durable `ObjectCreated` event in `tx` when `dataset` has an active subscriber.
    ///
    /// Returns an [`S3EventSeqGuard`] that the caller MUST keep alive until `tx.commit()` or
    /// `tx.commit_checked()` has returned.
    pub(crate) fn stage_s3_created_event_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        object: &CommittedObject,
        application_metadata: &[u8],
        kind: ObjectCreatedKind,
    ) -> Result<Option<S3EventSeqGuard>> {
        if !should_emit_s3_event_key(&object.key) {
            return Ok(None);
        }
        let Some(bucket) = self.s3_events.subscribed_bucket(object.dataset_id) else {
            return Ok(None);
        };
        let guard = self.s3_events.sequencer.allocate();
        let event = S3ObjectEvent {
            seq: guard.seq(),
            bucket: bucket.as_ref().to_owned(),
            key: object.key.clone(),
            version_id: None,
            etag: extract_etag(application_metadata, &object.receipt.content_hash.0),
            size: object.receipt.logical_bytes,
            event: S3ObjectEventKind::ObjectCreated(kind),
            principal: self.s3_events.current_principal(),
            at_ms: now_ms(),
        };
        let encoded_key = encode_s3_event_key(event.seq);
        let encoded_val = encode_s3_object_event(&event)?;
        tx.with_raw_kv(|raw| raw.put(&encoded_key, &encoded_val))?;
        Ok(Some(guard))
    }

    /// Stage a durable `ObjectCreated::Put` event inside a serialized approval checkpoint batch.
    pub(crate) fn stage_checkpoint_s3_put_event_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        object: &model::ObjectInfo,
        receipt: &model::PreparedReceipt,
    ) -> Result<()> {
        if !should_emit_s3_event_key(&object.key) {
            return Ok(());
        }
        let Some(bucket) = self.s3_events.subscribed_bucket(object.dataset_id) else {
            return Ok(());
        };
        let seq = self.s3_events.sequencer.allocate_for_checkpoint();
        let principal = self
            .s3_events
            .take_principal(object.dataset_id, receipt.operation_id);
        let event = S3ObjectEvent {
            seq,
            bucket: bucket.as_ref().to_owned(),
            key: object.key.clone(),
            version_id: None,
            etag: extract_etag(&object.application_metadata, &receipt.content_hash.0),
            size: object.size,
            event: S3ObjectEventKind::ObjectCreated(ObjectCreatedKind::Put),
            principal,
            at_ms: now_ms(),
        };
        let encoded_key = encode_s3_event_key(event.seq);
        let encoded_val = encode_s3_object_event(&event)?;
        tx.with_raw_kv(|raw| raw.put(&encoded_key, &encoded_val))
    }

    /// Stage a durable `ObjectRemoved` event in `tx` when `dataset` has an active subscriber.
    ///
    /// Returns an [`S3EventSeqGuard`] that the caller MUST keep alive until `tx.commit_checked()`
    /// has returned.
    pub(crate) fn stage_s3_removed_event_in(
        &self,
        tx: &kv::WriteTransaction<'_>,
        dataset: DatasetId,
        key: &str,
        kind: ObjectRemovedKind,
    ) -> Result<Option<S3EventSeqGuard>> {
        if !should_emit_s3_event_key(key) {
            return Ok(None);
        }
        let Some(bucket) = self.s3_events.subscribed_bucket(dataset) else {
            return Ok(None);
        };
        let guard = self.s3_events.sequencer.allocate();
        let event = S3ObjectEvent {
            seq: guard.seq(),
            bucket: bucket.as_ref().to_owned(),
            key: key.to_owned(),
            version_id: None,
            etag: None,
            size: 0,
            event: S3ObjectEventKind::ObjectRemoved(kind),
            principal: self.s3_events.current_principal(),
            at_ms: now_ms(),
        };
        let encoded_key = encode_s3_event_key(event.seq);
        let encoded_val = encode_s3_object_event(&event)?;
        tx.with_raw_kv(|raw| raw.put(&encoded_key, &encoded_val))?;
        Ok(Some(guard))
    }
}
