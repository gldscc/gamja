#![forbid(unsafe_code)]
//! Non-blocking P2 S3 object outbox emitter (`0 ms` overhead on `PutObject` / `DeleteObject`).

use contracts::{
    ObjectCloning, ObjectPublication, ObjectService, StateStore,
    containers::{Directory, Kind as ContainerKind},
    events::{CloudEvent, EventSeverity, MAX_EVENT_FIELD_BYTES},
    frames::VerifiedFrameSource,
    object_meta,
    puts::{PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut, VerifiedPut},
    shard::{ReadReply, ShardService},
};
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result};
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{broadcast, mpsc, watch},
    task::JoinHandle,
};

/// State namespace on `gamja-agent` receiving async Auto-RAG object `CloudEvent`s.
pub const AUTO_RAG_STATE_NS: &str = "__gamja_auto_rag";

/// Canonical CloudEvent `type` emitted on `PutObject`, `CopyObject`, and `CompleteMultipartUpload`.
pub const EVENT_OBJECT_PUT: &str = "io.gamja.storage.object.put";

/// Canonical CloudEvent `type` emitted on `DeleteObject`.
pub const EVENT_OBJECT_DELETE: &str = "io.gamja.storage.object.delete";

/// Default bounded capacity for the non-blocking S3 outbox channel.
pub const DEFAULT_OUTBOX_CAPACITY: usize = 1024;

const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

/// Snapshot of non-blocking S3 outbox counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct S3OutboxStatsSnapshot {
    pub enqueued_total: u64,
    pub delivered_total: u64,
    pub dropped_full_total: u64,
    pub delivery_errors_total: u64,
    pub queue_len: usize,
}

/// Async destination for emitted `CloudEvent`s (runs off the S3 request hot path).
#[async_trait::async_trait]
pub trait OutboxSink: Send + Sync {
    async fn emit(&self, event: &CloudEvent) -> Result<()>;
}

/// `StateStore` sink pushing lightweight `CloudEvent` envelopes to `gamja-agent`'s `__gamja_auto_rag`.
pub struct StateStoreOutboxSink {
    store: Arc<dyn StateStore>,
}

impl StateStoreOutboxSink {
    pub fn new(store: Arc<dyn StateStore>) -> Self {
        Self { store }
    }
}

#[async_trait::async_trait]
impl OutboxSink for StateStoreOutboxSink {
    async fn emit(&self, event: &CloudEvent) -> Result<()> {
        let payload = event.to_json()?.into_bytes();
        let key = format!("event/{}", event.id);
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || store.save(&key, &payload))
            .await
            .map_err(|_| model::Error::ResourceExhausted("outbox sink task failed".into()))?
    }
}

/// No-op sink used when only local broadcast observers or drop tests are active.
#[derive(Debug, Default)]
pub struct NoopOutboxSink;

#[async_trait::async_trait]
impl OutboxSink for NoopOutboxSink {
    async fn emit(&self, _event: &CloudEvent) -> Result<()> {
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum OutboxOp {
    Put { size: u64, metadata: Vec<u8> },
    Delete,
}

#[derive(Clone, Debug)]
struct QueuedOutboxItem {
    dataset: DatasetId,
    bucket: Option<String>,
    key: String,
    timestamp_ms: u64,
    seq: u64,
    op: OutboxOp,
}

struct BucketNameCache {
    buckets: RwLock<BTreeMap<DatasetId, String>>,
    catalog: Option<Arc<dyn Directory + Send + Sync>>,
}

impl BucketNameCache {
    fn new(
        initial: &BTreeMap<String, DatasetId>,
        catalog: Option<Arc<dyn Directory + Send + Sync>>,
    ) -> Self {
        let mut map = BTreeMap::new();
        for (name, &ds) in initial {
            map.insert(ds, name.clone());
        }
        Self {
            buckets: RwLock::new(map),
            catalog,
        }
    }

    fn try_get(&self, dataset: DatasetId) -> Option<String> {
        self.buckets
            .try_read()
            .ok()
            .and_then(|guard| guard.get(&dataset).cloned())
    }

    async fn resolve_async(&self, dataset: DatasetId) -> Option<String> {
        if let Ok(guard) = self.buckets.read()
            && let Some(name) = guard.get(&dataset)
        {
            return Some(name.clone());
        }
        let catalog = self.catalog.as_ref()?.clone();
        let listed = tokio::task::spawn_blocking(move || catalog.containers(ContainerKind::Bucket))
            .await
            .ok()?
            .ok()?;
        let mut guard = self.buckets.write().ok()?;
        for entry in listed {
            guard.insert(DatasetId(entry.dataset), entry.name);
        }
        guard.get(&dataset).cloned()
    }
}

/// Bounded, non-blocking (`try_send`) S3 outbox emitter with background P2 drain task.
pub struct S3OutboxEmitter {
    tx: mpsc::Sender<QueuedOutboxItem>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    buckets: Arc<BucketNameCache>,
    seq: AtomicU64,
    enqueued_total: Arc<AtomicU64>,
    delivered_total: Arc<AtomicU64>,
    dropped_full_total: Arc<AtomicU64>,
    delivery_errors_total: Arc<AtomicU64>,
    queue_len: Arc<AtomicUsize>,
    stop: watch::Sender<bool>,
    task: std::sync::Mutex<Option<JoinHandle<()>>>,
}

impl S3OutboxEmitter {
    /// Start a bounded outbox emitter with background delivery to `sink`.
    pub fn start(
        capacity: usize,
        initial_buckets: &BTreeMap<String, DatasetId>,
        catalog: Option<Arc<dyn Directory + Send + Sync>>,
        sink: Arc<dyn OutboxSink>,
    ) -> Arc<Self> {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let (broadcast_tx, _) = broadcast::channel(256);
        let buckets = Arc::new(BucketNameCache::new(initial_buckets, catalog));
        let enqueued_total = Arc::new(AtomicU64::new(0));
        let delivered_total = Arc::new(AtomicU64::new(0));
        let dropped_full_total = Arc::new(AtomicU64::new(0));
        let delivery_errors_total = Arc::new(AtomicU64::new(0));
        let queue_len = Arc::new(AtomicUsize::new(0));
        let (stop, stop_rx) = watch::channel(false);

        let drain_ctx = DrainCtx {
            rx,
            stop_rx,
            buckets: Arc::clone(&buckets),
            sink,
            broadcast_tx: broadcast_tx.clone(),
            delivered_total: Arc::clone(&delivered_total),
            delivery_errors_total: Arc::clone(&delivery_errors_total),
            queue_len: Arc::clone(&queue_len),
        };
        let handle = tokio::spawn(run_outbox_drain(drain_ctx));

        Arc::new(Self {
            tx,
            broadcast_tx,
            buckets,
            seq: AtomicU64::new(1),
            enqueued_total,
            delivered_total,
            dropped_full_total,
            delivery_errors_total,
            queue_len,
            stop,
            task: std::sync::Mutex::new(Some(handle)),
        })
    }

    /// Seed additional `bucket -> DatasetId` mappings into the fast in-memory cache.
    pub fn seed_buckets(&self, buckets: &BTreeMap<String, DatasetId>) {
        if let Ok(mut guard) = self.buckets.buckets.write() {
            for (name, &ds) in buckets {
                guard.insert(ds, name.clone());
            }
        }
    }

    /// Non-blocking `try_send` for `PutObject`, `CopyObject`, and `CompleteMultipartUpload`.
    /// Never blocks or stalls the caller even when the queue is full or sink is slow/offline.
    pub fn try_emit_put(&self, dataset: DatasetId, key: &str, info: &ObjectInfo) {
        if !should_emit_key(key) {
            return;
        }
        let item = QueuedOutboxItem {
            dataset,
            bucket: self.buckets.try_get(dataset),
            key: key.to_owned(),
            timestamp_ms: unix_now_ms(),
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            op: OutboxOp::Put {
                size: info.size,
                metadata: info.application_metadata.clone(),
            },
        };
        self.try_enqueue(item);
    }

    /// Non-blocking `try_send` for `DeleteObject`.
    /// Never blocks or stalls the caller even when the queue is full or sink is slow/offline.
    pub fn try_emit_delete(&self, dataset: DatasetId, key: &str) {
        if !should_emit_key(key) {
            return;
        }
        let item = QueuedOutboxItem {
            dataset,
            bucket: self.buckets.try_get(dataset),
            key: key.to_owned(),
            timestamp_ms: unix_now_ms(),
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            op: OutboxOp::Delete,
        };
        self.try_enqueue(item);
    }

    fn try_enqueue(&self, item: QueuedOutboxItem) {
        match self.tx.try_send(item) {
            Ok(()) => {
                self.enqueued_total.fetch_add(1, Ordering::Relaxed);
                self.queue_len.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.dropped_full_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Subscribe to emitted `CloudEvent`s for observability or integration assertions.
    pub fn subscribe(&self) -> broadcast::Receiver<CloudEvent> {
        self.broadcast_tx.subscribe()
    }

    /// Point-in-time outbox counters.
    pub fn stats(&self) -> S3OutboxStatsSnapshot {
        S3OutboxStatsSnapshot {
            enqueued_total: self.enqueued_total.load(Ordering::Relaxed),
            delivered_total: self.delivered_total.load(Ordering::Relaxed),
            dropped_full_total: self.dropped_full_total.load(Ordering::Relaxed),
            delivery_errors_total: self.delivery_errors_total.load(Ordering::Relaxed),
            queue_len: self.queue_len.load(Ordering::Relaxed),
        }
    }

    /// Stop the background drain worker within `timeout`.
    pub async fn shutdown(&self, timeout: Duration) {
        let _ = self.stop.send(true);
        let handle = self.task.lock().ok().and_then(|mut guard| guard.take());
        if let Some(mut handle) = handle
            && tokio::time::timeout(timeout, &mut handle).await.is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

struct DrainCtx {
    rx: mpsc::Receiver<QueuedOutboxItem>,
    stop_rx: watch::Receiver<bool>,
    buckets: Arc<BucketNameCache>,
    sink: Arc<dyn OutboxSink>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    delivered_total: Arc<AtomicU64>,
    delivery_errors_total: Arc<AtomicU64>,
    queue_len: Arc<AtomicUsize>,
}

async fn run_outbox_drain(mut ctx: DrainCtx) {
    loop {
        let item = tokio::select! {
            biased;
            _ = ctx.stop_rx.changed() => {
                if *ctx.stop_rx.borrow() {
                    while let Ok(rem) = ctx.rx.try_recv() {
                        ctx.queue_len.fetch_sub(1, Ordering::Relaxed);
                        dispatch_one(&ctx, rem).await;
                    }
                    return;
                }
                continue;
            }
            maybe = ctx.rx.recv() => match maybe {
                Some(item) => {
                    ctx.queue_len.fetch_sub(1, Ordering::Relaxed);
                    item
                }
                None => return,
            }
        };
        dispatch_one(&ctx, item).await;
    }
}

async fn dispatch_one(ctx: &DrainCtx, item: QueuedOutboxItem) {
    let bucket = match item.bucket {
        Some(b) => b,
        None => match ctx.buckets.resolve_async(item.dataset).await {
            Some(b) => b,
            None => {
                ctx.delivery_errors_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
        },
    };
    let event = match build_cloud_event(
        &bucket,
        &item.key,
        item.dataset,
        item.timestamp_ms,
        item.seq,
        item.op,
    ) {
        Ok(evt) => evt,
        Err(_) => {
            ctx.delivery_errors_total.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let _ = ctx.broadcast_tx.send(event.clone());
    match ctx.sink.emit(&event).await {
        Ok(()) => {
            ctx.delivered_total.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            ctx.delivery_errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn build_cloud_event(
    bucket: &str,
    key: &str,
    dataset: DatasetId,
    timestamp_ms: u64,
    seq: u64,
    op: OutboxOp,
) -> Result<CloudEvent> {
    let event_id = format!("s3-evt-{timestamp_ms:013}-{seq:06}");
    let subject = truncate_utf8(&format!("{bucket}/{key}"), MAX_EVENT_FIELD_BYTES);
    let (event_type, data) = match op {
        OutboxOp::Put { size, metadata } => {
            let meta = object_meta::decode(&metadata).ok().flatten();
            let etag = meta.as_ref().map(|m| m.etag.as_str());
            let content_type = meta.as_ref().map(|m| m.content_type.as_str());
            (
                EVENT_OBJECT_PUT,
                json!({
                    "bucket": bucket,
                    "key": key,
                    "dataset_id": dataset.0,
                    "size": size,
                    "etag": etag,
                    "content_type": content_type,
                }),
            )
        }
        OutboxOp::Delete => (
            EVENT_OBJECT_DELETE,
            json!({
                "bucket": bucket,
                "key": key,
                "dataset_id": dataset.0,
            }),
        ),
    };
    let event = CloudEvent::new(
        event_id,
        "gamja/gw-s3",
        event_type,
        timestamp_ms,
        subject,
        EventSeverity::Info,
        data,
    );
    event.validate()?;
    Ok(event)
}

fn should_emit_key(key: &str) -> bool {
    !key.is_empty()
        && !key.starts_with(BRANCH_ENVELOPE_PREFIX)
        && !key.chars().any(char::is_control)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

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
    fn feed(&mut self, bytes: &[u8]) -> Result<()> {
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
        } = *self;
        Box::pin(async move {
            let info = inner.publish(put, worker).await?;
            emitter.try_emit_put(dataset, &key, &info);
            Ok(info)
        })
    }
}

impl ObjectService for OutboxObjectService {
    fn shard(&self) -> Option<&dyn ShardService> {
        self.inner.shard()
    }

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        self.inner.open_read(dataset, key)
    }

    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.inner.cloning()
    }

    fn verified_frames(&self, object: &ObjectInfo) -> Option<&dyn VerifiedFrameSource> {
        self.inner.verified_frames(object)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        self.inner
            .publication()
            .map(|_| self as &dyn ObjectPublication)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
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
        let info = self
            .inner
            .put_object(dataset, key, input, condition, metadata)?;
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
    ) -> Result<ObjectInfo> {
        let info = self
            .inner
            .put_object_bytes(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, &info);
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
        let info = self
            .inner
            .put_verified_buffered(dataset, key, input, condition, metadata)?;
        self.emitter.try_emit_put(dataset, key, &info);
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, length, output)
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

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}

impl ObjectPublication for OutboxObjectService {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let Some(pub_svc) = self.inner.publication() else {
            return Err(model::Error::InvalidArgument(
                "publication service unavailable",
            ));
        };
        pub_svc.lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let Some(pub_svc) = self.inner.publication() else {
            return Err(model::Error::InvalidArgument(
                "publication service unavailable",
            ));
        };
        let info = pub_svc.put_object_once(request, input)?;
        self.emitter
            .try_emit_put(request.dataset_id, &request.key, &info);
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::{AutoRagEventKind, AutoRagObjectEvent};
    use std::time::Instant;

    struct BlockingSink {
        delay: Duration,
        seen: std::sync::Mutex<Vec<CloudEvent>>,
    }

    #[async_trait::async_trait]
    impl OutboxSink for BlockingSink {
        async fn emit(&self, event: &CloudEvent) -> Result<()> {
            tokio::time::sleep(self.delay).await;
            self.seen.lock().unwrap().push(event.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn try_emit_is_zero_ms_non_blocking_under_slow_sink_and_full_queue() -> Result<()> {
        let buckets = BTreeMap::from([("docs".to_owned(), DatasetId(42))]);
        let sink = Arc::new(BlockingSink {
            delay: Duration::from_millis(250),
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let emitter = S3OutboxEmitter::start(2, &buckets, None, sink.clone());
        let mut rx = emitter.subscribe();

        let info = ObjectInfo::from_file(
            DatasetId(42),
            "notes/readme.md".to_owned(),
            model::FileReference {
                export_id: [1; 16],
                inode: 1,
                generation: 1,
                change: 1,
            },
            12,
            None,
            object_meta::encode(&object_meta::ObjectMeta {
                checksums: BTreeMap::new(),
                content_encoding: None,
                content_type: "text/markdown".into(),
                etag: "etag-1".into(),
                metadata: BTreeMap::new(),
                modified: 1_700_000_000,
                version: object_meta::S3_METADATA_VERSION,
            })?,
            Some(1_700_000_000),
        )?;

        let started = Instant::now();
        for i in 0..20 {
            emitter.try_emit_put(DatasetId(42), &format!("notes/doc-{i}.md"), &info);
        }
        emitter.try_emit_delete(DatasetId(42), "notes/doc-0.md");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(20),
            "try_emit burst must never block on slow sink: elapsed={elapsed:?}"
        );

        let stats = emitter.stats();
        assert!(stats.enqueued_total >= 2);
        assert!(stats.dropped_full_total > 0);

        let first_evt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("broadcast event timeout")
            .expect("broadcast event");
        let decoded = AutoRagObjectEvent::from_cloud_event(&first_evt, None)?;
        assert_eq!(decoded.kind, AutoRagEventKind::Put);
        assert_eq!(decoded.bucket, "docs");
        assert_eq!(decoded.object_key, "notes/doc-0.md");
        assert_eq!(decoded.etag.as_deref(), Some("etag-1"));

        emitter.shutdown(Duration::from_secs(2)).await;
        Ok(())
    }
}
