#![forbid(unsafe_code)]
//! Non-blocking P2 S3 object outbox emitter (`0 ms` overhead on `PutObject` / `DeleteObject`).

use contracts::{
    auto_rag::rpc::AutoRagRpcReq,
    branch::BRANCH_ENVELOPE_PREFIX,
    containers::{Directory, Kind as ContainerKind},
    events::{CloudEvent, EventSeverity, MAX_EVENT_FIELD_BYTES, data_plane_events},
    object_meta,
};
use model::{
    DatasetId, ObjectInfo, Result, cache::ShardedCache, text::truncate_utf8_owned, time::now_ms,
};
use parking_lot::Mutex;
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{broadcast, mpsc, watch},
    task::JoinHandle,
};
use transport::{AutoRagClient, ControllerClient};

#[path = "outbox_service.rs"]
mod outbox_service;
pub use outbox_service::OutboxObjectService;

/// Canonical CloudEvent `type` emitted on `PutObject`, `CopyObject`, and `CompleteMultipartUpload`.
pub const EVENT_OBJECT_PUT: &str = data_plane_events::OBJECT_CREATED;

/// Canonical CloudEvent `type` emitted on `DeleteObject`.
pub const EVENT_OBJECT_DELETE: &str = data_plane_events::OBJECT_DELETED;

/// Default bounded capacity for the non-blocking S3 outbox channel.
pub const DEFAULT_OUTBOX_CAPACITY: usize = 1024;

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

/// `:7000` extension RPC sink pushing lightweight `CloudEvent` envelopes to `gamja-agent` `/v1/autorag/event`.
pub struct AutoRagRpcOutboxSink {
    client: AutoRagClient,
}

impl AutoRagRpcOutboxSink {
    pub fn new(client: AutoRagClient) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl OutboxSink for AutoRagRpcOutboxSink {
    async fn emit(&self, event: &CloudEvent) -> Result<()> {
        let client = self.client.clone();
        let req = AutoRagRpcReq::EnqueueEvent {
            event: event.clone(),
            dataset_hint_id: None,
        };
        tokio::task::spawn_blocking(move || client.call(&req).map(|_| ()))
            .await
            .map_err(|_| model::Error::ResourceExhausted("outbox sink task failed".into()))?
    }
}

/// Controller `/v1/ctrl/events/ingest` sink persisting data-plane `CloudEvent`s into
/// Controller `OUTBOX_EVENTS_TABLE` so tenant/admin webhooks and SSE subscribers receive them.
pub struct ControllerOutboxSink {
    client: ControllerClient,
}

impl ControllerOutboxSink {
    pub fn new(client: ControllerClient) -> Self {
        Self { client }
    }
}

#[async_trait::async_trait]
impl OutboxSink for ControllerOutboxSink {
    async fn emit(&self, event: &CloudEvent) -> Result<()> {
        let client = self.client.clone();
        let event = event.clone();
        tokio::task::spawn_blocking(move || client.ingest_outbox_event(&event).map(|_| ()))
            .await
            .map_err(|_| {
                model::Error::ResourceExhausted("controller outbox sink task failed".into())
            })?
    }
}

/// Fan-out sink delivering each data-plane `CloudEvent` to every registered downstream sink
/// (e.g. `gamja-agent` Auto-RAG AND `gamja-controller` webhook outbox).
pub struct CompositeOutboxSink {
    sinks: Vec<Arc<dyn OutboxSink>>,
}

impl CompositeOutboxSink {
    pub fn new(sinks: Vec<Arc<dyn OutboxSink>>) -> Self {
        Self { sinks }
    }
}

#[async_trait::async_trait]
impl OutboxSink for CompositeOutboxSink {
    async fn emit(&self, event: &CloudEvent) -> Result<()> {
        let mut first_err = None;
        for sink in &self.sinks {
            if let Err(err) = sink.emit(event).await
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        first_err.map_or(Ok(()), Err)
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
    bucket: Option<Arc<str>>,
    key: String,
    timestamp_ms: u64,
    seq: u64,
    op: OutboxOp,
}

/// Default bounded capacity for the cached `DatasetId -> bucket_name` lookup table.
const DEFAULT_BUCKET_CACHE_CAPACITY: usize = 4096;

async fn resolve_bucket_name(
    buckets: &ShardedCache<DatasetId, Arc<str>>,
    catalog: Option<&Arc<dyn Directory + Send + Sync>>,
    dataset: DatasetId,
) -> Option<Arc<str>> {
    if let Some(name) = buckets.get(&dataset) {
        return Some(name);
    }
    let catalog = catalog?.clone();
    let listed = tokio::task::spawn_blocking(move || catalog.containers(ContainerKind::Bucket))
        .await
        .ok()?
        .ok()?;
    let mut resolved = None;
    for entry in listed {
        let id = DatasetId(entry.dataset);
        let name = Arc::<str>::from(entry.name);
        if id == dataset {
            resolved = Some(Arc::clone(&name));
        }
        buckets.insert(id, name);
    }
    resolved.or_else(|| buckets.get(&dataset))
}

/// Bounded, non-blocking (`try_send`) S3 outbox emitter with background P2 drain task.
pub struct S3OutboxEmitter {
    tx: mpsc::Sender<QueuedOutboxItem>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    buckets: Arc<ShardedCache<DatasetId, Arc<str>>>,
    seq: AtomicU64,
    enqueued_total: Arc<AtomicU64>,
    delivered_total: Arc<AtomicU64>,
    dropped_full_total: Arc<AtomicU64>,
    delivery_errors_total: Arc<AtomicU64>,
    queue_len: Arc<AtomicUsize>,
    stop: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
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
        let buckets = Arc::new(ShardedCache::new(
            initial_buckets.len().max(DEFAULT_BUCKET_CACHE_CAPACITY),
        ));
        for (name, &ds) in initial_buckets {
            buckets.insert(ds, Arc::<str>::from(name.as_str()));
        }
        let (enqueued_total, delivered_total, dropped_full_total, delivery_errors_total, queue_len) = (
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let (stop, stop_rx) = watch::channel(false);
        let drain_ctx = DrainCtx {
            rx,
            stop_rx,
            buckets: Arc::clone(&buckets),
            catalog,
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
            task: Mutex::new(Some(handle)),
        })
    }

    /// Non-blocking `try_send` for `PutObject`, `CopyObject`, and `CompleteMultipartUpload`.
    /// Never blocks or stalls the caller even when the queue is full or sink is slow/offline.
    pub fn try_emit_put(&self, dataset: DatasetId, key: &str, info: &ObjectInfo) {
        if !should_emit_key(key) {
            return;
        }
        let item = QueuedOutboxItem {
            dataset,
            bucket: self.buckets.get(&dataset),
            key: key.to_owned(),
            timestamp_ms: now_ms(),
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
            bucket: self.buckets.get(&dataset),
            key: key.to_owned(),
            timestamp_ms: now_ms(),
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
        let handle = self.task.lock().take();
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
    buckets: Arc<ShardedCache<DatasetId, Arc<str>>>,
    catalog: Option<Arc<dyn Directory + Send + Sync>>,
    sink: Arc<dyn OutboxSink>,
    broadcast_tx: broadcast::Sender<CloudEvent>,
    delivered_total: Arc<AtomicU64>,
    delivery_errors_total: Arc<AtomicU64>,
    queue_len: Arc<AtomicUsize>,
}

async fn run_outbox_drain(mut ctx: DrainCtx) {
    let mut batch = Vec::with_capacity(64);
    loop {
        tokio::select! {
            biased;
            _ = ctx.stop_rx.changed() => {
                if *ctx.stop_rx.borrow() {
                    while let Ok(rem) = ctx.rx.try_recv() {
                        ctx.queue_len.fetch_sub(1, Ordering::Relaxed);
                        dispatch_one(&ctx, rem).await;
                    }
                    return;
                }
            }
            n = ctx.rx.recv_many(&mut batch, 64) => {
                if n == 0 {
                    return;
                }
                ctx.queue_len.fetch_sub(n, Ordering::Relaxed);
                for item in batch.drain(..) {
                    dispatch_one(&ctx, item).await;
                }
            }
        }
    }
}

async fn dispatch_one(ctx: &DrainCtx, item: QueuedOutboxItem) {
    let QueuedOutboxItem {
        dataset,
        bucket,
        key,
        timestamp_ms,
        seq,
        op,
    } = item;
    let bucket = match bucket {
        Some(b) => b,
        None => match resolve_bucket_name(&ctx.buckets, ctx.catalog.as_ref(), dataset).await {
            Some(b) => b,
            None => {
                ctx.delivery_errors_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
        },
    };
    let event = match build_cloud_event(&bucket, &key, dataset, timestamp_ms, seq, op) {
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
    let subject = truncate_utf8_owned(&format!("{bucket}/{key}"), MAX_EVENT_FIELD_BYTES);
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
    if key.is_empty() || key.starts_with(BRANCH_ENVELOPE_PREFIX) {
        return false;
    }
    if key.is_ascii() {
        return key.as_bytes().iter().all(|&b| b >= 0x20 && b != 0x7f);
    }
    !key.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::auto_rag::{AutoRagEventKind, AutoRagObjectEvent};
    use std::time::Instant;

    struct SlowSink(Duration);
    #[async_trait::async_trait]
    impl OutboxSink for SlowSink {
        async fn emit(&self, _: &CloudEvent) -> Result<()> {
            tokio::time::sleep(self.0).await;
            Ok(())
        }
    }

    #[tokio::test]
    async fn try_emit_is_zero_ms_non_blocking_under_slow_sink_and_full_queue() -> Result<()> {
        let buckets = BTreeMap::from([("docs".into(), DatasetId(42))]);
        let em = S3OutboxEmitter::start(
            2,
            &buckets,
            None,
            Arc::new(SlowSink(Duration::from_millis(250))),
        );
        let mut rx = em.subscribe();
        let meta = object_meta::encode(&object_meta::ObjectMeta {
            checksums: BTreeMap::new(),
            content_encoding: None,
            content_type: "text/markdown".into(),
            etag: "etag-1".into(),
            metadata: BTreeMap::new(),
            modified: 1_700_000_000,
            sse_kms: None,
            version: object_meta::S3_METADATA_VERSION,
        })?;
        let f = model::FileReference {
            export_id: [1; 16],
            inode: 1,
            generation: 1,
            change: 1,
        };
        let info = ObjectInfo::from_file(
            DatasetId(42),
            "notes/readme.md".into(),
            f,
            12,
            None,
            meta,
            Some(1_700_000_000),
        )?;

        let t0 = Instant::now();
        for i in 0..20 {
            em.try_emit_put(DatasetId(42), &format!("notes/doc-{i}.md"), &info);
        }
        em.try_emit_delete(DatasetId(42), "notes/doc-0.md");
        let st = em.stats();
        assert!(
            t0.elapsed() < Duration::from_millis(20)
                && st.enqueued_total >= 2
                && st.dropped_full_total > 0
        );
        let evt = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let d = AutoRagObjectEvent::from_cloud_event(&evt, None)?;
        assert!(
            d.kind == AutoRagEventKind::Put
                && d.bucket == "docs"
                && d.object_key == "notes/doc-0.md"
                && d.etag.as_deref() == Some("etag-1")
        );
        em.shutdown(Duration::from_secs(2)).await;
        Ok(())
    }
}
