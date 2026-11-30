#![forbid(unsafe_code)]
//! Bounded P2 (`io::Class::Background`) Auto-RAG runtime, object reader, and
//! `__gamja_auto_rag` `StateStore` RPC dispatcher for `apps/agent`.

use super::embedder::HttpChunkEmbedder;
use crate::catalog::Catalog;
use arc_swap::ArcSwapOption;
use contracts::{
    ObjectService, StateMutation, StatePage, StateStore, StateValue,
    auto_rag::{
        AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
        AutoRagStatusReply,
    },
    containers::Directory,
    events::CloudEvent,
    state::RecordVisit,
    table::{TableId, TableSchema},
};
use model::{DatasetId, Error, Result, RwLockExt, io};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use table::{
    auto_rag::{
        AutoRagProcessOutcome, AutoRagWorker, ChunkEmbedder, FastCdcParams, ReplayDlqReport,
        ensure_rag_table,
    },
    engine::TableEngine,
};
use transport::ShutdownSignal;

/// State namespace exposing async Auto-RAG event ingestion & status RPCs over `:7000`.
pub const AUTO_RAG_STATE_NS: &str = "__gamja_auto_rag";

/// Default bounded capacity for the P2 Auto-RAG event queue.
pub const DEFAULT_AUTO_RAG_QUEUE_CAPACITY: usize = 1024;

/// Default maximum queued events processed per P2 worker tick.
pub const DEFAULT_AUTO_RAG_BATCH_LIMIT: usize = 32;

/// Snapshot of the agent-local P2 Auto-RAG queue and execution counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagQueueStats {
    pub enqueued_total: u64,
    pub dropped_full_total: u64,
    pub processed_events_total: u64,
    pub failed_events_total: u64,
    pub queue_len: usize,
}

/// Abstracts object payload reads for `Put` CloudEvents whose bytes are not inline.
pub trait AutoRagObjectReader: Send + Sync {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>>;
}

/// Reads S3 object bytes directly from `Catalog` + local `ObjectService` on `gamja-agent`.
pub struct CatalogAutoRagObjectReader {
    catalog: Arc<Catalog>,
    objects: Arc<dyn ObjectService>,
}

impl CatalogAutoRagObjectReader {
    pub fn new(catalog: Arc<Catalog>, objects: Arc<dyn ObjectService>) -> Self {
        Self { catalog, objects }
    }
}

impl AutoRagObjectReader for CatalogAutoRagObjectReader {
    fn read_object(
        &self,
        bucket: &str,
        object_key: &str,
        dataset_hint: Option<DatasetId>,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        let dataset = match self.catalog.bucket(bucket) {
            Ok(ds) => ds,
            Err(Error::NotFound) => match dataset_hint {
                Some(ds) => ds,
                None => return Err(Error::NotFound),
            },
            Err(err) => return Err(err),
        };
        let info = self.objects.head_object(dataset, object_key)?;
        if info.size > max_bytes {
            return Err(Error::InvalidArgument(
                "object payload exceeds policy max_object_bytes",
            ));
        }
        let len = usize::try_from(info.size)
            .map_err(|_| Error::InvalidArgument("object size exceeds usize"))?;
        let mut buf = Vec::with_capacity(len);
        if info.size > 0 {
            self.objects.get_range(&info, 0, info.size, &mut buf)?;
        }
        Ok(buf)
    }
}

#[derive(Clone)]
struct QueuedAutoRagItem {
    event: CloudEvent,
    payload: Option<Vec<u8>>,
    dataset_hint: Option<DatasetId>,
}

/// Agent-hosted P2 Auto-RAG coordinator wrapping `table::auto_rag::AutoRagWorker`.
pub struct AutoRagRuntime {
    engine: TableEngine,
    queue_capacity: usize,
    queue: Mutex<VecDeque<QueuedAutoRagItem>>,
    wake_signal: ShutdownSignal,
    reader: ArcSwapOption<Arc<dyn AutoRagObjectReader>>,
    process_lock: Mutex<()>,
    fastcdc: RwLock<FastCdcParams>,
    enqueued_total: AtomicU64,
    dropped_full_total: AtomicU64,
    processed_events_total: AtomicU64,
    failed_events_total: AtomicU64,
}

impl AutoRagRuntime {
    pub fn new(engine: TableEngine, queue_capacity: usize) -> Self {
        Self {
            engine,
            queue_capacity: queue_capacity.max(1),
            queue: Mutex::new(VecDeque::new()),
            wake_signal: ShutdownSignal::new(),
            reader: ArcSwapOption::empty(),
            process_lock: Mutex::new(()),
            fastcdc: RwLock::new(FastCdcParams::default()),
            enqueued_total: AtomicU64::new(0),
            dropped_full_total: AtomicU64::new(0),
            processed_events_total: AtomicU64::new(0),
            failed_events_total: AtomicU64::new(0),
        }
    }

    pub fn wake_signal(&self) -> ShutdownSignal {
        self.wake_signal.clone()
    }

    pub fn attach_object_reader(&self, reader: Arc<dyn AutoRagObjectReader>) {
        self.reader.store(Some(Arc::new(reader)));
    }

    pub fn set_fastcdc_params(&self, params: FastCdcParams) {
        if let Ok(mut guard) = self.fastcdc.write() {
            *guard = params;
        }
    }

    fn zero_egress_worker(&self) -> AutoRagWorker {
        let cdc = *self.fastcdc.read_or_recover();
        AutoRagWorker::zero_egress(self.engine.clone()).with_fastcdc_params(cdc)
    }

    fn worker_for_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagWorker> {
        let cdc = *self.fastcdc.read_or_recover();
        let embedder: Arc<dyn ChunkEmbedder> = match &policy.dense_embed {
            Some(cfg) => Arc::new(HttpChunkEmbedder::new(cfg)?),
            None => Arc::new(table::auto_rag::NoopEmbedder),
        };
        Ok(AutoRagWorker::new(self.engine.clone(), embedder).with_fastcdc_params(cdc))
    }

    /// Persist or update a validated [`AutoRagPolicy`].
    pub fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        policy.validate()?;
        if let Some(dense) = &policy.dense_embed {
            dense.validate()?;
        }
        self.zero_egress_worker().upsert_policy(policy)
    }

    /// Ensure `policy.target_table` exists in `TableEngine` with `table_id`.
    pub fn ensure_table(&self, table_id: TableId, policy: &AutoRagPolicy) -> Result<TableSchema> {
        let schema = ensure_rag_table(&self.engine, table_id, policy)?;
        Ok((*schema).clone())
    }

    pub fn get_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        self.zero_egress_worker().get_policy(policy_id)
    }

    pub fn list_policies_masked(&self) -> Result<Vec<AutoRagPolicy>> {
        let policies = self.zero_egress_worker().list_policies()?;
        Ok(policies.into_iter().map(|p| p.masked()).collect())
    }

    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        self.zero_egress_worker().delete_policy(policy_id)
    }

    pub fn stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        self.zero_egress_worker().stats(policy_id)
    }

    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        self.zero_egress_worker().list_dlq(policy_id)
    }

    pub fn status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.zero_egress_worker().status(policy_id)
    }

    /// Replay pending DLQ entries (using each policy's configured Mode 1 or Mode 2 embedder).
    pub fn replay_dlq(&self, policy_id: Option<&str>, limit: usize) -> Result<ReplayDlqReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument("replay_dlq limit must be >= 1"));
        }
        let _guard = self
            .process_lock
            .lock()
            .map_err(|_| Error::Conflict("auto-rag lock poisoned".into()))?;
        io::with_class(io::Class::Background, || {
            if let Some(pid) = policy_id {
                let policy = self.get_policy(pid)?.ok_or(Error::NotFound)?;
                let worker = self.worker_for_policy(&policy)?;
                return worker.replay_dlq(Some(pid), limit);
            }
            let entries = self.list_dlq(None)?;
            let mut seen = BTreeSet::new();
            let mut total = ReplayDlqReport::default();
            for entry in entries {
                if total.attempted >= limit {
                    break;
                }
                if !seen.insert(entry.policy_id.clone()) {
                    continue;
                }
                let remaining = limit.saturating_sub(total.attempted);
                if remaining == 0 {
                    break;
                }
                let worker = match self.get_policy(&entry.policy_id)? {
                    Some(policy) => self.worker_for_policy(&policy)?,
                    None => self.zero_egress_worker(),
                };
                let part = worker.replay_dlq(Some(&entry.policy_id), remaining)?;
                total.attempted = total.attempted.saturating_add(part.attempted);
                total.recovered = total.recovered.saturating_add(part.recovered);
                total.still_failing = total.still_failing.saturating_add(part.still_failing);
            }
            Ok(total)
        })
    }

    /// Non-blocking enqueue onto the bounded P2 Auto-RAG queue (`Ok(false)` when full).
    pub fn enqueue_cloud_event(&self, event: CloudEvent, payload: Option<Vec<u8>>) -> Result<bool> {
        event.validate()?;
        let _ = AutoRagEventKind::from_event_type(&event.event_type)?;
        let dataset_hint = event
            .data
            .get("dataset_id")
            .and_then(|v| v.as_u64())
            .filter(|&id| id != 0)
            .map(DatasetId);
        let item = QueuedAutoRagItem {
            event,
            payload,
            dataset_hint,
        };
        let enqueued = {
            let mut guard = self
                .queue
                .lock()
                .map_err(|_| Error::Conflict("auto-rag queue lock poisoned".into()))?;
            if guard.len() >= self.queue_capacity {
                false
            } else {
                guard.push_back(item);
                true
            }
        };
        if enqueued {
            self.enqueued_total.fetch_add(1, Ordering::Relaxed);
            self.wake_signal.wake();
        } else {
            self.dropped_full_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(enqueued)
    }

    /// Process a single `CloudEvent` synchronously under `io::Class::Background` (P2).
    pub fn process_cloud_event_now(
        &self,
        event: &CloudEvent,
        payload: Option<&[u8]>,
        dataset_hint: Option<DatasetId>,
    ) -> Result<Vec<AutoRagProcessOutcome>> {
        let _guard = self
            .process_lock
            .lock()
            .map_err(|_| Error::Conflict("auto-rag lock poisoned".into()))?;
        self.process_item_locked(event, payload.map(<[u8]>::to_vec), dataset_hint)
    }

    /// Drain up to `limit` queued events under `io::Class::Background` (P2).
    pub fn step_once(&self, limit: usize) -> Result<usize> {
        let max_items = limit.max(1);
        let mut batch = Vec::new();
        {
            let mut guard = self
                .queue
                .lock()
                .map_err(|_| Error::Conflict("auto-rag queue lock poisoned".into()))?;
            for _ in 0..max_items {
                let Some(item) = guard.pop_front() else {
                    break;
                };
                batch.push(item);
            }
        }
        if batch.is_empty() {
            return Ok(0);
        }

        let _guard = self
            .process_lock
            .lock()
            .map_err(|_| Error::Conflict("auto-rag lock poisoned".into()))?;
        let mut processed = 0usize;
        for item in batch {
            match self.process_item_locked(&item.event, item.payload, item.dataset_hint) {
                Ok(outcomes) => {
                    processed = processed.saturating_add(1);
                    self.processed_events_total.fetch_add(1, Ordering::Relaxed);
                    let failed = outcomes.iter().filter(|o| !o.succeeded).count() as u64;
                    if failed > 0 {
                        self.failed_events_total
                            .fetch_add(failed, Ordering::Relaxed);
                    }
                }
                Err(err) => {
                    self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }
        Ok(processed)
    }

    /// Drain all currently queued Auto-RAG events (useful for deterministic test verification).
    pub fn drain_pending(&self) -> Result<usize> {
        let mut total = 0usize;
        loop {
            let n = self.step_once(DEFAULT_AUTO_RAG_BATCH_LIMIT)?;
            total = total.saturating_add(n);
            if n == 0 {
                return Ok(total);
            }
        }
    }

    pub fn queue_stats(&self) -> AutoRagQueueStats {
        let queue_len = self.queue.lock().map(|g| g.len()).unwrap_or(0);
        AutoRagQueueStats {
            enqueued_total: self.enqueued_total.load(Ordering::Relaxed),
            dropped_full_total: self.dropped_full_total.load(Ordering::Relaxed),
            processed_events_total: self.processed_events_total.load(Ordering::Relaxed),
            failed_events_total: self.failed_events_total.load(Ordering::Relaxed),
            queue_len,
        }
    }

    fn process_item_locked(
        &self,
        event: &CloudEvent,
        inline_payload: Option<Vec<u8>>,
        dataset_hint: Option<DatasetId>,
    ) -> Result<Vec<AutoRagProcessOutcome>> {
        io::with_class(io::Class::Background, || {
            let meta_evt = AutoRagObjectEvent::from_cloud_event(event, None)?;
            let policies = self.zero_egress_worker().list_policies()?;
            let matching: Vec<AutoRagPolicy> = policies
                .into_iter()
                .filter(|p| p.matches_object(&meta_evt.bucket, &meta_evt.object_key))
                .collect();
            if matching.is_empty() {
                return Ok(Vec::new());
            }

            let resolved_payload = match (meta_evt.kind, inline_payload) {
                (AutoRagEventKind::Put, Some(bytes)) => Some(bytes),
                (AutoRagEventKind::Put, None) => {
                    let max_bytes = matching
                        .iter()
                        .map(|p| p.max_object_bytes)
                        .max()
                        .unwrap_or(contracts::auto_rag::MAX_AUTO_RAG_OBJECT_BYTES);
                    let reader = self.reader.load();
                    match reader.as_deref() {
                        Some(r) => r
                            .read_object(
                                &meta_evt.bucket,
                                &meta_evt.object_key,
                                dataset_hint,
                                max_bytes,
                            )
                            .ok(),
                        None => None,
                    }
                }
                (AutoRagEventKind::Delete, _) => None,
            };

            let full_evt = AutoRagObjectEvent::from_cloud_event(event, resolved_payload)?;
            // If all matching policies use the same embedder config (common case), run directly;
            // if a policy defines dense_embed, select that embedder.
            let dense_policy = matching.iter().find(|p| p.dense_embed.is_some());
            let worker = match dense_policy {
                Some(policy) => self.worker_for_policy(policy)?,
                None => self.zero_egress_worker(),
            };
            worker.process_event(&full_evt)
        })
    }
}

#[derive(Deserialize)]
struct EnsureTablePolicyReq {
    table_id: TableId,
    policy: AutoRagPolicy,
}

#[derive(Deserialize)]
struct ReplayDlqReq {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default = "default_replay_limit")]
    limit: usize,
}

const fn default_replay_limit() -> usize {
    64
}

#[derive(Serialize)]
struct ReplayDlqResp {
    attempted: usize,
    recovered: usize,
    still_failing: usize,
}

type ShieldEventHook = Arc<dyn Fn(CloudEvent) -> Result<()> + Send + Sync>;

/// [`StateStore`] adapter exposing `__gamja_auto_rag` over `:7000` for `gw-s3` outbox & ops.
pub struct AutoRagStateHandler {
    runtime: Arc<AutoRagRuntime>,
    shield_hook: Option<ShieldEventHook>,
}

impl AutoRagStateHandler {
    pub fn new(runtime: Arc<AutoRagRuntime>) -> Self {
        Self {
            runtime,
            shield_hook: None,
        }
    }

    pub fn with_shield_hook(mut self, hook: ShieldEventHook) -> Self {
        self.shield_hook = Some(hook);
        self
    }
}

impl StateStore for AutoRagStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        if key == "list_policies" {
            let policies = self.runtime.list_policies_masked()?;
            let raw = serde_json::to_vec(&policies).map_err(|e| Error::Backend(Box::new(e)))?;
            return Ok(Some(StateValue::from(raw)));
        }
        if let Some(pid) = key.strip_prefix("status/") {
            let st = self.runtime.status(pid)?;
            let raw = serde_json::to_vec(&st).map_err(|e| Error::Backend(Box::new(e)))?;
            return Ok(Some(StateValue::from(raw)));
        }
        if key == "list_dlq" {
            let dlq = self.runtime.list_dlq(None)?;
            let raw = serde_json::to_vec(&dlq).map_err(|e| Error::Backend(Box::new(e)))?;
            return Ok(Some(StateValue::from(raw)));
        }
        if let Some(pid) = key.strip_prefix("list_dlq/") {
            let dlq = self.runtime.list_dlq(Some(pid))?;
            let raw = serde_json::to_vec(&dlq).map_err(|e| Error::Backend(Box::new(e)))?;
            return Ok(Some(StateValue::from(raw)));
        }
        if key == "queue_stats" {
            let stats = self.runtime.queue_stats();
            let raw = serde_json::to_vec(&stats).map_err(|e| Error::Backend(Box::new(e)))?;
            return Ok(Some(StateValue::from(raw)));
        }
        Ok(None)
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if key.starts_with("event/") {
            let event = CloudEvent::from_json_bytes(bytes)?;
            if event.event_type == contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE {
                if let Some(hook) = &self.shield_hook {
                    hook(event)?;
                }
                return Ok(());
            }
            let _ = self.runtime.enqueue_cloud_event(event, None)?;
            return Ok(());
        }
        if key == "upsert_policy" {
            let policy: AutoRagPolicy = serde_json::from_slice(bytes)
                .map_err(|_| Error::InvalidArgument("invalid AutoRagPolicy JSON"))?;
            return self.runtime.upsert_policy(&policy);
        }
        if key == "upsert_policy_with_table" {
            let req: EnsureTablePolicyReq = serde_json::from_slice(bytes)
                .map_err(|_| Error::InvalidArgument("invalid EnsureTablePolicyReq JSON"))?;
            self.runtime.ensure_table(req.table_id, &req.policy)?;
            return self.runtime.upsert_policy(&req.policy);
        }
        if key == "replay_dlq" {
            let req: ReplayDlqReq = serde_json::from_slice(bytes)
                .map_err(|_| Error::InvalidArgument("invalid ReplayDlqReq JSON"))?;
            let _ = self
                .runtime
                .replay_dlq(req.policy_id.as_deref(), req.limit)?;
            return Ok(());
        }
        if key == "drain_now" {
            let _ = self.runtime.drain_pending()?;
            return Ok(());
        }
        Err(Error::InvalidArgument("unsupported __gamja_auto_rag key"))
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(pid) = key.strip_prefix("policy/") {
            return self.runtime.delete_policy(pid);
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_auto_rag remove key",
        ))
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        let policies = self.runtime.list_policies_masked()?;
        Ok(StatePage {
            keys: policies.into_iter().map(|p| p.policy_id).collect(),
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_auto_rag",
        ))
    }
}

/// Helper used in worker loop and tests.
pub(crate) fn auto_rag_worker_interval(configured: Duration) -> Duration {
    if configured.is_zero() {
        Duration::ZERO
    } else {
        configured.max(Duration::from_millis(5))
    }
}

#[allow(dead_code)]
fn _keep_replay_resp(_: ReplayDlqResp) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct StaticReader {
        tag: u8,
        calls: Arc<AtomicUsize>,
    }

    impl AutoRagObjectReader for StaticReader {
        fn read_object(
            &self,
            _bucket: &str,
            _object_key: &str,
            _dataset_hint: Option<DatasetId>,
            _max_bytes: u64,
        ) -> Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(vec![self.tag])
        }
    }

    #[test]
    fn object_reader_arcswap_runtime_swap_and_concurrent_loads() {
        let reader_slot: ArcSwapOption<Arc<dyn AutoRagObjectReader>> = ArcSwapOption::empty();
        let calls = Arc::new(AtomicUsize::new(0));
        assert!(reader_slot.load().is_none());

        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        if let Some(r) = reader_slot.load().as_deref()
                            && let Ok(bytes) = r.read_object("b", "k", None, 64)
                        {
                            assert_eq!(bytes.len(), 1);
                        }
                    }
                });
            }
            for tag in 0..16u8 {
                let r: Arc<dyn AutoRagObjectReader> = Arc::new(StaticReader {
                    tag,
                    calls: calls.clone(),
                });
                reader_slot.store(Some(Arc::new(r)));
            }
        });

        let final_bytes = reader_slot
            .load()
            .as_deref()
            .and_then(|r| r.read_object("b", "k", None, 64).ok());
        assert_eq!(final_bytes, Some(vec![15]));
        assert!(calls.load(Ordering::Relaxed) >= 1);
    }
}
