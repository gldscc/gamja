use super::{DEFAULT_AUTO_RAG_BATCH_LIMIT, reader::AutoRagObjectReader};
use crate::table_runtime::embedder::HttpChunkEmbedder;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    auto_rag::{
        AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
        AutoRagStatusReply,
    },
    events::CloudEvent,
    table::{TableId, TableSchema},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result, cdc::FastCdcParams, io};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use table::{
    auto_rag::{
        AutoRagProcessOutcome, AutoRagTableTarget, AutoRagWorker, ChunkEmbedder,
        PolicyRevisionSuperseded, ReplayDlqReport, ensure_rag_table,
    },
    engine::TableEngine,
};

/// Maximum retries when a concurrent policy mutation supersedes an in-flight dispatch revision.
const MAX_POLICY_REVISION_RETRIES: usize = 3;

/// Revision-fenced [`ChunkEmbedder`] wrapper that serializes outbound embedding dispatch
/// with policy mutations via [`AutoRagRuntime::policy_gate`].
///
/// Holding the read guard across the epoch check and `inner.embed_batch` establishes a
/// strict happens-before boundary: a concurrent `upsert_policy` / `delete_policy` either
/// waits for an already-authorized in-flight call to complete or commits first so this
/// call observes the new epoch and aborts with [`PolicyRevisionSuperseded`] before egress.
struct PolicyFencedEmbedder {
    inner: Arc<dyn ChunkEmbedder>,
    policy_gate: Arc<RwLock<u64>>,
    expected_epoch: u64,
}

impl ChunkEmbedder for PolicyFencedEmbedder {
    fn embed_batch(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        let epoch_guard = self.policy_gate.read();
        if *epoch_guard != self.expected_epoch {
            return Err(PolicyRevisionSuperseded.into_error());
        }
        self.inner.embed_batch(texts)
    }
}

/// Snapshot of the agent-local P2 Auto-RAG queue and execution counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRagQueueStats {
    pub enqueued_total: u64,
    pub dropped_full_total: u64,
    pub processed_events_total: u64,
    pub failed_events_total: u64,
    pub queue_len: usize,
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
    table_target: ArcSwapOption<Arc<dyn AutoRagTableTarget>>,
    tokio_handle: ArcSwapOption<tokio::runtime::Handle>,
    process_lock: Mutex<()>,
    fastcdc: ArcSwap<FastCdcParams>,
    policy_gate: Arc<RwLock<u64>>,
    policy_epoch: AtomicU64,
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
            table_target: ArcSwapOption::empty(),
            tokio_handle: ArcSwapOption::empty(),
            process_lock: Mutex::new(()),
            fastcdc: ArcSwap::from_pointee(FastCdcParams::default()),
            policy_gate: Arc::new(RwLock::new(1)),
            policy_epoch: AtomicU64::new(1),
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

    /// Attach a cross-shard [`AutoRagTableTarget`] (e.g. `MicroStoreTableRouter`) so indexing
    /// routes chunk writes to `policy.target_table`'s owning shard regardless of policy placement.
    pub fn attach_table_target(&self, target: Arc<dyn AutoRagTableTarget>) {
        self.table_target.store(Some(Arc::new(target)));
    }

    /// Returns `true` when a custom [`AutoRagTableTarget`] is already attached.
    pub fn has_table_target(&self) -> bool {
        self.table_target.load().is_some()
    }

    /// Monotonic epoch bumped on every policy upsert or delete on this runtime.
    pub fn policy_epoch(&self) -> u64 {
        self.policy_epoch.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn policy_gate(&self) -> &Arc<RwLock<u64>> {
        &self.policy_gate
    }

    pub fn attach_tokio_handle(&self, handle: tokio::runtime::Handle) {
        self.tokio_handle.store(Some(Arc::new(handle)));
    }

    pub fn detach_runtime_handles(&self) {
        self.reader.store(None);
        self.table_target.store(None);
        self.tokio_handle.store(None);
    }

    pub fn set_fastcdc_params(&self, params: FastCdcParams) {
        self.fastcdc.store(Arc::new(params));
    }

    fn attach_target_to_worker(&self, worker: AutoRagWorker) -> AutoRagWorker {
        match self.table_target.load_full() {
            Some(target) => worker.with_table_target(Arc::clone(target.as_ref())),
            None => worker,
        }
    }

    fn zero_egress_worker(&self) -> AutoRagWorker {
        let cdc = **self.fastcdc.load();
        self.attach_target_to_worker(
            AutoRagWorker::zero_egress(self.engine.clone()).with_fastcdc_params(cdc),
        )
    }

    pub(super) fn worker_for_policy(
        &self,
        policy: &AutoRagPolicy,
        expected_epoch: u64,
    ) -> Result<AutoRagWorker> {
        let cdc = **self.fastcdc.load();
        let embedder: Arc<dyn ChunkEmbedder> = match &policy.dense_embed {
            Some(cfg) => {
                let handle = self
                    .tokio_handle
                    .load_full()
                    .map(|h| (*h).clone())
                    .or_else(|| tokio::runtime::Handle::try_current().ok())
                    .ok_or_else(|| {
                        Error::backend_message("auto-rag Tokio runtime handle not attached")
                    })?;
                let inner: Arc<dyn ChunkEmbedder> = Arc::new(HttpChunkEmbedder::new(cfg, handle)?);
                Arc::new(PolicyFencedEmbedder {
                    inner,
                    policy_gate: Arc::clone(&self.policy_gate),
                    expected_epoch,
                })
            }
            None => Arc::new(table::auto_rag::NoopEmbedder),
        };
        Ok(self.attach_target_to_worker(
            AutoRagWorker::new(self.engine.clone(), embedder).with_fastcdc_params(cdc),
        ))
    }

    fn worker_for_policy_event(
        &self,
        policy: &AutoRagPolicy,
        kind: AutoRagEventKind,
        expected_epoch: u64,
    ) -> Result<AutoRagWorker> {
        match kind {
            AutoRagEventKind::Put => self.worker_for_policy(policy, expected_epoch),
            AutoRagEventKind::Delete => Ok(self.zero_egress_worker()),
        }
    }

    /// Persist or update a validated [`AutoRagPolicy`], preserving `created_at_ms`
    /// and any previously stored dense embedding secret when omitted or masked.
    pub fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        let mut epoch_guard = self.policy_gate.write();
        let mut next = policy.clone();
        if let Some(prev) = self.get_policy(&next.policy_id)? {
            next.created_at_ms = prev.created_at_ms;
            next.preserve_secrets_from(&prev);
        }
        next.validate()?;
        if let Some(dense) = &next.dense_embed {
            dense.validate()?;
        }
        self.zero_egress_worker().upsert_policy(&next)?;
        *epoch_guard = epoch_guard.saturating_add(1);
        self.policy_epoch.store(*epoch_guard, Ordering::Release);
        Ok(())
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
        let mut epoch_guard = self.policy_gate.write();
        self.zero_egress_worker().delete_policy(policy_id)?;
        *epoch_guard = epoch_guard.saturating_add(1);
        self.policy_epoch.store(*epoch_guard, Ordering::Release);
        Ok(())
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
        match policy_id {
            Some(pid) => self.replay_dlq_entry(pid, None, limit),
            None => {
                if limit == 0 {
                    return Err(Error::InvalidArgument(
                        "replay_dlq limit must be >= 1".into(),
                    ));
                }
                let _guard = self.process_lock.lock();
                io::with_class(io::Class::Background, || {
                    self.replay_all_dlq_policies(limit)
                })
            }
        }
    }

    /// Replay pending DLQ entries for `policy_id`, optionally targeting a single `entry_id`.
    pub fn replay_dlq_entry(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<ReplayDlqReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument(
                "replay_dlq limit must be >= 1".into(),
            ));
        }
        let _guard = self.process_lock.lock();
        io::with_class(io::Class::Background, || {
            let expected_epoch = *self.policy_gate.read();
            let policy = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
            let worker = self.worker_for_policy(&policy, expected_epoch)?;
            worker.replay_dlq_filtered(Some(policy_id), entry_id, limit)
        })
    }

    fn replay_all_dlq_policies(&self, limit: usize) -> Result<ReplayDlqReport> {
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
            let expected_epoch = *self.policy_gate.read();
            let worker = match self.get_policy(&entry.policy_id)? {
                Some(policy) => self.worker_for_policy(&policy, expected_epoch)?,
                None => self.zero_egress_worker(),
            };
            let part = worker.replay_dlq(Some(&entry.policy_id), remaining)?;
            total.attempted = total.attempted.saturating_add(part.attempted);
            total.recovered = total.recovered.saturating_add(part.recovered);
            total.still_failing = total.still_failing.saturating_add(part.still_failing);
        }
        Ok(total)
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
        let enqueued = self.try_push_queue(item);
        if enqueued {
            self.enqueued_total.fetch_add(1, Ordering::Relaxed);
            self.wake_signal.wake();
        } else {
            self.dropped_full_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(enqueued)
    }

    fn try_push_queue(&self, item: QueuedAutoRagItem) -> bool {
        let mut guard = self.queue.lock();
        if guard.len() >= self.queue_capacity {
            return false;
        }
        guard.push_back(item);
        true
    }

    fn pop_batch(&self, max_items: usize) -> Vec<QueuedAutoRagItem> {
        let mut batch = Vec::new();
        let mut guard = self.queue.lock();
        for _ in 0..max_items {
            let Some(item) = guard.pop_front() else {
                break;
            };
            batch.push(item);
        }
        batch
    }

    /// Drain up to `limit` queued events under `io::Class::Background` (P2).
    pub fn step_once(&self, limit: usize) -> Result<usize> {
        let batch = self.pop_batch(limit.max(1));
        if batch.is_empty() {
            return Ok(0);
        }

        let _guard = self.process_lock.lock();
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
        let queue_len = self.queue.lock().len();
        AutoRagQueueStats {
            enqueued_total: self.enqueued_total.load(Ordering::Relaxed),
            dropped_full_total: self.dropped_full_total.load(Ordering::Relaxed),
            processed_events_total: self.processed_events_total.load(Ordering::Relaxed),
            failed_events_total: self.failed_events_total.load(Ordering::Relaxed),
            queue_len,
        }
    }

    fn resolve_event_payload(
        &self,
        meta_evt: &AutoRagObjectEvent,
        inline_payload: Option<Vec<u8>>,
        dataset_hint: Option<DatasetId>,
        matching: &[AutoRagPolicy],
    ) -> Option<Vec<u8>> {
        match (meta_evt.kind, inline_payload) {
            (AutoRagEventKind::Put, Some(bytes)) => Some(bytes),
            (AutoRagEventKind::Put, None) => {
                let max_bytes = matching
                    .iter()
                    .map(|p| p.max_object_bytes)
                    .max()
                    .unwrap_or(contracts::auto_rag::MAX_AUTO_RAG_OBJECT_BYTES);
                let reader = self.reader.load();
                reader.as_deref().and_then(|r| {
                    r.read_object(
                        &meta_evt.bucket,
                        &meta_evt.object_key,
                        dataset_hint,
                        max_bytes,
                    )
                    .ok()
                })
            }
            (AutoRagEventKind::Delete, _) => None,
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

            let resolved_payload =
                self.resolve_event_payload(&meta_evt, inline_payload, dataset_hint, &matching);
            let full_evt = AutoRagObjectEvent::from_cloud_event(event, resolved_payload)?;

            let mut outcomes = Vec::with_capacity(matching.len());
            for policy in &matching {
                if let Some(outcome) =
                    self.process_policy_event_locked(&policy.policy_id, &full_evt)?
                {
                    outcomes.push(outcome);
                }
            }
            Ok(outcomes)
        })
    }

    fn process_policy_event_locked(
        &self,
        policy_id: &str,
        full_evt: &AutoRagObjectEvent,
    ) -> Result<Option<AutoRagProcessOutcome>> {
        for _ in 0..MAX_POLICY_REVISION_RETRIES {
            let expected_epoch = *self.policy_gate.read();
            let Some(policy) = self.get_policy(policy_id)? else {
                return Ok(None);
            };
            if !policy.matches_object(&full_evt.bucket, &full_evt.object_key) {
                return Ok(None);
            }
            let worker = match self.worker_for_policy_event(&policy, full_evt.kind, expected_epoch)
            {
                Ok(worker) => worker,
                Err(err) => {
                    if self.policy_epoch.load(Ordering::Acquire) != expected_epoch {
                        continue;
                    }
                    return self
                        .zero_egress_worker()
                        .record_policy_failure(&policy, full_evt, &err)
                        .map(Some);
                }
            };
            match worker.process_event_for_policy(&policy, full_evt) {
                Ok(outcome) => return Ok(outcome),
                Err(err) if PolicyRevisionSuperseded::is_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        let Some(policy) = self.get_policy(policy_id)? else {
            return Ok(None);
        };
        if !policy.matches_object(&full_evt.bucket, &full_evt.object_key) {
            return Ok(None);
        }
        let err = Error::conflict("auto-rag policy changed concurrently during dispatch");
        self.zero_egress_worker()
            .record_policy_failure(&policy, full_evt, &err)
            .map(Some)
    }
}
