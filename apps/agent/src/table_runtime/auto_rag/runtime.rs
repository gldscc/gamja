use super::{
    DEFAULT_AUTO_RAG_BATCH_LIMIT, backfill::DEFAULT_BACKFILL_PAGE_LIMIT,
    catalog_port::AutoRagCatalogPort, reader::AutoRagObjectReader,
};
use crate::table_runtime::embedder::HttpChunkEmbedder;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagPolicyDlqPage,
        AutoRagStats, AutoRagStatusReply, DEFAULT_BACKFILL_CONCURRENCY,
        DEFAULT_GENERATION_DRAIN_MS, DEFAULT_RECONCILE_INTERVAL_MS, EmbedEndpointConfig,
        is_bucket_auto_index_policy_id,
    },
    events::CloudEvent,
    table::{TableId, TableSchema},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, Result, cdc::FastCdcParams, io};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

/// Optional embedder factory used by deterministic tests and local provider registries.
pub type AutoRagEmbedderFactory =
    Arc<dyn Fn(&AutoRagPolicy) -> Result<Arc<dyn ChunkEmbedder>> + Send + Sync>;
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

struct QueuedAutoRagItem {
    event: AutoRagObjectEvent,
    dataset_hint: Option<DatasetId>,
    pending: Option<PendingPolicies>,
}

#[derive(Default)]
struct PendingPolicies {
    ids: VecDeque<String>,
    max_object_bytes: u64,
}

pub(crate) enum UpsertPrecondition {
    Any,
    MustExist,
}

/// Agent-hosted P2 Auto-RAG coordinator wrapping `table::auto_rag::AutoRagWorker`.
pub struct AutoRagRuntime {
    engine: TableEngine,
    queue_capacity: usize,
    queue: Mutex<VecDeque<Arc<Mutex<QueuedAutoRagItem>>>>,
    pub(super) wake_signal: ShutdownSignal,
    pub(super) reader: ArcSwapOption<Arc<dyn AutoRagObjectReader>>,
    table_target: ArcSwapOption<Arc<dyn AutoRagTableTarget>>,
    catalog_port: ArcSwapOption<Arc<dyn AutoRagCatalogPort>>,
    embedder_factory: ArcSwapOption<AutoRagEmbedderFactory>,
    pub(super) enrolled: bool,
    pub(super) bucket_providers: Arc<BTreeMap<String, EmbedEndpointConfig>>,
    tokio_handle: ArcSwapOption<tokio::runtime::Handle>,
    pub(super) process_lock: Mutex<()>,
    fastcdc: ArcSwap<FastCdcParams>,
    pub(super) policy_gate: Arc<RwLock<u64>>,
    pub(super) policy_epoch: AtomicU64,
    backfill_concurrency: AtomicUsize,
    generation_drain_ms: AtomicU64,
    reconcile_interval_ms: AtomicU64,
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
            catalog_port: ArcSwapOption::empty(),
            embedder_factory: ArcSwapOption::empty(),
            enrolled: false,
            bucket_providers: Arc::default(),
            tokio_handle: ArcSwapOption::empty(),
            process_lock: Mutex::new(()),
            fastcdc: ArcSwap::from_pointee(FastCdcParams::default()),
            policy_gate: Arc::new(RwLock::new(1)),
            policy_epoch: AtomicU64::new(1),
            backfill_concurrency: AtomicUsize::new(DEFAULT_BACKFILL_CONCURRENCY),
            generation_drain_ms: AtomicU64::new(DEFAULT_GENERATION_DRAIN_MS),
            reconcile_interval_ms: AtomicU64::new(DEFAULT_RECONCILE_INTERVAL_MS),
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

    pub fn attach_catalog_port(&self, port: Arc<dyn AutoRagCatalogPort>) {
        self.catalog_port.store(Some(Arc::new(port)));
    }

    pub fn has_catalog_port(&self) -> bool {
        self.catalog_port.load().is_some()
    }

    pub(super) fn catalog_port(&self) -> Arc<dyn AutoRagCatalogPort> {
        match self.catalog_port.load_full() {
            Some(port) => Arc::clone(port.as_ref()),
            None => Arc::new(self.engine.clone()),
        }
    }

    pub(crate) fn with_enrollment(mut self, enrolled: bool) -> Self {
        self.enrolled = enrolled;
        self
    }

    pub(crate) fn with_bucket_providers(
        mut self,
        providers: Arc<BTreeMap<String, EmbedEndpointConfig>>,
    ) -> Self {
        self.bucket_providers = providers;
        self
    }

    pub fn attach_embedder_factory(&self, factory: AutoRagEmbedderFactory) {
        self.embedder_factory.store(Some(Arc::new(factory)));
    }

    pub fn set_backfill_concurrency(&self, concurrency: usize) {
        self.backfill_concurrency
            .store(concurrency.max(1), Ordering::Relaxed);
    }

    pub(super) fn backfill_concurrency(&self) -> usize {
        self.backfill_concurrency.load(Ordering::Relaxed)
    }

    pub fn set_generation_drain_ms(&self, drain_ms: u64) {
        self.generation_drain_ms.store(drain_ms, Ordering::Relaxed);
    }

    pub(super) fn generation_drain_ms(&self) -> u64 {
        self.generation_drain_ms.load(Ordering::Relaxed)
    }

    pub fn set_reconcile_interval_ms(&self, interval_ms: u64) {
        self.reconcile_interval_ms
            .store(interval_ms, Ordering::Relaxed);
    }

    pub(super) fn reconcile_interval_ms(&self) -> u64 {
        self.reconcile_interval_ms.load(Ordering::Relaxed)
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
        self.catalog_port.store(None);
        self.embedder_factory.store(None);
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

    pub(super) fn zero_egress_worker(&self) -> AutoRagWorker {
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
        let dense = if is_bucket_auto_index_policy_id(&policy.policy_id) {
            match (&policy.provider_id, &policy.dense_embed) {
                (None, None) => None,
                (Some(id), Some(previous)) => {
                    let config = self
                        .bucket_providers
                        .get(id)
                        .filter(|config| {
                            config.endpoint_url == previous.endpoint_url
                                && config.model == previous.model
                                && config.dimensions == previous.dimensions
                        })
                        .ok_or_else(|| {
                            Error::conflict("bucket embedding provider configuration has changed")
                        })?;
                    Some(config)
                }
                _ => {
                    return Err(Error::conflict(
                        "bucket embedding provider requires trusted configuration",
                    ));
                }
            }
        } else {
            policy.dense_embed.as_ref()
        };
        let cdc = **self.fastcdc.load();
        let embedder: Arc<dyn ChunkEmbedder> =
            if let Some(factory) = self.embedder_factory.load_full() {
                let inner = (factory.as_ref())(policy)?;
                Arc::new(PolicyFencedEmbedder {
                    inner,
                    policy_gate: Arc::clone(&self.policy_gate),
                    expected_epoch,
                })
            } else {
                match dense {
                    Some(cfg) => {
                        let handle = self
                            .tokio_handle
                            .load_full()
                            .map(|h| (*h).clone())
                            .or_else(|| tokio::runtime::Handle::try_current().ok())
                            .ok_or_else(|| {
                                Error::backend_message("auto-rag Tokio runtime handle not attached")
                            })?;
                        let inner: Arc<dyn ChunkEmbedder> =
                            Arc::new(HttpChunkEmbedder::new(cfg, handle)?);
                        Arc::new(PolicyFencedEmbedder {
                            inner,
                            policy_gate: Arc::clone(&self.policy_gate),
                            expected_epoch,
                        })
                    }
                    None => Arc::new(table::auto_rag::NoopEmbedder),
                }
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
    pub(crate) fn upsert_policy(
        &self,
        policy: &AutoRagPolicy,
        precondition: UpsertPrecondition,
    ) -> Result<()> {
        let mut epoch_guard = self.policy_gate.write();
        let prev = self.get_policy(&policy.policy_id)?;
        if matches!(precondition, UpsertPrecondition::MustExist) && prev.is_none() {
            return Err(Error::Conflict(
                "policy was deleted concurrently; retry".into(),
            ));
        }
        let mut next = policy.clone();
        if let Some(prev) = prev {
            next.created_at_ms = prev.created_at_ms;
            next.preserve_secrets_from(&prev);
        }
        if !is_bucket_auto_index_policy_id(&next.policy_id)
            && self
                .zero_egress_worker()
                .list_bucket_jobs()?
                .iter()
                .any(|job| job.target_table == next.target_table)
        {
            return Err(Error::conflict("table belongs to a bucket auto-index"));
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

    pub fn list_dlq(
        &self,
        policy_id: Option<&str>,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagDlqPage> {
        self.zero_egress_worker().list_dlq(policy_id, limit, after)
    }

    pub fn status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.zero_egress_worker().status(policy_id)
    }

    pub(super) fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: usize,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        self.zero_egress_worker()
            .list_policy_dlq(policy_id, limit, after)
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
        let selector = self.zero_egress_worker();
        let mut after_policy = None;
        let mut total = ReplayDlqReport::default();
        while total.attempted < limit {
            let Some(policy_id) = selector.next_dlq_policy(after_policy.as_deref())? else {
                break;
            };
            let expected_epoch = *self.policy_gate.read();
            let worker = match self.get_policy(&policy_id)? {
                Some(policy) => self.worker_for_policy(&policy, expected_epoch)?,
                None => self.zero_egress_worker(),
            };
            let part = worker.replay_dlq(Some(&policy_id), limit - total.attempted)?;
            total.attempted += part.attempted;
            total.recovered += part.recovered;
            total.still_failing += part.still_failing;
            after_policy = Some(policy_id);
        }
        Ok(total)
    }

    /// Non-blocking enqueue onto the bounded P2 Auto-RAG queue (`Ok(false)` when full).
    pub fn enqueue_cloud_event(&self, event: CloudEvent, payload: Option<Vec<u8>>) -> Result<bool> {
        let dataset_hint = event
            .data
            .get("dataset_id")
            .and_then(|v| v.as_u64())
            .filter(|&id| id != 0)
            .map(DatasetId);
        let mut event = AutoRagObjectEvent::from_cloud_event(&event, payload)?;
        if event.kind == AutoRagEventKind::Delete {
            event.payload = None;
        }
        let item = QueuedAutoRagItem {
            event,
            dataset_hint,
            pending: None,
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
        guard.push_back(Arc::new(Mutex::new(item)));
        true
    }

    /// Drain up to `limit` queued events under `io::Class::Background` (P2).
    pub fn step_once(&self, limit: usize) -> Result<usize> {
        let _guard = self.process_lock.lock();
        let count = self.queue.lock().len().min(limit.max(1));
        let mut processed = 0;
        while processed < count {
            // Keep the head in the queue until it completes, including in the capacity
            // check. Producers can append while the worker performs I/O.
            let Some(item) = self.queue.lock().front().cloned() else {
                break;
            };
            if let Err(err) = self.process_item_locked(&mut item.lock()) {
                self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
            self.queue.lock().pop_front();
            self.processed_events_total.fetch_add(1, Ordering::Relaxed);
            processed += 1;
        }
        let job_work = self.step_bucket_jobs_locked(DEFAULT_BACKFILL_PAGE_LIMIT)?;
        Ok(processed.saturating_add(job_work))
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

    fn process_item_locked(&self, item: &mut QueuedAutoRagItem) -> Result<()> {
        io::with_class(io::Class::Background, || {
            let event = &mut item.event;
            let pending = match &mut item.pending {
                Some(pending) => pending,
                slot @ None => {
                    let mut pending = PendingPolicies::default();
                    for policy in self.zero_egress_worker().list_policies()? {
                        if policy.matches_object(&event.bucket, &event.object_key) {
                            pending.max_object_bytes =
                                pending.max_object_bytes.max(policy.max_object_bytes);
                            pending.ids.push_back(policy.policy_id);
                        }
                    }
                    slot.insert(pending)
                }
            };
            if event.kind == AutoRagEventKind::Put
                && event.payload.is_none()
                && !pending.ids.is_empty()
                && let Some(reader) = self.reader.load().as_deref()
            {
                event.payload = reader
                    .read_object(
                        &event.bucket,
                        &event.object_key,
                        item.dataset_hint,
                        pending.max_object_bytes,
                    )
                    .ok();
            }

            while let Some(policy_id) = pending.ids.front() {
                if let Some(outcome) = self.process_policy_event_locked(policy_id, event)?
                    && !outcome.succeeded
                {
                    self.failed_events_total.fetch_add(1, Ordering::Relaxed);
                }
                // A retry only visits unfinished policies. Failed outcomes are durably in DLQ.
                pending.ids.pop_front();
            }
            Ok(())
        })
    }

    fn process_policy_event_locked(
        &self,
        policy_id: &str,
        full_evt: &AutoRagObjectEvent,
    ) -> Result<Option<AutoRagProcessOutcome>> {
        if self.enrolled && is_bucket_auto_index_policy_id(policy_id) {
            return Ok(None);
        }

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
            let dispatch = if is_bucket_auto_index_policy_id(policy_id) {
                let Some(mut job) = self
                    .zero_egress_worker()
                    .get_bucket_job(&policy.source_bucket)?
                else {
                    return Ok(None);
                };
                self.recover_bucket_binding(&policy, &mut job)?;
                let mut outcome = None;
                let same_provider =
                    job.active_provider_fingerprint == policy.provider_fingerprint();
                if same_provider || full_evt.kind == AutoRagEventKind::Delete {
                    outcome = Some(worker.process_event_for_generation(
                        &policy,
                        full_evt,
                        Some(job.active_table_id),
                        job.active_generation,
                        true,
                    )?);
                }
                if let Some(pending) = &job.pending_generation
                    && pending.provider_fingerprint == policy.provider_fingerprint()
                {
                    outcome = Some(worker.process_event_for_generation(
                        &policy,
                        full_evt,
                        Some(pending.table_id),
                        pending.generation,
                        true,
                    )?);
                }
                Ok(outcome)
            } else {
                worker.process_event_for_policy(&policy, full_evt)
            };
            match dispatch {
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
