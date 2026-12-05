#![forbid(unsafe_code)]
//! Async P2 Auto-RAG outbox consumer, persistent `\x82rag_dlq/` failure queue,
//! DLQ replay, and atomic `DeleteObject` cleanup.

use crate::{
    auto_rag::{
        indexer::{
            AutoRagIndexer, ChunkEmbedder, DEFAULT_EMBED_BATCH_SIZE, IndexObjectRequest,
            NoopEmbedder,
        },
        store::{
            ExtentTaggedUpdate, INLINE_THRESHOLD_BYTES, commit_extent_tagged_update, dlq_key,
            dlq_policy_prefix, encode_policy_inline, encode_stats_inline, encode_tagged_inline,
            ext_dlq_key, ext_dlq_policy_prefix, ext_idx_key, ext_idx_policy_prefix, idx_key,
            idx_policy_prefix, load_idx_snap, load_policy_snap, load_stats_snap, policy_key,
            read_tagged_dlq_snap, stats_key,
        },
    },
    engine::{TableEngine, store_io::scan_snapshot_prefix},
};
use contracts::{
    auto_rag::{
        AUTO_RAG_DLQ_PREFIX, AUTO_RAG_POLICY_PREFIX, AutoRagDlqEntry, AutoRagEventKind,
        AutoRagObjectEvent, AutoRagPolicy, AutoRagStats, AutoRagStatusReply, DocChunkIndexRecord,
        codec::{AutoRagDlqRecord, decode_policy, encode_chunk_index, encode_dlq_record},
    },
    events::CloudEvent,
};
use model::{CachePadded, Error, Result, cdc::FastCdcParams, io, time::now_ms};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use volume::KvOp;

static DLQ_SEQ: AtomicU64 = AtomicU64::new(1);
const WORKER_RMW_LOCK_SHARDS: usize = 64;
static WORKER_RMW_LOCKS: [CachePadded<Mutex<()>>; WORKER_RMW_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; WORKER_RMW_LOCK_SHARDS];

fn policy_rmw_shard(policy_id: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in policy_id.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (WORKER_RMW_LOCK_SHARDS - 1)
}

/// Outcome of processing a single object event against one matching [`AutoRagPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoRagProcessOutcome {
    pub policy_id: String,
    pub succeeded: bool,
    pub indexed_chunks: u64,
    pub skipped_unchanged_chunks: u64,
    pub deleted_chunks: u64,
    pub dlq_entry_id: Option<String>,
    pub error: Option<String>,
}

/// Summary returned by [`AutoRagWorker::replay_dlq`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayDlqReport {
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
}

/// Pure async/offline P2 consumer driving Auto-RAG indexing, atomic deletes, and DLQ replay.
#[derive(Clone)]
pub struct AutoRagWorker {
    engine: TableEngine,
    embedder: Arc<dyn ChunkEmbedder>,
    fastcdc: FastCdcParams,
    embed_batch_size: usize,
    tx_timeout: Duration,
    worker_lock: Arc<parking_lot::Mutex<()>>,
}

impl AutoRagWorker {
    /// Create a worker wired with a custom [`ChunkEmbedder`] (Mode 1 or Mode 2).
    pub fn new(engine: TableEngine, embedder: Arc<dyn ChunkEmbedder>) -> Self {
        Self {
            engine,
            embedder,
            fastcdc: FastCdcParams::default(),
            embed_batch_size: DEFAULT_EMBED_BATCH_SIZE,
            tx_timeout: Duration::from_secs(10),
            worker_lock: Arc::new(parking_lot::Mutex::new(())),
        }
    }

    /// Create a Mode 1 zero-egress worker backed by [`NoopEmbedder`].
    pub fn zero_egress(engine: TableEngine) -> Self {
        Self::new(engine, Arc::new(NoopEmbedder))
    }

    /// Override FastCDC source chunk boundaries (useful for tests and tuned corpora).
    pub fn with_fastcdc_params(mut self, params: FastCdcParams) -> Self {
        self.fastcdc = params;
        self
    }

    /// Override bounded dense embedding batch size.
    pub fn with_embed_batch_size(mut self, batch_size: usize) -> Self {
        self.embed_batch_size = batch_size.max(1);
        self
    }

    /// Persist or update a validated [`AutoRagPolicy`] under `\x82rag_policy/`.
    pub fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<()> {
        policy.validate()?;
        let _guard = self.worker_lock.lock();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&policy.policy_id)].lock();
        let pkey = policy_key(&policy.policy_id);
        let skey = stats_key(&policy.policy_id);
        let encoded_policy = encode_policy_inline(policy)?;
        let encoded_stats = encode_stats_inline(&AutoRagStats {
            policy_id: policy.policy_id.clone(),
            ..AutoRagStats::default()
        })?;
        let store = self.engine.store();
        let overlay_guard = store.begin_overlay_write_wait(self.tx_timeout)?;
        let snap = store.snapshot()?;
        let need_stats = snap.get_with(&skey, |_| Ok(()))?.is_none();
        drop(snap);
        let mut kv_ops = Vec::with_capacity(2);
        kv_ops.push(KvOp::Put(pkey.as_slice(), encoded_policy.as_slice()));
        if need_stats {
            kv_ops.push(KvOp::Put(skey.as_slice(), encoded_stats.as_slice()));
        }
        overlay_guard.commit_kv_ops(&kv_ops, self.tx_timeout)
    }

    /// Load a single policy by `policy_id`.
    pub fn get_policy(&self, policy_id: &str) -> Result<Option<AutoRagPolicy>> {
        let snap = self.engine.store().snapshot()?;
        load_policy_snap(&snap, policy_id)
    }

    /// List all persisted Auto-RAG policies.
    pub fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        let snap = self.engine.store().snapshot()?;
        let mut out = Vec::new();
        scan_snapshot_prefix(&snap, AUTO_RAG_POLICY_PREFIX, None, true, |_k, v| {
            out.push(decode_policy(v)?);
            Ok(true)
        })?;
        Ok(out)
    }

    /// Delete a policy and its `\x82rag_stats/`, `\x82rag_idx/`, and `\x82rag_dlq/` metadata.
    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        let _guard = self.worker_lock.lock();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(policy_id)].lock();
        let store = self.engine.store();
        let overlay_guard = store.begin_overlay_write_wait(self.tx_timeout)?;
        let snap = store.snapshot()?;
        let mut keys_to_del = vec![policy_key(policy_id), stats_key(policy_id)];
        for prefix in [
            idx_policy_prefix(policy_id),
            dlq_policy_prefix(policy_id),
            ext_idx_policy_prefix(policy_id),
            ext_dlq_policy_prefix(policy_id),
        ] {
            scan_snapshot_prefix(&snap, &prefix, None, true, |k, _v| {
                keys_to_del.push(k.to_vec());
                Ok(true)
            })?;
        }
        drop(snap);
        let kv_ops: Vec<KvOp<'_>> = keys_to_del
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        overlay_guard.commit_kv_ops(&kv_ops, self.tx_timeout)
    }

    /// Return current [`AutoRagStats`] for `policy_id`.
    pub fn stats(&self, policy_id: &str) -> Result<AutoRagStats> {
        let snap = self.engine.store().snapshot()?;
        load_stats_snap(&snap, policy_id)
    }

    /// List pending [`AutoRagDlqEntry`] items under `\x82rag_dlq/`.
    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        let snap = self.engine.store().snapshot()?;
        let prefix = match policy_id {
            Some(pid) => dlq_policy_prefix(pid),
            None => AUTO_RAG_DLQ_PREFIX.to_vec(),
        };
        let mut entries = Vec::new();
        scan_snapshot_prefix(&snap, &prefix, None, true, |_k, v| {
            let rec = read_tagged_dlq_snap(&snap, v)?;
            entries.push(rec.entry);
            Ok(true)
        })?;
        Ok(entries)
    }

    /// Fetch masked policy, cumulative stats, and pending DLQ entries for `policy_id`.
    pub fn status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        let policy = self.get_policy(policy_id)?.ok_or(Error::NotFound)?;
        let stats = self.stats(policy_id)?;
        let dlq_entries = self.list_dlq(Some(policy_id))?;
        Ok(AutoRagStatusReply {
            policy: policy.masked(),
            stats,
            dlq_entries,
        })
    }

    /// Look up the persisted [`DocChunkIndexRecord`] for `(policy_id, bucket, object_key)`.
    pub fn get_index_record(
        &self,
        policy_id: &str,
        bucket: &str,
        object_key: &str,
    ) -> Result<Option<DocChunkIndexRecord>> {
        let snap = self.engine.store().snapshot()?;
        load_idx_snap(&snap, policy_id, bucket, object_key)
    }

    /// Process a canonical [`CloudEvent`] asynchronously under `io::Class::Background` (`P2`).
    pub fn process_cloud_event(
        &self,
        event: &CloudEvent,
        payload: Option<&[u8]>,
    ) -> Result<Vec<AutoRagProcessOutcome>> {
        let obj_evt = AutoRagObjectEvent::from_cloud_event(event, payload.map(<[u8]>::to_vec))?;
        self.process_event(&obj_evt)
    }

    /// Process an [`AutoRagObjectEvent`] asynchronously under `io::Class::Background` (`P2`).
    pub fn process_event(&self, event: &AutoRagObjectEvent) -> Result<Vec<AutoRagProcessOutcome>> {
        event.validate()?;
        io::with_class(io::Class::Background, || {
            let _guard = self.worker_lock.lock();
            let policies = self.list_policies()?;
            let mut outcomes = Vec::new();
            for policy in policies {
                if policy.matches_object(&event.bucket, &event.object_key) {
                    outcomes.push(self.apply_event_to_policy(&policy, event)?);
                }
            }
            Ok(outcomes)
        })
    }

    /// Replay pending `\x82rag_dlq/` entries (bounded by `limit`) and clear recovered items.
    pub fn replay_dlq(&self, policy_id: Option<&str>, limit: usize) -> Result<ReplayDlqReport> {
        self.replay_dlq_filtered(policy_id, None, limit)
    }

    /// Replay pending `\x82rag_dlq/` entries for `policy_id` optionally restricted to `entry_id`.
    pub fn replay_dlq_filtered(
        &self,
        policy_id: Option<&str>,
        entry_id: Option<&str>,
        limit: usize,
    ) -> Result<ReplayDlqReport> {
        if limit == 0 {
            return Err(Error::InvalidArgument(
                "replay_dlq limit must be >= 1".into(),
            ));
        }
        io::with_class(io::Class::Background, || {
            let _guard = self.worker_lock.lock();
            let snap = self.engine.store().snapshot()?;
            let prefix = match policy_id {
                Some(pid) => dlq_policy_prefix(pid),
                None => AUTO_RAG_DLQ_PREFIX.to_vec(),
            };
            let mut pending: Vec<(Vec<u8>, AutoRagDlqRecord)> = Vec::new();
            scan_snapshot_prefix(&snap, &prefix, None, true, |k, v| {
                if pending.len() >= limit {
                    return Ok(false);
                }
                let rec = read_tagged_dlq_snap(&snap, v)?;
                if entry_id.is_none_or(|wanted| rec.entry.entry_id == wanted) {
                    pending.push((k.to_vec(), rec));
                }
                Ok(true)
            })?;
            drop(snap);

            if entry_id.is_some() && pending.is_empty() {
                return Err(Error::NotFound);
            }

            let mut report = ReplayDlqReport::default();
            for (dlq_key, mut rec) in pending {
                report.attempted += 1;
                let Some(policy) = self.get_policy(&rec.entry.policy_id)? else {
                    report.still_failing += 1;
                    continue;
                };
                match self.execute_policy_event(&policy, &rec.event) {
                    Ok(success) => {
                        report.recovered += 1;
                        self.commit_success_and_clear_dlq(
                            &policy,
                            &rec.event,
                            &success,
                            Some((&dlq_key, &rec.entry.entry_id)),
                        )?;
                    }
                    Err(err) => {
                        report.still_failing += 1;
                        rec.entry.retry_count = rec.entry.retry_count.saturating_add(1);
                        rec.entry.error = err.to_string();
                        rec.entry.failed_at_ms = now_ms();
                        let ext_key = ext_dlq_key(&rec.entry.policy_id, &rec.entry.entry_id);
                        let raw_rec = encode_dlq_record(&rec)?;
                        self.commit_dlq_failure(
                            &rec.entry.policy_id,
                            &dlq_key,
                            &ext_key,
                            &raw_rec,
                            &rec.entry.error,
                            false,
                        )?;
                    }
                }
            }
            Ok(report)
        })
    }

    fn apply_event_to_policy(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
    ) -> Result<AutoRagProcessOutcome> {
        match self.execute_policy_event(policy, event) {
            Ok(success) => {
                self.commit_success_and_clear_dlq(policy, event, &success, None)?;
                Ok(AutoRagProcessOutcome {
                    policy_id: policy.policy_id.clone(),
                    succeeded: true,
                    indexed_chunks: success.indexed_chunks,
                    skipped_unchanged_chunks: success.skipped_unchanged_chunks,
                    deleted_chunks: success.deleted_chunks,
                    dlq_entry_id: None,
                    error: None,
                })
            }
            Err(err) => {
                let err_str = err.to_string();
                let entry_id = next_dlq_entry_id(event.timestamp_ms);
                let dlq_rec = AutoRagDlqRecord {
                    entry: AutoRagDlqEntry {
                        entry_id: entry_id.clone(),
                        policy_id: policy.policy_id.clone(),
                        event_type: event.kind.as_str().to_owned(),
                        bucket: event.bucket.clone(),
                        object_key: event.object_key.clone(),
                        error: err_str.clone(),
                        retry_count: 0,
                        failed_at_ms: now_ms(),
                    },
                    event: event.clone(),
                };
                let d_key = dlq_key(&policy.policy_id, &entry_id);
                let ext_key = ext_dlq_key(&policy.policy_id, &entry_id);
                let encoded = encode_dlq_record(&dlq_rec)?;
                self.commit_dlq_failure(
                    &policy.policy_id,
                    &d_key,
                    &ext_key,
                    &encoded,
                    &err_str,
                    true,
                )?;
                Ok(AutoRagProcessOutcome {
                    policy_id: policy.policy_id.clone(),
                    succeeded: false,
                    indexed_chunks: 0,
                    skipped_unchanged_chunks: 0,
                    deleted_chunks: 0,
                    dlq_entry_id: Some(entry_id),
                    error: Some(err_str),
                })
            }
        }
    }

    fn execute_policy_event(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
    ) -> Result<ExecutedOutcome> {
        let prev = self.get_index_record(&policy.policy_id, &event.bucket, &event.object_key)?;
        let indexer = AutoRagIndexer::new(&self.engine, self.embedder.as_ref(), self.fastcdc)
            .with_embed_batch_size(self.embed_batch_size);
        match event.kind {
            AutoRagEventKind::Put => {
                if event.payload.is_none() && event.source_chunks.is_none() {
                    return Err(Error::InvalidArgument(
                        "Auto-RAG Put event requires payload or source_chunks".into(),
                    ));
                }
                let res = indexer.index_object(IndexObjectRequest {
                    policy,
                    bucket: &event.bucket,
                    object_key: &event.object_key,
                    etag: event.etag.as_deref(),
                    content_type: event.content_type.as_deref(),
                    payload: event.payload.as_deref().unwrap_or(&[]),
                    exact_source_chunks: event.source_chunks.as_deref(),
                    prev_record: prev.as_ref(),
                    now_ms: event.timestamp_ms.max(now_ms()),
                })?;
                Ok(ExecutedOutcome {
                    new_record: Some(res.record),
                    indexed_chunks: res.indexed_chunks,
                    skipped_unchanged_chunks: res.skipped_unchanged_chunks,
                    deleted_chunks: 0,
                })
            }
            AutoRagEventKind::Delete => {
                let deleted_chunks = indexer.delete_object_chunks(
                    policy,
                    &event.bucket,
                    &event.object_key,
                    prev.as_ref(),
                )?;
                Ok(ExecutedOutcome {
                    new_record: None,
                    indexed_chunks: 0,
                    skipped_unchanged_chunks: 0,
                    deleted_chunks,
                })
            }
        }
    }

    fn commit_dlq_failure(
        &self,
        policy_id: &str,
        key: &[u8],
        ext_key: &[u8],
        payload: &[u8],
        err_msg: &str,
        increment_counts: bool,
    ) -> Result<()> {
        let skey = stats_key(policy_id);
        let store = self.engine.store();
        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(policy_id)].lock();
        let overlay_guard = store.begin_overlay_write_wait(self.tx_timeout)?;
        let snap = store.snapshot()?;
        let mut stats = load_stats_snap(&snap, policy_id)?;
        if increment_counts {
            stats.failed_events = stats.failed_events.saturating_add(1);
            stats.dlq_count = stats.dlq_count.saturating_add(1);
        }
        stats.last_error = Some(err_msg.to_owned());
        let encoded_stats = encode_stats_inline(&stats)?;
        drop(snap);

        if payload.len() >= INLINE_THRESHOLD_BYTES {
            drop(overlay_guard);
            return commit_extent_tagged_update(
                store,
                self.tx_timeout,
                ExtentTaggedUpdate {
                    key,
                    ext_key,
                    payload,
                    extra_deletes: &[],
                    stats_key: &skey,
                    encoded_stats: &encoded_stats,
                },
            );
        }
        let tagged = encode_tagged_inline(payload);
        let kv_ops = [
            KvOp::Put(key, tagged.as_slice()),
            KvOp::Delete(ext_key),
            KvOp::Put(skey.as_slice(), encoded_stats.as_slice()),
        ];
        overlay_guard.commit_kv_ops(&kv_ops, self.tx_timeout)
    }

    fn commit_success_and_clear_dlq(
        &self,
        policy: &AutoRagPolicy,
        event: &AutoRagObjectEvent,
        outcome: &ExecutedOutcome,
        clear_dlq: Option<(&[u8], &str)>,
    ) -> Result<()> {
        let idx_k = idx_key(&policy.policy_id, &event.bucket, &event.object_key);
        let ext_idx_k = ext_idx_key(&policy.policy_id, &event.bucket, &event.object_key);
        let encoded_rec = outcome
            .new_record
            .as_ref()
            .map(encode_chunk_index)
            .transpose()?;
        let sync_ms = event.timestamp_ms.max(now_ms());
        let skey = stats_key(&policy.policy_id);
        let store = self.engine.store();

        let _rmw_guard = WORKER_RMW_LOCKS[policy_rmw_shard(&policy.policy_id)].lock();
        let overlay_guard = store.begin_overlay_write_wait(self.tx_timeout)?;
        let snap = store.snapshot()?;
        let mut stats = load_stats_snap(&snap, &policy.policy_id)?;
        match event.kind {
            AutoRagEventKind::Put => {
                stats.indexed_objects = stats.indexed_objects.saturating_add(1);
                stats.indexed_chunks = stats.indexed_chunks.saturating_add(outcome.indexed_chunks);
                stats.skipped_unchanged_chunks = stats
                    .skipped_unchanged_chunks
                    .saturating_add(outcome.skipped_unchanged_chunks);
            }
            AutoRagEventKind::Delete => {
                stats.deleted_objects = stats.deleted_objects.saturating_add(1);
            }
        }
        stats.last_sync_ms = sync_ms;
        let ext_dlq_k = clear_dlq.map(|(_, entry_id)| ext_dlq_key(&policy.policy_id, entry_id));
        if clear_dlq.is_some() {
            stats.dlq_count = stats.dlq_count.saturating_sub(1);
            if stats.dlq_count == 0 {
                stats.last_error = None;
            }
        }
        let encoded_stats = encode_stats_inline(&stats)?;
        drop(snap);

        if let Some(bytes) = encoded_rec.as_deref()
            && bytes.len() >= INLINE_THRESHOLD_BYTES
        {
            drop(overlay_guard);
            let mut extra_deletes = Vec::new();
            if let (Some((dlq_k, _)), Some(ext_dlq)) = (clear_dlq, ext_dlq_k.as_deref()) {
                extra_deletes.push(dlq_k);
                extra_deletes.push(ext_dlq);
            }
            return commit_extent_tagged_update(
                store,
                self.tx_timeout,
                ExtentTaggedUpdate {
                    key: &idx_k,
                    ext_key: &ext_idx_k,
                    payload: bytes,
                    extra_deletes: &extra_deletes,
                    stats_key: &skey,
                    encoded_stats: &encoded_stats,
                },
            );
        }

        let tagged_rec = encoded_rec.as_deref().map(encode_tagged_inline);
        let mut kv_ops = Vec::with_capacity(5);
        match tagged_rec.as_deref() {
            Some(tagged) => {
                kv_ops.push(KvOp::Put(idx_k.as_slice(), tagged));
                kv_ops.push(KvOp::Delete(ext_idx_k.as_slice()));
            }
            None => {
                kv_ops.push(KvOp::Delete(idx_k.as_slice()));
                kv_ops.push(KvOp::Delete(ext_idx_k.as_slice()));
            }
        }
        if let (Some((dlq_k, _)), Some(ext_dlq)) = (clear_dlq, ext_dlq_k.as_deref()) {
            kv_ops.push(KvOp::Delete(dlq_k));
            kv_ops.push(KvOp::Delete(ext_dlq));
        }
        kv_ops.push(KvOp::Put(skey.as_slice(), encoded_stats.as_slice()));
        overlay_guard.commit_kv_ops(&kv_ops, self.tx_timeout)
    }
}

struct ExecutedOutcome {
    new_record: Option<DocChunkIndexRecord>,
    indexed_chunks: u64,
    skipped_unchanged_chunks: u64,
    deleted_chunks: u64,
}

fn next_dlq_entry_id(timestamp_ms: u64) -> String {
    let seq = DLQ_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("dlq-{timestamp_ms:013}-{seq:06}")
}
