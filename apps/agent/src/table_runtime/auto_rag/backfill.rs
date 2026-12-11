#![forbid(unsafe_code)]
//! Resumable key-ordered bucket backfill, generation `n -> n+1` reindex with atomic catalog swap,
//! bounded concurrency (default 4 per bucket), drain-gated retirement, and periodic 6h reconcile.

use super::{
    reader::{AutoRagListedObject, AutoRagObjectReader},
    runtime::AutoRagRuntime,
};
use contracts::{
    auto_rag::{
        AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, BucketAutoIndexJobRecord,
        RetiringGeneration,
    },
    table::{TableId, TableName},
};
use model::{Error, Result, exec::global_fanout_pool, io, time::now_ms};
use std::sync::Arc;
use table::auto_rag::{AutoRagWorker, PolicyRevisionSuperseded};

/// Default listing page size per backfill checkpoint step.
pub const DEFAULT_BACKFILL_PAGE_LIMIT: usize = 64;

impl AutoRagRuntime {
    /// Execute one bounded backfill / generation-reindex / retirement-drain / periodic-reconcile
    /// step across all persisted bucket auto-index jobs under `io::Class::Background`.
    pub fn step_bucket_jobs(&self, page_limit: usize) -> Result<usize> {
        let _guard = self.process_lock.lock();
        self.step_bucket_jobs_locked(page_limit)
    }

    pub(super) fn step_bucket_jobs_locked(&self, page_limit: usize) -> Result<usize> {
        io::with_class(io::Class::Background, || {
            let jobs = self.zero_egress_worker().list_bucket_jobs()?;
            let mut work_done = 0usize;
            for job in jobs {
                work_done = work_done.saturating_add(self.advance_single_job(job, page_limit)?);
            }
            Ok(work_done)
        })
    }

    /// Drive all pending backfills and generation swaps to completion (useful for deterministic tests).
    pub fn drain_bucket_jobs(&self, page_limit: usize) -> Result<usize> {
        let mut total = 0usize;
        loop {
            let n = self.step_bucket_jobs(page_limit)?;
            total = total.saturating_add(n);
            if n == 0 {
                return Ok(total);
            }
        }
    }

    fn advance_single_job(
        &self,
        mut job: BucketAutoIndexJobRecord,
        page_limit: usize,
    ) -> Result<usize> {
        let mut work = 0usize;
        let now = now_ms();

        // 1. Drain and drop retired generations once `now >= drain_until_ms`.
        if !job.retiring_generations.is_empty() {
            let catalog = self.catalog_port();
            let worker = self.zero_egress_worker();
            let mut retiring = std::mem::take(&mut job.retiring_generations).into_iter();
            let mut remaining = Vec::new();
            let mut changed = false;
            while let Some(ret) = retiring.next() {
                if now >= ret.drain_until_ms {
                    match catalog.delete_hidden_generation_table(ret.table_id) {
                        Ok(()) | Err(Error::NotFound) => {}
                        Err(err) => {
                            remaining.push(ret);
                            remaining.extend(retiring);
                            job.retiring_generations = remaining;
                            let _ = worker.put_bucket_job(&job);
                            return Err(err);
                        }
                    }
                    worker.delete_generation_manifests(&job.policy_id, ret.generation)?;
                    changed = true;
                    work = work.saturating_add(1);
                } else {
                    remaining.push(ret);
                }
            }
            job.retiring_generations = remaining;
            if changed {
                job.updated_at_ms = now;
                worker.put_bucket_job(&job)?;
            }
        }

        let expected_epoch = *self.policy_gate.read();
        let Some(policy) = self.get_policy(&job.policy_id)? else {
            return Ok(work);
        };
        if !policy.enabled {
            return Ok(work);
        }

        let Some(reader_arc) = self.reader.load_full() else {
            return Ok(work);
        };
        let reader = Arc::clone(reader_arc.as_ref());

        // 2. Prioritize pending generation `n+1` reindex (writing to hidden table while `n` serves queries).
        if let Some(mut pending) = job.pending_generation.clone() {
            let page_sz = page_limit.max(1);
            let (objects, next_cursor) = reader.list_objects(
                &job.bucket,
                "",
                pending.cursor_after_key.as_deref(),
                page_sz,
            )?;
            let worker = Arc::new(self.worker_for_policy(&policy, expected_epoch)?);
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                &objects,
                pending.table_id,
                pending.generation,
            )?;
            pending.indexed = pending.indexed.saturating_add(ok_count);
            pending.failed = pending.failed.saturating_add(fail_count);
            work = work.saturating_add((ok_count + fail_count) as usize);

            if let Some(next_key) = next_cursor.or_else(|| {
                (objects.len() >= page_sz).then(|| objects.last().map(|o| o.key.clone()))?
            }) {
                pending.cursor_after_key = Some(next_key);
                pending.pending = 1;
                job.pending_generation = Some(pending);
                job.updated_at_ms = now_ms();
                self.zero_egress_worker().put_bucket_job(&job)?;
                return Ok(work.max(1));
            }

            // Reindex complete: atomically CAS-swap active generation `n -> n+1` on `main`.
            let table_name = TableName::parse(&job.target_table)?;
            let old_id = job.active_table_id;
            let old_gen = job.active_generation;
            self.catalog_port()
                .swap_table_generation(&table_name, old_id, pending.table_id)?;
            let swap_ts = now_ms();
            let drain_ms = self.generation_drain_ms();
            job.retiring_generations.push(RetiringGeneration {
                generation: old_gen,
                table_id: old_id,
                swapped_at_ms: swap_ts,
                drain_until_ms: swap_ts.saturating_add(drain_ms),
            });
            job.active_generation = pending.generation;
            job.active_table_id = pending.table_id;
            job.active_provider_fingerprint = pending.provider_fingerprint;
            job.backfill_indexed = pending.indexed;
            job.backfill_failed = pending.failed;
            job.backfill_pending = 0;
            job.backfill_done = true;
            job.pending_generation = None;
            job.updated_at_ms = swap_ts;
            self.zero_egress_worker().put_bucket_job(&job)?;
            return Ok(work.max(1));
        }

        // 3. Initial resumable backfill into active generation `0`.
        if !job.backfill_done {
            let page_sz = page_limit.max(1);
            let (objects, next_cursor) = reader.list_objects(
                &job.bucket,
                "",
                job.backfill_cursor_after_key.as_deref(),
                page_sz,
            )?;
            let worker = Arc::new(self.worker_for_policy(&policy, expected_epoch)?);
            let (ok_count, fail_count) = self.index_backfill_page(
                &policy,
                &worker,
                &reader,
                &objects,
                job.active_table_id,
                job.active_generation,
            )?;
            job.backfill_indexed = job.backfill_indexed.saturating_add(ok_count);
            job.backfill_failed = job.backfill_failed.saturating_add(fail_count);
            work = work.saturating_add((ok_count + fail_count) as usize);

            if let Some(next_key) = next_cursor.or_else(|| {
                (objects.len() >= page_sz).then(|| objects.last().map(|o| o.key.clone()))?
            }) {
                job.backfill_cursor_after_key = Some(next_key);
                job.backfill_pending = 1;
            } else {
                job.backfill_cursor_after_key = objects
                    .last()
                    .map(|o| o.key.clone())
                    .or(job.backfill_cursor_after_key);
                job.backfill_pending = 0;
                job.backfill_done = true;
            }
            job.updated_at_ms = now_ms();
            self.zero_egress_worker().put_bucket_job(&job)?;
            return Ok(work.max(usize::from(!job.backfill_done || !objects.is_empty())));
        }

        // 4. Periodic 6h reconciliation once backfill is complete.
        let interval = self.reconcile_interval_ms();
        let baseline = job.last_reconciled_ms.unwrap_or(job.updated_at_ms);
        if interval > 0 && now.saturating_sub(baseline) >= interval {
            let report = self.reconcile_bucket_locked(&job.bucket)?;
            work = work.saturating_add(
                (report.enqueued_missing_or_stale + report.deleted_orphans) as usize,
            );
        }

        Ok(work)
    }

    fn index_backfill_page(
        &self,
        policy: &AutoRagPolicy,
        worker: &Arc<AutoRagWorker>,
        reader: &Arc<dyn AutoRagObjectReader>,
        objects: &[AutoRagListedObject],
        target_table_id: TableId,
        generation: u64,
    ) -> Result<(u64, u64)> {
        let matched: Vec<AutoRagListedObject> = objects
            .iter()
            .filter(|o| policy.matches_object(&policy.source_bucket, &o.key))
            .cloned()
            .collect();
        if matched.is_empty() {
            return Ok((0, 0));
        }

        let concurrency = self.backfill_concurrency().max(1);
        let mut ok_total = 0u64;
        let mut fail_total = 0u64;

        for chunk in matched.chunks(concurrency) {
            if chunk.len() == 1 || concurrency == 1 {
                for obj in chunk {
                    match index_one_backfill_object(
                        policy,
                        worker.as_ref(),
                        reader.as_ref(),
                        obj,
                        target_table_id,
                        generation,
                    )? {
                        true => ok_total = ok_total.saturating_add(1),
                        false => fail_total = fail_total.saturating_add(1),
                    }
                }
            } else {
                let policy_arc = Arc::new(policy.clone());
                let worker_arc = Arc::clone(worker);
                let reader_arc = Arc::clone(reader);
                let items: Vec<AutoRagListedObject> = chunk.to_vec();
                let results = global_fanout_pool().map(items, move |obj| {
                    index_one_backfill_object(
                        &policy_arc,
                        worker_arc.as_ref(),
                        reader_arc.as_ref(),
                        &obj,
                        target_table_id,
                        generation,
                    )
                })?;
                for res in results {
                    match res? {
                        true => ok_total = ok_total.saturating_add(1),
                        false => fail_total = fail_total.saturating_add(1),
                    }
                }
            }
        }
        Ok((ok_total, fail_total))
    }
}

fn index_one_backfill_object(
    policy: &AutoRagPolicy,
    worker: &AutoRagWorker,
    reader: &dyn AutoRagObjectReader,
    obj: &AutoRagListedObject,
    target_table_id: TableId,
    generation: u64,
) -> Result<bool> {
    // Restart idempotency: skip already-indexed objects with matching ETag (zero re-embed!).
    if let Some(prev) = worker.get_index_record_for_generation(
        &policy.policy_id,
        generation,
        &policy.source_bucket,
        &obj.key,
    )? && prev.source_etag.as_deref() == Some(obj.etag.as_str())
    {
        return Ok(true);
    }

    let ts = now_ms();
    let payload = match reader.read_object(
        &policy.source_bucket,
        &obj.key,
        None,
        policy.max_object_bytes,
    ) {
        Ok(bytes) => bytes,
        Err(Error::NotFound) => return Ok(true),
        Err(err) => {
            let evt = AutoRagObjectEvent {
                event_id: format!("backfill-err-{ts}"),
                kind: AutoRagEventKind::Put,
                bucket: policy.source_bucket.clone(),
                object_key: obj.key.clone(),
                etag: Some(obj.etag.clone()),
                content_type: obj.content_type.clone(),
                timestamp_ms: ts,
                payload: None,
                source_chunks: None,
            };
            let _ = worker.record_policy_failure(policy, &evt, &err);
            return Ok(false);
        }
    };

    let evt = AutoRagObjectEvent {
        event_id: format!("backfill-{generation}-{ts}"),
        kind: AutoRagEventKind::Put,
        bucket: policy.source_bucket.clone(),
        object_key: obj.key.clone(),
        etag: Some(obj.etag.clone()),
        content_type: obj.content_type.clone(),
        timestamp_ms: ts,
        payload: Some(payload),
        source_chunks: None,
    };
    match worker.process_event_for_generation(policy, &evt, Some(target_table_id), generation, true)
    {
        Ok(outcome) => Ok(outcome.succeeded),
        Err(err) if PolicyRevisionSuperseded::is_err(&err) => Err(err),
        Err(err) => Err(err),
    }
}
