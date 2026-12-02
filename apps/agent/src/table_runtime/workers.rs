//! Supervised background table workers (`TtlReaper`, `SpfreshMaintainer`, `GsiApplier`).

use super::TableRuntime;
use contracts::{
    agent::MaintenanceKind,
    table::{TableSchema, TableStreamRecord},
};
use gateway_kit::{ShutdownSignal, SupervisedWorker, TaskSupervisor};
use model::{Error, Result};
use std::{
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use table::workers::{GsiApplier, SpfreshMaintainer, TtlReaper};

const TABLE_WORKER_STATE_BYTES: usize = 4096;

/// Sink invoked by the background `GsiApplier` worker for tables defining GSIs.
pub trait GsiRecordSink: Send + Sync {
    fn apply(&self, schema: &TableSchema, record: &TableStreamRecord) -> Result<()>;
}

/// Default no-op sink used when no external GSI router is attached.
#[derive(Debug, Default)]
pub struct NoopGsiRecordSink;

impl GsiRecordSink for NoopGsiRecordSink {
    fn apply(&self, _schema: &TableSchema, _record: &TableStreamRecord) -> Result<()> {
        Ok(())
    }
}

impl TableRuntime {
    /// Spawns `TtlReaper`, `SpfreshMaintainer`, and `GsiApplier` onto `supervisor` for
    /// deterministic cooperative wakeup and reverse-registration (LIFO) shutdown.
    pub fn spawn_workers(self: &Arc<Self>, supervisor: &TaskSupervisor) -> Result<()> {
        let ttl_interval = self.config.ttl_reap_interval;
        if !ttl_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-ttl", move |signal| {
                worker_loop(signal, ttl_interval, lease, || rt.ttl_reap_step())
            })?;
            supervisor.register(worker);
        }

        let vec_interval = self.config.vector_compact_interval;
        if !vec_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-vec", move |signal| {
                worker_loop(signal, vec_interval, lease, || rt.vector_compact_step())
            })?;
            supervisor.register(worker);
        }

        let gsi_interval = self.config.gsi_apply_interval;
        if !gsi_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let worker = SupervisedWorker::spawn("gamja-tbl-gsi", move |signal| {
                worker_loop(signal, gsi_interval, lease, || rt.gsi_apply_step())
            })?;
            supervisor.register(worker);
        }

        let rag_interval =
            super::auto_rag::auto_rag_worker_interval(self.config.auto_rag_poll_interval);
        if !rag_interval.is_zero() {
            let lease = self
                .engine
                .store()
                .reserve_memory(TABLE_WORKER_STATE_BYTES)?;
            let rt = self.clone();
            let wake_signal = self.auto_rag.wake_signal();
            supervisor.spawn_with_signal("gamja-tbl-rag", wake_signal, move |signal| {
                worker_loop(signal, rag_interval, lease, || rt.auto_rag_step())
            })?;
        }

        Ok(())
    }

    /// Executes one bounded P2 Auto-RAG outbox consumer pass under `io::Class::Background`.
    pub fn auto_rag_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let processed = self.auto_rag.step_once(self.config.auto_rag_batch_limit)?;
        if processed > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(processed)
    }

    /// Executes one bounded `TtlReaper` pass across all tables with TTL enabled.
    pub fn ttl_reap_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let tables = self.engine.list_tables()?;
        let reaper = TtlReaper::new(&self.engine);
        let mut total = 0usize;
        for schema in tables {
            if !schema.ttl.as_ref().is_some_and(|t| t.enabled) {
                continue;
            }
            match reaper.reap_expired_once(schema.id, now_secs, self.config.ttl_batch_limit) {
                Ok(n) => total = total.saturating_add(n),
                Err(err) if is_skippable_worker_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        self.metrics.record_ttl_reaped(total);
        if total > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(total)
    }

    /// Executes one bounded `SpfreshMaintainer` pass across all tables with vector indexes.
    pub fn vector_compact_step(&self) -> Result<u64> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let _guard = self
            .maintenance
            .as_ref()
            .map(|m| m.enter(MaintenanceKind::VectorCompact));
        let tables = self.engine.list_tables()?;
        let maintainer = SpfreshMaintainer::new(&self.engine);
        let mut compacted_total = 0u64;
        for schema in tables {
            for vidx in &schema.vector_indexes {
                let started = Instant::now();
                match maintainer.maintain_once(schema.id, &vidx.name) {
                    Ok(resp) => {
                        if resp.segment_bytes > 0 {
                            compacted_total =
                                compacted_total.saturating_add(resp.compacted_vectors);
                            self.metrics.record_vector_compaction(
                                resp.compacted_vectors,
                                resp.segment_bytes,
                                started.elapsed().as_nanos() as u64,
                                true,
                                true,
                            );
                        }
                    }
                    Err(err) if is_skippable_worker_err(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
        self.metrics.refresh_inventory(&self.engine);
        Ok(compacted_total)
    }

    /// Executes one bounded `GsiApplier` CDC consumption pass for tables declaring GSIs.
    pub fn gsi_apply_step(&self) -> Result<usize> {
        if self.can_mutate().is_err() {
            return Ok(0);
        }
        let tables = self.engine.list_tables()?;
        let applier = GsiApplier::new(&self.engine);
        let mut applied_total = 0usize;
        for schema in tables {
            if schema.gsis.is_empty() {
                continue;
            }
            match applier.apply_cdc_batch(schema.id, self.config.gsi_batch_limit, |rec| {
                self.gsi_sink.apply(&schema, rec)
            }) {
                Ok(n) => applied_total = applied_total.saturating_add(n),
                Err(err) if is_skippable_worker_err(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        self.metrics.record_gsi_applied(applied_total);
        if applied_total > 0 {
            self.metrics.refresh_inventory(&self.engine);
        }
        Ok(applied_total)
    }

    fn can_mutate(&self) -> Result<()> {
        if self.runtime.is_follower() {
            return Err(Error::Conflict(
                "follower replica skips table maintenance".into(),
            ));
        }
        self.runtime.require_healthy()?;
        if self.engine.store().is_fenced() || self.engine.store().is_draining() {
            return Err(Error::Conflict("store is fenced or draining".into()));
        }
        Ok(())
    }
}

fn worker_loop<T, F>(
    signal: ShutdownSignal,
    interval: Duration,
    _lease: volume::budget::MemoryLease,
    mut step: F,
) -> Result<()>
where
    F: FnMut() -> Result<T>,
{
    while signal.wait_interval(interval) {
        if let Err(err) = step()
            && !is_skippable_worker_err(&err)
        {
            model::log::warn(
                "gamja-agent",
                "table background worker tick skipped",
                &[model::log::Field::display("error", &err)],
            );
        }
    }
    Ok(())
}

fn is_skippable_worker_err(err: &Error) -> bool {
    matches!(
        err,
        Error::Conflict(_)
            | Error::ResourceExhausted(_)
            | Error::OutcomeUnknown(_)
            | Error::NotFound
    )
}
