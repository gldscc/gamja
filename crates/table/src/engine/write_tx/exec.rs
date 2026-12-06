//! Sharded write-transaction execution and commit orchestration for [`TableEngine`].

use super::{
    TableWriteTx,
    combiner::{CombinableOpResult, QueuedWriteTask},
};
use crate::engine::{TableEngine, WriteContext, WriteOpKind};
use contracts::table::TableId;
use model::Result;
use std::sync::Arc;

impl TableEngine {
    pub(crate) fn execute_write_tx<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let _guard = self.lock_write_shard(table_id);
        self.run_write_tx_locked(table_id, ctx, f)
    }

    pub(crate) fn execute_write_tx_combinable<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        inline: impl FnOnce(&mut TableWriteTx) -> Result<T>,
        into_queued: impl FnOnce() -> QueuedWriteTask,
        extract: fn(CombinableOpResult) -> T,
    ) -> Result<T> {
        self.write_coordinator
            .execute_combinable(self, table_id, ctx, inline, into_queued, extract)
    }

    pub(crate) fn execute_write_tx_multi<T>(
        &self,
        table_ids: &[TableId],
        primary_tid: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let _guards = self.lock_write_shards(table_ids);
        self.run_write_tx_locked(primary_tid, ctx, f)
    }

    pub(crate) fn run_write_tx_locked<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let snap = self.store.snapshot()?;
        let mut wtx = TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
        let out = f(&mut wtx)?;
        self.commit_write_tx_locked(table_id, ctx, wtx)?;
        Ok(out)
    }

    pub(crate) fn commit_write_tx_locked(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        mut wtx: TableWriteTx,
    ) -> Result<()> {
        if wtx.is_empty() {
            return Ok(());
        }
        let pre_gen = wtx.snapshot_ref().map(|s| s.generation());
        self.stage_main_preimages_if_branched(&mut wtx)?;
        let (hybrid_added, hybrid_removed) = wtx.take_hybrid_extent_delta();
        let touched_deltas = wtx.take_touched_vec_deltas();
        let mut delta_guard = VecDeltaWriteGuard::enter(self, &touched_deltas);
        let mutations = wtx.staged_mutations();
        self.bridge.on_tx_staged(ctx, &mutations)?;
        drop(mutations);
        let encoded = wtx.encode_tkv1()?;
        wtx.drop_snapshot();
        if !self.bridge.commit_kv_ops(table_id, &encoded)? {
            if matches!(
                ctx.kind,
                WriteOpKind::CreateTable | WriteOpKind::DeleteTable
            ) {
                wtx.apply_to_store_cow(&self.store, self.write_timeout)?;
            } else {
                wtx.apply_to_store(&self.store, self.write_timeout)?;
            }
        }
        let slab = Arc::clone(wtx.slab_port_arc());
        let releases = wtx.commit_slab_actions();
        for ptr in releases {
            let _ = slab.release_extent(&ptr);
        }
        self.note_local_write_commit(ctx, pre_gen);
        delta_guard.finish(self.store.generation().unwrap_or(0));
        if hybrid_added > 0 || hybrid_removed > 0 {
            self.cold_runtime
                .perf()
                .adjust_hot_extent_bytes(hybrid_added, hybrid_removed);
        }
        Ok(())
    }

    pub(crate) fn commit_auto_rag_tx(
        &self,
        f: impl FnOnce(&mut TableWriteTx) -> Result<()>,
    ) -> Result<()> {
        let ctx = WriteContext {
            table_id: TableId(0),
            kind: WriteOpKind::AutoRagMeta,
        };
        self.bridge.before_write(&ctx)?;
        self.execute_write_tx(TableId(0), &ctx, f)?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(())
    }
}

struct VecDeltaWriteGuard {
    trackers: Vec<Arc<crate::engine::vector_search::VecDeltaTracker>>,
    finished: bool,
}

impl VecDeltaWriteGuard {
    fn enter(engine: &TableEngine, touched: &[(TableId, u32)]) -> Self {
        let mut trackers = Vec::with_capacity(touched.len());
        for &(tid, vidx_id) in touched {
            let tracker = engine.vec_delta_tracker(tid, vidx_id);
            tracker.begin_write();
            trackers.push(tracker);
        }
        Self {
            trackers,
            finished: false,
        }
    }

    fn finish(&mut self, store_gen: u64) {
        if self.finished {
            return;
        }
        self.finished = true;
        for tracker in &self.trackers {
            tracker.end_write(store_gen);
        }
    }
}

impl Drop for VecDeltaWriteGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(0);
        }
    }
}
