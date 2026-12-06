//! Request ownership and worker handoff for the shared approval Store.

mod block;
mod checkpoint;
mod dispatch;
mod handles;
mod quorum;
#[cfg(test)]
mod tests;
mod types;

pub use block::{Block, BlockWrite};
pub use handles::{Completion, FileWrite, Put};
pub use types::{DrainedShared, Outcome};

use super::Footprint;
use crate::{
    Files, Pool, SharedPool, block as pool_block, files_approval as files, object_approval as s3,
};
use checkpoint::CheckpointSync;
#[cfg(test)]
use contracts::block::BlockAdmin;
use contracts::routing::ShardId;
#[cfg(test)]
use model::ObjectCondition;
use model::{DatasetId, Error, OrderedMutex, OrderedRwLock, Result};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
pub(super) use types::Action;
pub(crate) use types::Job;
use types::{Control, QuorumMode, Reply, SLOTS};
use volume::{
    Limits,
    journal::approval::{BarrierGuard, LogEntry, PendingStatus, ReplicatedRecord},
};

const QUORUM_LOCK_LEVEL: u8 = 5;
const CHECKPOINT_SIGNAL_LOCK_LEVEL: u8 = 6;

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    pub(crate) bound: SharedPool<Job, SLOTS>,
    checkpoint_signal: OrderedMutex<CHECKPOINT_SIGNAL_LOCK_LEVEL, bool>,
    checkpoint_wakeup: Condvar,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
    checkpoint_sync: Mutex<CheckpointSync>,
    checkpoint_done: Condvar,
    quorum: OrderedRwLock<QUORUM_LOCK_LEVEL, QuorumMode>,
    fenced: AtomicBool,
}

impl Runtime {
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Arc<Self>> {
        Self::open_with_approval(paths, None, limits)
    }

    pub fn open_with_approval(
        paths: &[PathBuf],
        approval_dir: Option<&Path>,
        limits: Limits,
    ) -> Result<Arc<Self>> {
        Self::from_shared_pool(Pool::open_shared(paths, approval_dir, limits)?)
    }

    pub(crate) fn from_shared_pool(bound: SharedPool<Job, SLOTS>) -> Result<Arc<Self>> {
        let has_recovered_pending = !bound.shared.executor.pending_status()?.is_empty();
        let runtime = Arc::new(Self {
            bound,
            checkpoint_signal: OrderedMutex::new(has_recovered_pending),
            checkpoint_wakeup: Condvar::new(),
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed checkpoint poison fence.
            checkpoint_sync: Mutex::new(CheckpointSync::default()),
            checkpoint_done: Condvar::new(),
            quorum: OrderedRwLock::new(QuorumMode::Standalone),
            fenced: AtomicBool::new(false),
        });
        super::files::install_files_approval(&runtime)?;
        Ok(runtime)
    }

    fn fence_poisoned(&self, message: &'static str) -> Error {
        self.fenced.store(true, Ordering::Release);
        Error::OutcomeUnknown(message.into())
    }

    pub fn last_order(&self) -> u64 {
        self.bound.shared.executor.last_order()
    }

    pub fn last_term(&self) -> u64 {
        self.bound.shared.executor.last_term()
    }

    pub fn visible_sequences(&self) -> [u64; 2] {
        self.bound.shared.executor.visible_sequences()
    }

    /// Durably append a pre-ordered Tier 1 replicated batch onto lane 0 as uncommitted log
    /// entries. Nothing becomes visible until [`Self::project_through`] learns the commit.
    pub fn append_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        self.bound.shared.executor.append_replicated(records)
    }

    /// Highest replicated order projected into Block, Files, S3, manifest and table views.
    pub fn projected_order(&self) -> u64 {
        self.bound.shared.executor.projected_order()
    }

    /// Project every committed replicated entry through `order` into Block, Files, S3, Tier 2
    /// StripeManifest and table KV views, returning the new projected order.
    pub fn project_through(&self, order: u64) -> Result<u64> {
        let shared = &self.bound.shared;
        let projected = shared
            .executor
            .project_through(order, |payload, record, decision| {
                if pool_block::approval::matches(&decision) {
                    shared.block.project(payload, record, decision)
                } else if files::matches(&decision) {
                    shared.files.project(payload, record, decision)
                } else if s3::matches(&decision) {
                    shared.objects.project(payload, record, decision)
                } else if replication::matches_manifest_decision(&decision) {
                    shared.manifests.project(payload, record, decision)
                } else if super::table_kv::matches(&decision) {
                    super::table_kv::project(&self.bound.pool.store, payload, record, decision)
                } else {
                    Err(Error::Corruption(
                        "unknown replicated Pool approval decision".into(),
                    ))
                }
            })?;
        self.notify_checkpoint_progress();
        self.notify_checkpoint_if_needed();
        Ok(projected)
    }

    /// Remove the uncommitted replicated suffix after `order`.
    pub fn truncate_replicated_after(&self, order: u64) -> Result<()> {
        self.bound.shared.executor.truncate_after(order)
    }

    /// Read held replicated log entries after `after_order`.
    pub fn read_replicated_log(
        &self,
        after_order: u64,
        max_entries: usize,
        max_payload_bytes: usize,
        with_payload: bool,
    ) -> Result<Vec<LogEntry>> {
        self.bound.shared.executor.read_log(
            after_order,
            max_entries,
            max_payload_bytes,
            with_payload,
        )
    }

    /// Creation term of the held replicated entry at `order`.
    pub fn replicated_term_at(&self, order: u64) -> Result<Option<u64>> {
        self.bound.shared.executor.term_at(order)
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }

    pub fn require_healthy(&self) -> Result<()> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.bound.shared.executor.require_healthy()
    }

    pub fn pending_status(&self) -> Result<PendingStatus> {
        self.bound.shared.executor.pending_status()
    }

    pub fn barrier_counts(&self) -> [volume::journal::BarrierCounts; 2] {
        self.bound.shared.executor.barrier_counts()
    }

    pub(crate) fn enter_barrier(
        &self,
        footprint: Footprint,
    ) -> Result<BarrierGuard<'_, Footprint, Job, SLOTS>> {
        self.bound.shared.executor.enter_barrier(footprint)
    }

    pub fn filesystem(&self, dataset: DatasetId, create: bool) -> Result<Arc<Files>> {
        self.require_healthy()?;
        self.bound.pool.filesystem(dataset, create)
    }

    pub fn block_owner(self: &Arc<Self>, shard: ShardId) -> Block {
        Block::new(
            self.clone(),
            Arc::new(pool_block::NativeBlockShard::new(
                self.bound.pool.store.clone(),
                shard,
            )),
        )
    }

    pub fn close_admission(&self) -> Result<()> {
        let result = self.bound.shared.executor.close_admission();
        self.notify_checkpoint();
        result
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        self.bound.shared.executor.is_closed_and_idle()
    }

    /// The server closes ingress and joins the worker set before calling drain.
    /// Keeps the drained `Pool` and journal segments open for offline maintenance.
    pub fn drain_into_maintenance(mut self, timeout: Duration) -> Result<DrainedShared> {
        if let Some(coord) = self.quorum() {
            coord.shutdown();
        }
        self.bound.shared.executor.require_healthy()?;
        if !self.is_closed_and_idle()? {
            return Err(Error::Conflict(
                "approval workers must settle before draining".into(),
            ));
        }
        let batch = self.checkpoint_batch_limit();
        while self.checkpoint(batch)? != 0 {}
        let generation = self.bound.shared.executor.drain(timeout)?;
        Ok(DrainedShared {
            bound: self.bound,
            generation,
        })
    }

    /// The server closes ingress and joins the worker set before calling drain.
    pub fn drain(self, timeout: Duration) -> Result<u64> {
        Ok(self.drain_into_maintenance(timeout)?.generation())
    }
}
