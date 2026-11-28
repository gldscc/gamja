//! Request ownership and worker handoff for the shared approval Store.

mod block;
mod dispatch;
mod handles;
mod quorum;
#[cfg(test)]
mod tests;

pub use block::{Block, BlockWrite};
pub use handles::{Completion, FileWrite, Put};

use super::Footprint;
use crate::{
    Files, Pool, SharedPool, block as pool_block, files_approval as files, object_approval as s3,
};
use bytes::Bytes;
use contracts::{
    admission::Credit,
    block::{Access, Attachment, VolumeId},
    replication::{SegmentId, StripeManifest},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::model::Attributes;
use model::{
    DatasetId, Error, ObjectInfo, OrderedMutex, OrderedRwLock, Result,
    io::{
        self, Class,
        trace::{Span, Trace},
    },
    lock_order,
};
use std::{
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use volume::{
    Limits,
    budget::MemoryLease,
    journal::approval::{BarrierGuard, PendingStatus, ReplicatedRecord},
};

const SLOTS: usize = 64;
#[cfg(test)]
use contracts::block::{BlockAdmin, BlockOwner};
#[cfg(test)]
use model::ObjectCondition;
const QUORUM_LOCK_LEVEL: u8 = 5;
const CHECKPOINT_SIGNAL_LOCK_LEVEL: u8 = 6;
type FileCheck = Box<dyn Fn(&Attributes) -> filesystem::model::Result<()> + Send>;
type EpochCheck = Box<dyn FnOnce() -> Result<u64> + Send>;

pub enum Outcome {
    Complete,
    Object(Box<ObjectInfo>),
}

pub(super) enum Action {
    Block(
        Arc<pool_block::NativeBlockShard>,
        pool_block::approval::Mutation,
    ),
    Flush(Arc<pool_block::NativeBlockShard>, Access),
    Control(
        Arc<pool_block::NativeBlockShard>,
        VolumeId,
        OwnerEpoch,
        Control,
    ),
    Files(Arc<Files>, Box<files::Mutation>, FileCheck, bool),
    FileCommit(Arc<Files>, u64, u64, u32),
    Put(Box<s3::Mutation>, EpochCheck),
    StripeManifest(Box<StripeManifest>, Option<u64>),
    DeleteStripeManifest(SegmentId, Option<u64>),
    TableKvBatch(u64, Bytes),
}

pub(super) enum Control {
    Create(u64),
    Grant(Attachment),
    Revoke(Attachment),
    Delete,
}

impl Action {
    fn class(&self) -> Class {
        match self {
            Self::Block(..) | Self::Flush(..) => Class::Block,
            Self::Control(..) | Self::StripeManifest(..) | Self::DeleteStripeManifest(..) => {
                Class::Control
            }
            Self::Files(..) | Self::FileCommit(..) => Class::Nfs,
            Self::Put(..) | Self::TableKvBatch(..) => Class::S3,
        }
    }
}

struct Reply {
    sender: oneshot::Sender<Result<Outcome>>,
    _credit: Option<Credit>,
    _memory: MemoryLease,
}

pub(crate) struct Job {
    action: Action,
    trace: Option<Arc<Trace>>,
    queued: Option<Span>,
    reply: Reply,
}

/// Guard keeping a drained bound Pool and its journal segment readers alive
/// until offline maintenance (`replace_device` / `evacuation::remove`) finishes.
pub struct DrainedShared {
    bound: SharedPool<Job, SLOTS>,
    generation: u64,
}

impl DrainedShared {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }
}

impl Deref for DrainedShared {
    type Target = Pool;

    fn deref(&self) -> &Pool {
        &self.bound.pool
    }
}

/// Active Tier 1 replication mode attached to a [`Runtime`].
#[derive(Clone, Default)]
pub(super) enum QuorumMode {
    /// Standalone single-node mode (zero replication overhead).
    #[default]
    Standalone,
    /// Replicated Tier 1 Follower: rejects local client writes fail-closed (`Conflict`)
    /// while permitting deterministic [`Runtime::apply_replicated_batch`] from the Primary.
    Follower,
    /// Active Tier 1 Primary routing write batches through the attached [`QuorumCoordinator`].
    Primary(Arc<crate::replication::QuorumCoordinator>),
}

#[derive(Default)]
struct CheckpointSync {
    in_flight: usize,
    epoch: u64,
}

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    pub(crate) bound: SharedPool<Job, SLOTS>,
    checkpoint_signal: OrderedMutex<CHECKPOINT_SIGNAL_LOCK_LEVEL, bool>,
    checkpoint_wakeup: Condvar,
    checkpoint_sync: Mutex<CheckpointSync>,
    checkpoint_done: Condvar,
    quorum: OrderedRwLock<QUORUM_LOCK_LEVEL, QuorumMode>,
    fenced: AtomicBool,
}

struct CheckpointInFlight<'a> {
    runtime: &'a Runtime,
    entered: bool,
    contended_busy: bool,
}

impl<'a> CheckpointInFlight<'a> {
    fn enter(runtime: &'a Runtime) -> Self {
        let Ok(mut state) = runtime.checkpoint_sync.lock() else {
            runtime.fenced.store(true, Ordering::Release);
            runtime.checkpoint_done.notify_all();
            return Self {
                runtime,
                entered: false,
                contended_busy: false,
            };
        };
        state.in_flight += 1;
        Self {
            runtime,
            entered: true,
            contended_busy: false,
        }
    }

    fn mark_contended_busy(&mut self) {
        self.contended_busy = true;
    }
}

impl Drop for CheckpointInFlight<'_> {
    fn drop(&mut self) {
        if !self.entered {
            return;
        }
        let Ok(mut state) = self.runtime.checkpoint_sync.lock() else {
            self.runtime.fenced.store(true, Ordering::Release);
            self.runtime.checkpoint_done.notify_all();
            return;
        };
        state.in_flight = state.in_flight.saturating_sub(1);
        if !self.contended_busy {
            state.epoch = state.epoch.wrapping_add(1);
            self.runtime.checkpoint_done.notify_all();
        }
    }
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

    /// Deterministically apply a pre-ordered Tier 1 replicated batch onto lane 0 and project
    /// into Block, Files, S3, and Tier 2 StripeManifest overlays.
    pub fn apply_replicated_batch(&self, records: &[ReplicatedRecord<'_>]) -> Result<usize> {
        let shared = &self.bound.shared;
        let published =
            shared
                .executor
                .apply_replicated_batch(records, |_, payload, record, decision| {
                    if pool_block::approval::matches(&decision) {
                        shared.block.project(payload, record, decision)
                    } else if files::matches(&decision) {
                        shared.files.project(payload, record, decision)
                    } else if s3::matches(&decision) {
                        shared.objects.project(payload, record, decision)
                    } else if crate::replication::matches_manifest_decision(&decision) {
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
        self.maybe_notify_checkpoint();
        Ok(published.len())
    }

    pub(crate) fn notify_checkpoint_if_needed(&self) {
        self.maybe_notify_checkpoint();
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

    pub fn checkpoint_batch_limit(&self) -> usize {
        crate::owner::checkpoint_batch_limit(&self.bound.pool.store)
    }

    pub fn notify_checkpoint(&self) {
        self.notify_checkpoint_progress();
        let Ok(mut wake) = self.checkpoint_signal.lock() else {
            self.fenced.store(true, Ordering::Release);
            self.checkpoint_wakeup.notify_all();
            return;
        };
        *wake = true;
        self.checkpoint_wakeup.notify_all();
    }

    fn notify_checkpoint_progress(&self) {
        let Ok(mut state) = self.checkpoint_sync.lock() else {
            self.fenced.store(true, Ordering::Release);
            self.checkpoint_done.notify_all();
            return;
        };
        state.epoch = state.epoch.wrapping_add(1);
        self.checkpoint_done.notify_all();
    }

    fn checkpoint_epoch(&self) -> Result<u64> {
        let state = self
            .checkpoint_sync
            .lock()
            .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
        Ok(state.epoch)
    }

    fn wait_checkpoint_progress(
        &self,
        observed_epoch: u64,
        step: Duration,
        deadline: Instant,
    ) -> Result<()> {
        let step_deadline = deadline.min(Instant::now() + step);
        let mut state = self
            .checkpoint_sync
            .lock()
            .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
        loop {
            if state.epoch != observed_epoch {
                return Ok(());
            }
            let target = if state.in_flight > 0 {
                deadline
            } else {
                step_deadline
            };
            let Some(wait_for) = target.checked_duration_since(Instant::now()) else {
                return Ok(());
            };
            if wait_for.is_zero() {
                return Ok(());
            }
            let (next_state, _) = self
                .checkpoint_done
                .wait_timeout(state, wait_for)
                .map_err(|_| self.fence_poisoned("approval checkpoint sync mutex poisoned"))?;
            state = next_state;
        }
    }

    pub fn wait_checkpoint(&self, timeout: Duration) -> bool {
        let Ok(mut wake) = self.checkpoint_signal.lock() else {
            self.fenced.store(true, Ordering::Release);
            return false;
        };
        if std::mem::take(&mut *wake) {
            return true;
        }
        if self
            .bound
            .shared
            .executor
            .pending_status()
            .is_ok_and(|status| status.max_occupied() >= status.max_lane / 2)
            || self
                .bound
                .shared
                .executor
                .is_closed_and_idle()
                .unwrap_or(true)
        {
            return true;
        }
        let Ok((mut wake, _)) = lock_order::wait_timeout(&self.checkpoint_wakeup, wake, timeout)
        else {
            self.fenced.store(true, Ordering::Release);
            return false;
        };
        std::mem::take(&mut *wake)
    }

    fn maybe_notify_checkpoint(&self) {
        if self
            .bound
            .shared
            .executor
            .pending_status()
            .is_ok_and(|status| status.max_occupied() >= status.max_lane / 2)
        {
            self.notify_checkpoint();
        }
    }

    pub(crate) fn enter_barrier(
        &self,
        footprint: Footprint,
    ) -> Result<BarrierGuard<'_, Footprint, Job, SLOTS>> {
        self.bound.shared.executor.enter_barrier(footprint)
    }

    /// Retry-safe checkpoint settle for COW barriers running under live traffic.
    pub fn settle_pending(&self, has_pending: impl FnMut() -> Result<bool>) -> Result<()> {
        self.settle_pending_inner(has_pending, None)
    }

    pub(crate) fn settle_pending_bounded(
        &self,
        has_pending: impl FnMut() -> Result<bool>,
        max_records: usize,
    ) -> Result<()> {
        self.settle_pending_inner(has_pending, Some(max_records))
    }

    fn settle_pending_inner(
        &self,
        mut has_pending: impl FnMut() -> Result<bool>,
        max_records: Option<usize>,
    ) -> Result<()> {
        const MAX_BUSY_WAIT: Duration = Duration::from_secs(2);
        const MAX_EMPTY_WAIT: Duration = Duration::from_millis(50);
        const CONTENTION_BACKOFF: [Duration; 4] = [
            Duration::from_micros(100),
            Duration::from_micros(250),
            Duration::from_millis(1),
            Duration::from_millis(5),
        ];
        let batch = self.checkpoint_batch_limit();
        let mut busy_deadline: Option<Instant> = None;
        let mut empty_deadline: Option<Instant> = None;
        let mut backoff_idx = 0usize;
        let mut settled = 0usize;
        while has_pending()? {
            if max_records.is_some_and(|limit| settled >= limit) {
                break;
            }
            self.require_healthy()?;
            if self.bound.pool.store.is_draining() {
                return Err(Error::ResourceExhausted("raw store is draining".into()));
            }
            let observed_epoch = self.checkpoint_epoch()?;
            match self.checkpoint(batch) {
                Ok(0) => {
                    let deadline =
                        *empty_deadline.get_or_insert_with(|| Instant::now() + MAX_EMPTY_WAIT);
                    if Instant::now() >= deadline {
                        return Err(Error::Corruption(
                            "pending approval has no checkpointable journal record".into(),
                        ));
                    }
                    self.backoff_wait(
                        observed_epoch,
                        &CONTENTION_BACKOFF,
                        &mut backoff_idx,
                        deadline,
                    )?;
                }
                Ok(count) => {
                    settled = settled.saturating_add(count);
                    busy_deadline = None;
                    empty_deadline = None;
                    backoff_idx = 0;
                }
                Err(Error::ResourceExhausted(message))
                    if is_retryable_checkpoint_contention(&message) =>
                {
                    let deadline =
                        *busy_deadline.get_or_insert_with(|| Instant::now() + MAX_BUSY_WAIT);
                    if Instant::now() >= deadline {
                        return Err(Error::ResourceExhausted(message));
                    }
                    self.backoff_wait(
                        observed_epoch,
                        &CONTENTION_BACKOFF,
                        &mut backoff_idx,
                        deadline,
                    )?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn backoff_wait(
        &self,
        observed_epoch: u64,
        steps: &[Duration],
        backoff_idx: &mut usize,
        deadline: Instant,
    ) -> Result<()> {
        let step = steps[*backoff_idx];
        *backoff_idx = (*backoff_idx + 1).min(steps.len() - 1);
        self.wait_checkpoint_progress(observed_epoch, step, deadline)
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

    pub fn checkpoint(&self, maximum: usize) -> Result<usize> {
        let mut in_flight = CheckpointInFlight::enter(self);
        let result = io::with_class(Class::Background, || {
            Ok(self.bound.checkpoint(maximum)?.count())
        });
        if matches!(
            &result,
            Err(Error::ResourceExhausted(message)) if message == "approval checkpoint is busy"
        ) {
            in_flight.mark_contended_busy();
        }
        result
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

fn is_retryable_checkpoint_contention(message: &str) -> bool {
    matches!(
        message,
        "approval checkpoint is busy"
            | "approval checkpoint cut changed"
            | "raw writer is busy"
            | "raw writer wait timed out"
            | "raw writer waiter limit reached"
            | "writer admission ticket exhausted"
    )
}
