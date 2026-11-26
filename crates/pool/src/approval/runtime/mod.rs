//! Request ownership and worker handoff for the shared approval Store.

mod block;
mod dispatch;
mod handles;
#[cfg(test)]
mod tests;

pub use block::{Block, BlockWrite};
pub use handles::{Completion, FileWrite, Put};

use super::{Footprint, Resource};
use crate::{
    Files, Pool, SharedPool, block as pool_block, files_approval as files, object_approval as s3,
};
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
        Arc, Condvar,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;
use volume::{
    Limits,
    budget::MemoryLease,
    journal::approval::{BarrierGuard, PendingStatus, ReplicatedRecord},
};

use bytes::Bytes;
#[cfg(test)]
use contracts::block::{BlockAdmin, BlockOwner};
#[cfg(test)]
use model::ObjectCondition;

const SLOTS: usize = 64;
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

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    pub(crate) bound: SharedPool<Job, SLOTS>,
    checkpoint_signal: OrderedMutex<CHECKPOINT_SIGNAL_LOCK_LEVEL, bool>,
    checkpoint_wakeup: Condvar,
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

    pub(super) fn quorum_mode(&self) -> Result<QuorumMode> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "approval runtime is fenced; reopen".into(),
            ));
        }
        self.quorum
            .read()
            .map(|guard| guard.clone())
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))
    }

    /// Place this runtime in Tier 1 Follower mode so local client mutations fail closed
    /// while `apply_replicated_batch` continues applying replicated batches from the Primary.
    pub fn set_follower_mode(&self) {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return;
        };
        *guard = QuorumMode::Follower;
    }

    /// Atomically demote an active Primary runtime to Follower mode, returning the detached
    /// [`crate::replication::QuorumCoordinator`] if one was attached.
    pub fn demote_to_follower(&self) -> Option<Arc<crate::replication::QuorumCoordinator>> {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Follower) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    /// Attach a Tier 1 Primary [`crate::replication::QuorumCoordinator`] to this live runtime.
    pub fn attach_quorum(
        &self,
        coordinator: Arc<crate::replication::QuorumCoordinator>,
    ) -> Result<()> {
        self.require_healthy()?;
        let mut guard = self
            .quorum
            .write()
            .map_err(|_| self.fence_poisoned("approval runtime quorum lock poisoned"))?;
        if matches!(*guard, QuorumMode::Primary(_)) {
            return Err(Error::Conflict(
                "Tier 1 quorum coordinator is already attached".into(),
            ));
        }
        *guard = QuorumMode::Primary(coordinator);
        Ok(())
    }

    /// Atomically install or hot-swap the active Tier 1 Primary [`crate::replication::QuorumCoordinator`]
    /// during live promotion/failover, returning any previously attached coordinator for cleanup.
    pub fn replace_quorum(
        &self,
        coordinator: Arc<crate::replication::QuorumCoordinator>,
    ) -> Option<Arc<crate::replication::QuorumCoordinator>> {
        let Ok(mut guard) = self.quorum.write() else {
            self.fenced.store(true, Ordering::Release);
            return None;
        };
        match std::mem::replace(&mut *guard, QuorumMode::Primary(coordinator)) {
            QuorumMode::Primary(old) => Some(old),
            QuorumMode::Standalone | QuorumMode::Follower => None,
        }
    }

    /// Builder-style variant of [`Self::attach_quorum`].
    pub fn with_quorum(
        self: Arc<Self>,
        coordinator: Arc<crate::replication::QuorumCoordinator>,
    ) -> Result<Arc<Self>> {
        self.attach_quorum(coordinator)?;
        Ok(self)
    }

    /// Return the attached Tier 1 Primary coordinator, or `None` in standalone / follower mode.
    pub fn quorum(&self) -> Option<Arc<crate::replication::QuorumCoordinator>> {
        match self.quorum_mode() {
            Ok(QuorumMode::Primary(coord)) => Some(coord),
            Ok(QuorumMode::Standalone | QuorumMode::Follower) | Err(_) => None,
        }
    }

    /// Whether this runtime is currently fenced as a Tier 1 Follower.
    pub fn is_follower(&self) -> bool {
        matches!(self.quorum_mode(), Ok(QuorumMode::Follower))
    }

    /// Verify this runtime is healthy and holds write authority (Standalone or active Primary).
    pub fn require_writable(&self) -> Result<()> {
        self.require_healthy()?;
        match self.quorum_mode()? {
            QuorumMode::Standalone => Ok(()),
            QuorumMode::Follower => Err(Error::Conflict(
                "Tier 1 replica is a Follower; writes must route to the active Primary".into(),
            )),
            QuorumMode::Primary(coord) => {
                let _ = coord.begin_batch()?;
                Ok(())
            }
        }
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

    /// Confirm linearizable Primary authority with Tier 1 quorum at the current `last_order`.
    /// Zero overhead (`Ok(())`) when quorum replication is not attached.
    pub fn read_fence(&self) -> Result<()> {
        self.read_fence_at(self.last_order())
    }

    /// Confirm linearizable Primary authority with Tier 1 quorum at `order`.
    pub fn read_fence_at(&self, order: u64) -> Result<()> {
        self.require_healthy()?;
        if let QuorumMode::Primary(coord) = self.quorum_mode()? {
            coord.read_fence(order)?;
        }
        Ok(())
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
        self.maybe_notify_checkpoint();
        Ok(published.len())
    }

    /// Atomically commit a Tier 2 [`StripeManifest`] with CAS guard on `expected_epoch`.
    ///
    /// When Tier 1 Quorum replication is attached, commits through the replicated `b"RPL1"`
    /// approval path so all quorum replicas receive and persist the manifest; in standalone
    /// mode, commits directly to `Store` metadata.
    pub fn commit_stripe_manifest(
        &self,
        manifest: StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        self.require_writable()?;
        manifest.validate()?;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return crate::replication::ReplState::new(self.bound.pool.store.clone())
                .put_stripe_manifest_cas(&manifest, expected_epoch);
        }
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::StripeManifest(manifest.segment.0),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, 0)?;
        pending
            .submit(
                Action::StripeManifest(Box::new(manifest), expected_epoch),
                0,
            )?
            .blocking_wait()
    }

    pub fn get_stripe_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        self.require_healthy()?;
        self.bound.shared.manifests.get(segment)
    }

    pub fn list_stripe_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        self.require_healthy()?;
        self.bound.shared.manifests.list(after, limit)
    }

    pub fn count_stripe_manifests(&self) -> Result<u64> {
        self.require_healthy()?;
        self.bound.shared.manifests.count()
    }

    /// Atomically delete a Tier 2 [`StripeManifest`] with optional CAS `expected_epoch`.
    ///
    /// Routes through Tier 1 Quorum `b"RPL1"` approval when quorum replication is attached so
    /// all quorum followers drop the retired manifest deterministically.
    pub fn delete_stripe_manifest(
        &self,
        segment: SegmentId,
        expected_epoch: Option<u64>,
    ) -> Result<bool> {
        self.require_writable()?;
        segment.validate()?;
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return crate::replication::ReplState::new(self.bound.pool.store.clone())
                .delete_stripe_manifest(segment, expected_epoch);
        }
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::StripeManifest(segment.0),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, 0)?;
        match pending
            .submit(Action::DeleteStripeManifest(segment, expected_epoch), 0)?
            .blocking_wait()
        {
            Ok(()) => Ok(true),
            Err(Error::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Atomically commit a `TKV1` raw-KV table/vector mutation batch (`\x82tbl/` namespace only).
    ///
    /// In `QuorumMode::Standalone`, applies directly inside `pool.store.transaction_wait`.
    /// In `QuorumMode::Primary`, routes through Tier 1 `ApprovalJournal` (`GJA2`) + 3-copy quorum
    /// replication before projecting onto `pool.store`.
    pub fn commit_table_kv_batch(&self, table_id: u64, encoded_ops: Bytes) -> Result<()> {
        self.require_writable()?;
        let ops = super::table_kv::decode_tkv1(&self.bound.pool.store, &encoded_ops)?;
        if ops.is_empty() {
            return Ok(());
        }
        if matches!(self.quorum_mode()?, QuorumMode::Standalone) {
            return super::table_kv::apply_ops_to_store(&self.bound.pool.store, &ops);
        }
        drop(ops);
        let footprint = Footprint::Single([volume::journal::approval::Access {
            resource: Resource::TableKv(table_id),
            start: 0,
            end: 1,
            write: true,
        }]);
        let pending = self.admit(footprint, None, encoded_ops.len())?;
        pending
            .submit(Action::TableKvBatch(table_id, encoded_ops), 0)?
            .blocking_wait()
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
        let Ok(mut wake) = self.checkpoint_signal.lock() else {
            self.fenced.store(true, Ordering::Release);
            self.checkpoint_wakeup.notify_all();
            return;
        };
        *wake = true;
        self.checkpoint_wakeup.notify_all();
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
        const MAX_BUSY_RETRIES: usize = 2000;
        const MAX_EMPTY_RETRIES: usize = 50;
        let batch = self.checkpoint_batch_limit();
        let mut busy_retries = 0usize;
        let mut empty_retries = 0usize;
        let mut settled = 0usize;
        while has_pending()? {
            if max_records.is_some_and(|limit| settled >= limit) {
                break;
            }
            self.require_healthy()?;
            if self.bound.pool.store.is_draining() {
                return Err(Error::ResourceExhausted("raw store is draining".into()));
            }
            match self.checkpoint(batch) {
                Ok(0) => {
                    empty_retries += 1;
                    if empty_retries > MAX_EMPTY_RETRIES {
                        return Err(Error::Corruption(
                            "pending approval has no checkpointable journal record".into(),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(count) => {
                    settled = settled.saturating_add(count);
                    busy_retries = 0;
                    empty_retries = 0;
                }
                Err(Error::ResourceExhausted(message))
                    if is_retryable_checkpoint_contention(&message) =>
                {
                    busy_retries += 1;
                    if busy_retries > MAX_BUSY_RETRIES {
                        return Err(Error::ResourceExhausted(message));
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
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
        io::with_class(Class::Background, || {
            Ok(self.bound.checkpoint(maximum)?.count())
        })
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

impl crate::replication::ManifestStore for Runtime {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        self.get_stripe_manifest(segment)
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        self.list_stripe_manifests(after, limit)
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        self.commit_stripe_manifest(manifest.clone(), expected_epoch)
    }

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        self.delete_stripe_manifest(segment, expected_epoch)
    }

    fn count_manifests(&self) -> Result<u64> {
        self.count_stripe_manifests()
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
