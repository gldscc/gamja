//! Request ownership and worker handoff for the shared approval Store.
use super::{Footprint, ObjectKey, Resource};
use crate::{Files, Pool, SharedPool, block, files_approval as files, object_approval as s3};
use bytes::Bytes;
use contracts::{
    admission::Credit,
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, Relocation, RelocationChange,
        RelocationImport, RelocationRow, RelocationTicket, VolumeId,
    },
    replication::{ReplicatedEntry, SegmentId, StripeManifest},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::model::Attributes;
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, Result,
    io::{
        self, Class,
        trace::{self, Span, Stage, Trace},
    },
};
use std::{
    ops::Deref,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::Duration,
};
use tokio::sync::oneshot;
use volume::{
    Limits,
    budget::MemoryLease,
    journal::approval::{
        BarrierGuard, BatchOutcomes, BatchRecord, Decision, MAX_BATCH, PendingStatus, Receipt,
        ReplicatedRecord, Work,
    },
};

const SLOTS: usize = 64;
type FileCheck = Box<dyn Fn(&Attributes) -> filesystem::model::Result<()> + Send>;
type EpochCheck = Box<dyn FnOnce() -> Result<u64> + Send>;

pub enum Outcome {
    Complete,
    Object(Box<ObjectInfo>),
}

pub(super) enum Action {
    Block(Arc<block::NativeBlockShard>, block::approval::Mutation),
    Flush(Arc<block::NativeBlockShard>, Access),
    Control(Arc<block::NativeBlockShard>, VolumeId, OwnerEpoch, Control),
    Files(Arc<Files>, Box<files::Mutation>, FileCheck, bool),
    FileCommit(Arc<Files>, u64, u64, u32),
    Put(Box<s3::Mutation>, EpochCheck),
    StripeManifest(Box<StripeManifest>, Option<u64>),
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
            Self::Control(..) | Self::StripeManifest(..) => Class::Control,
            Self::Files(..) | Self::FileCommit(..) => Class::Nfs,
            Self::Put(..) => Class::S3,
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

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    pub(crate) bound: SharedPool<Job, SLOTS>,
    checkpoint_signal: Mutex<bool>,
    checkpoint_wakeup: Condvar,
    quorum: OnceLock<Arc<crate::replication::QuorumCoordinator>>,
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
            checkpoint_signal: Mutex::new(has_recovered_pending),
            checkpoint_wakeup: Condvar::new(),
            quorum: OnceLock::new(),
        });
        super::files::install_files_approval(&runtime)?;
        Ok(runtime)
    }

    /// Attach a Tier 1 Primary [`crate::replication::QuorumCoordinator`] to this live runtime.
    pub fn attach_quorum(
        &self,
        coordinator: Arc<crate::replication::QuorumCoordinator>,
    ) -> Result<()> {
        self.quorum
            .set(coordinator)
            .map_err(|_| Error::Conflict("Tier 1 quorum coordinator is already attached".into()))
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
    pub fn quorum(&self) -> Option<&Arc<crate::replication::QuorumCoordinator>> {
        self.quorum.get()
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
        if let Some(coord) = self.quorum.get() {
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
                    if block::approval::matches(&decision) {
                        shared.block.project(payload, record, decision)
                    } else if files::matches(&decision) {
                        shared.files.project(payload, record, decision)
                    } else if s3::matches(&decision) {
                        shared.objects.project(payload, record, decision)
                    } else if crate::replication::matches_manifest_decision(&decision) {
                        shared.manifests.project(payload, record, decision)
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
        self.require_healthy()?;
        manifest.validate()?;
        if self.quorum.get().is_none() {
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

    pub(crate) fn notify_checkpoint_if_needed(&self) {
        self.maybe_notify_checkpoint();
    }

    pub fn pool(&self) -> &Pool {
        &self.bound.pool
    }

    pub fn require_healthy(&self) -> Result<()> {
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
        let mut wake = self
            .checkpoint_signal
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *wake = true;
        self.checkpoint_wakeup.notify_all();
    }

    pub fn wait_checkpoint(&self, timeout: Duration) -> bool {
        let mut wake = self
            .checkpoint_signal
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
        let (mut wake, _) = self
            .checkpoint_wakeup
            .wait_timeout(wake, timeout)
            .unwrap_or_else(|error| error.into_inner());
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

    pub(crate) fn object_footprint(&self, dataset: DatasetId, key: &str) -> Result<Footprint> {
        crate::objects::journal::validate_key(key)?;
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        Ok(Footprint::Single([volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, key.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        }]))
    }

    pub(crate) fn object_pair_footprint(
        &self,
        dataset: DatasetId,
        first: &str,
        second: &str,
    ) -> Result<Footprint> {
        crate::objects::journal::validate_key(first)?;
        crate::objects::journal::validate_key(second)?;
        if dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state",
            ));
        }
        let a = volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, first.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        };
        let b = volume::journal::approval::Access {
            resource: Resource::Object(
                dataset.0,
                ObjectKey::new(&self.bound.pool.store, second.to_owned())?,
            ),
            start: 0,
            end: 1,
            write: true,
        };
        Ok(Footprint::two(a, b))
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
        Block {
            runtime: self.clone(),
            owner: Arc::new(block::NativeBlockShard::new(
                self.bound.pool.store.clone(),
                shard,
            )),
        }
    }

    pub fn admit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<FileWrite<'_>> {
        let request = files::Request::new(dataset, inode, offset, bytes)?;
        let pending = self.admit(request.footprint(), Some(credit), 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        Ok(FileWrite {
            pending,
            request,
            files,
        })
    }

    /// Prior file writes already persisted their proofs by the time this runs.
    pub fn commit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        count: u32,
    ) -> Result<Completion> {
        let pending = self.admit(files::commit_barrier(dataset, inode)?, None, 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        pending.submit(Action::FileCommit(files, inode, offset, count), 0)
    }

    pub fn admit_put(
        &self,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
        credit: Credit,
    ) -> Result<Put<'_>> {
        self.admit_put_internal(dataset, key, condition, metadata, Some(credit), 0)
    }

    pub(crate) fn admit_put_internal(
        &self,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Put<'_>> {
        let request = s3::Request::new(&self.bound.pool, dataset, key, condition, metadata)?;
        let pending = self.admit(request.footprint(), credit, copied_bytes)?;
        Ok(Put { pending, request })
    }

    pub fn read_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&Attributes) -> filesystem::model::Result<()>,
    ) -> Result<usize> {
        self.bound.shared.executor.require_healthy()?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        self.bound
            .shared
            .files
            .read(&files, inode, offset, output, check)
    }

    pub fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.bound.shared.executor.require_healthy()?;
        self.bound
            .shared
            .objects
            .head(&self.bound.pool, dataset, key)
    }

    pub fn copy_object(
        &self,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn std::io::Write,
    ) -> Result<ObjectInfo> {
        self.bound.shared.executor.require_healthy()?;
        self.bound
            .shared
            .objects
            .copy(&self.bound.pool, dataset, key, output)
    }

    pub(super) fn admit(
        &self,
        footprint: Footprint,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Pending<'_>> {
        let memory = self.bound.pool.store.reserve_memory(256 + copied_bytes)?;
        let receipt = self.bound.shared.executor.register(footprint)?;
        Ok(Pending {
            runtime: self,
            receipt: Some(receipt),
            trace: trace::current(),
            credit,
            memory: Some(memory),
        })
    }

    /// Completes 1 barrier or 1..=MAX_BATCH mutually non-conflicting mutations on one lane
    /// (Group Commit). All client responses are sent only after footprints and the lane have
    /// been released, so follow-on requests immediately observe the new view.
    /// Returns the number of settled commands (0 if timed out or closed and idle).
    pub fn dispatch_batch(&self, wait: Duration) -> Result<usize> {
        enum PreparedStage {
            Block(block::approval::PreparedStage),
            Files(Box<files::PreparedStage>),
            Put(Box<s3::PreparedStage>),
            Manifest(Box<crate::replication::ManifestPreparedStage>),
        }

        enum PreparedContext {
            Block(
                Arc<block::NativeBlockShard>,
                block::approval::PreparedContext,
            ),
            Files(files::PreparedContext),
            Put(s3::PreparedContext),
            Manifest(crate::replication::ManifestPreparedContext),
        }

        let executor = &self.bound.shared.executor;
        let mut replies: [Option<Reply>; MAX_BATCH] = std::array::from_fn(|_| None);
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch_batch(wait, |work| {
                let pool = &self.bound.pool;
                let shared = &self.bound.shared;
                match work {
                    Work::Barrier(receipt, job) => {
                        replies[0] = Some(job.reply);
                        drop(job.queued);
                        let outcome = io::with_class(job.action.class(), || {
                            trace::with_trace(job.trace, || match job.action {
                                Action::Flush(owner, access) => {
                                    block::approval::validate_barrier(
                                        &owner,
                                        &shared.block,
                                        access,
                                    )?;
                                    Ok(Outcome::Complete)
                                }
                                Action::FileCommit(files, inode, offset, count) => {
                                    files::validate_commit(&files, inode, offset, count)?;
                                    Ok(Outcome::Complete)
                                }
                                Action::Control(owner, volume, epoch, control) => {
                                    match control {
                                        Control::Create(bytes) => {
                                            owner.create(volume, epoch, bytes)?
                                        }
                                        Control::Grant(attachment) => {
                                            owner.grant(volume, epoch, attachment)?
                                        }
                                        Control::Revoke(attachment) => {
                                            owner.revoke(volume, epoch, attachment)?
                                        }
                                        Control::Delete => {
                                            self.settle_pending(|| {
                                                shared
                                                    .block
                                                    .has_pending_volume(owner.shard(), volume)
                                            })?;
                                            owner.delete(volume, epoch)?;
                                        }
                                    }
                                    Ok(Outcome::Complete)
                                }
                                _ => Err(Error::Corruption(
                                    "approval command and reservation differ".into(),
                                )),
                            })
                        });
                        BatchOutcomes::single((receipt, outcome))
                    }
                    Work::Mutations(items, publication) => {
                        let count = items.len();
                        let mut receipts = [None; MAX_BATCH];
                        let mut outcomes: [Option<Result<Outcome>>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut stages: [Option<PreparedStage>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut contexts: [Option<PreparedContext>; MAX_BATCH] =
                            std::array::from_fn(|_| None);
                        let mut survivor_indices = [0usize; MAX_BATCH];
                        let mut survivor_count = 0usize;
                        let mut batch_class = Class::Block;

                        // Pre-write Tier 1 authority check BEFORE assigning lane sequences or disk I/O.
                        let active_quorum = match self.quorum.get() {
                            Some(coord) => match coord.begin_batch() {
                                Ok(term) => Some((coord, term)),
                                Err(error) => {
                                    let mut batch_outcomes = BatchOutcomes::new();
                                    for (idx, (receipt, job)) in items.into_iter().enumerate() {
                                        replies[idx] = Some(job.reply);
                                        drop(job.queued);
                                        batch_outcomes
                                            .push((receipt, Err(replicate_batch_error(&error))));
                                    }
                                    return batch_outcomes;
                                }
                            },
                            None => None,
                        };

                        // Phase 1: per-item protocol pre-checks & validate_epoch BEFORE
                        // assigning contiguous lane sequences or issuing disk I/O.
                        for (idx, (receipt, job)) in items.into_iter().enumerate() {
                            receipts[idx] = Some(receipt);
                            replies[idx] = Some(job.reply);
                            drop(job.queued);
                            let class = job.action.class();
                            let prepared = io::with_class(class, || {
                                trace::with_trace(job.trace, || match job.action {
                                    Action::Block(owner, mutation) => mutation
                                        .prepare_batch(&owner, &shared.block, &publication)
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Block(stage),
                                                PreparedContext::Block(owner, ctx),
                                            )
                                        }),
                                    Action::Files(files, mutation, check, allow_fallback) => {
                                        mutation
                                            .prepare_batch_with_fallback(
                                                pool,
                                                &files,
                                                &shared.files,
                                                &publication,
                                                check,
                                                allow_fallback,
                                            )
                                            .map(|(stage, ctx)| {
                                                (
                                                    PreparedStage::Files(Box::new(stage)),
                                                    PreparedContext::Files(ctx),
                                                )
                                            })
                                    }
                                    Action::Put(mutation, epoch) => mutation
                                        .prepare_batch(
                                            pool,
                                            &shared.objects,
                                            &publication,
                                            survivor_count,
                                            epoch,
                                        )
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Put(Box::new(stage)),
                                                PreparedContext::Put(ctx),
                                            )
                                        }),
                                    Action::StripeManifest(manifest, expected_epoch) => shared
                                        .manifests
                                        .prepare_batch(&manifest, expected_epoch)
                                        .map(|(stage, ctx)| {
                                            (
                                                PreparedStage::Manifest(Box::new(stage)),
                                                PreparedContext::Manifest(ctx),
                                            )
                                        }),
                                    _ => Err(Error::Corruption(
                                        "approval command and reservation differ".into(),
                                    )),
                                })
                            });
                            match prepared {
                                Ok((stage, ctx)) => {
                                    if survivor_count == 0 {
                                        batch_class = class;
                                    }
                                    stages[survivor_count] = Some(stage);
                                    contexts[survivor_count] = Some(ctx);
                                    survivor_indices[survivor_count] = idx;
                                    survivor_count += 1;
                                }
                                Err(error) => {
                                    if matches!(error, Error::OutcomeUnknown(_)) {
                                        publication.fence();
                                    }
                                    outcomes[idx] = Some(Err(error));
                                }
                            }
                        }

                        // Phase 2: single lane group commit + projection for all survivors.
                        if survivor_count != 0 && publication.healthy().is_ok() {
                            let mut frame_storage: [[&[u8]; crate::blob::journal::MAX_FRAMES];
                                MAX_BATCH] = [[&[]; crate::blob::journal::MAX_FRAMES]; MAX_BATCH];
                            let mut records = Vec::with_capacity(survivor_count);
                            for ((s_idx, stage_slot), frame_buf) in stages[..survivor_count]
                                .iter_mut()
                                .enumerate()
                                .zip(frame_storage[..survivor_count].iter_mut())
                            {
                                let batch_index = survivor_indices[s_idx];
                                match stage_slot.as_mut().expect("prepared survivor stage") {
                                    PreparedStage::Block(stage) => {
                                        let (epoch, encoded, body) = stage.batch_parts();
                                        let frames: &[&[u8]] = if body.is_empty() {
                                            &[]
                                        } else {
                                            frame_buf[0] = body;
                                            &frame_buf[..1]
                                        };
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames,
                                        });
                                    }
                                    PreparedStage::Files(stage) => {
                                        let (epoch, encoded, body) = stage.batch_parts();
                                        frame_buf[0] = body;
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames: &frame_buf[..1],
                                        });
                                    }
                                    PreparedStage::Put(stage) => {
                                        let (epoch, encoded, descriptor, frames_iter) =
                                            stage.batch_parts();
                                        let mut frame_count = 0usize;
                                        for frame in frames_iter {
                                            frame_buf[frame_count] = frame;
                                            frame_count += 1;
                                        }
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor,
                                            frames: &frame_buf[..frame_count],
                                        });
                                    }
                                    PreparedStage::Manifest(stage) => {
                                        let (epoch, encoded, payload) = stage.batch_parts();
                                        frame_buf[0] = payload;
                                        records.push(BatchRecord {
                                            batch_index,
                                            epoch,
                                            encoded,
                                            descriptor: &[],
                                            frames: &frame_buf[..1],
                                        });
                                    }
                                }
                            }
                            let commit_result = io::with_class(batch_class, || {
                                let project_fn =
                                    |s_idx: usize,
                                     payload: volume::journal::approval::Payload<'_>,
                                     record: &volume::journal::Record| {
                                        match contexts[s_idx].as_mut().expect("survivor context") {
                                            PreparedContext::Block(_, ctx) => {
                                                ctx.project(&shared.block, payload, record)
                                            }
                                            PreparedContext::Files(ctx) => {
                                                ctx.project(&shared.files, payload, record)
                                            }
                                            PreparedContext::Put(ctx) => {
                                                ctx.project(&shared.objects, payload, record)
                                            }
                                            PreparedContext::Manifest(ctx) => {
                                                ctx.project(&shared.manifests, payload, record)
                                            }
                                        }
                                    };
                                if let Some((coord, term)) = active_quorum {
                                    // Snapshot contiguous payloads for quorum wire fan-out ONLY
                                    // when Tier 1 replication is active (zero overhead when None).
                                    let mut payload_bytes = 0usize;
                                    for rec in &records {
                                        payload_bytes =
                                            payload_bytes.saturating_add(rec.descriptor.len());
                                        for frame in rec.frames {
                                            payload_bytes =
                                                payload_bytes.saturating_add(frame.len());
                                        }
                                    }
                                    let _repl_mem = pool.store.reserve_memory(payload_bytes)?;
                                    let mut wire_payloads = Vec::with_capacity(records.len());
                                    for rec in &records {
                                        let mut buf = Vec::with_capacity(
                                            rec.descriptor.len()
                                                + rec.frames.iter().map(|f| f.len()).sum::<usize>(),
                                        );
                                        buf.extend_from_slice(rec.descriptor);
                                        for frame in rec.frames {
                                            buf.extend_from_slice(frame);
                                        }
                                        wire_payloads.push(Bytes::from(buf));
                                    }
                                    publication.commit_batch_replicated(
                                        term.get(),
                                        &mut records,
                                        |_lane, published| {
                                            let mut entries = Vec::with_capacity(published.len());
                                            for (record, payload) in
                                                published.iter().zip(wire_payloads)
                                            {
                                                let decision = Decision::decode(record)?;
                                                let (origin_incarnation, origin_sequence) =
                                                    decision.origin.ok_or_else(|| {
                                                        Error::Corruption(
                                                            "replicated decision missing origin"
                                                                .into(),
                                                        )
                                                    })?;
                                                entries.push(ReplicatedEntry {
                                                    order: decision.order,
                                                    epoch: decision.epoch,
                                                    origin_incarnation,
                                                    origin_sequence,
                                                    mutation: decision.mutation.to_vec(),
                                                    payload_hash: ChunkId(record.extent().hash()),
                                                    payload,
                                                });
                                            }
                                            coord.replicate_entries(entries)
                                        },
                                        project_fn,
                                    )
                                } else {
                                    publication.commit_batch(&mut records, project_fn)
                                }
                            });
                            drop(records);
                            match commit_result {
                                Ok(_) => {
                                    for (s_idx, &batch_index) in
                                        survivor_indices[..survivor_count].iter().enumerate()
                                    {
                                        let outcome = match contexts[s_idx]
                                            .take()
                                            .expect("committed survivor context")
                                        {
                                            PreparedContext::Block(owner, ctx) => {
                                                ctx.record_access(&owner);
                                                Ok(Outcome::Complete)
                                            }
                                            PreparedContext::Files(_)
                                            | PreparedContext::Manifest(_) => Ok(Outcome::Complete),
                                            PreparedContext::Put(mut ctx) => ctx
                                                .take_object()
                                                .map(|object| Outcome::Object(Box::new(object))),
                                        };
                                        outcomes[batch_index] = Some(outcome);
                                    }
                                }
                                Err(error) => {
                                    for &batch_index in &survivor_indices[..survivor_count] {
                                        outcomes[batch_index] =
                                            Some(Err(replicate_batch_error(&error)));
                                    }
                                }
                            }
                        } else if survivor_count != 0 {
                            let fence_error = publication
                                .healthy()
                                .expect_err("publication already fenced");
                            for &batch_index in &survivor_indices[..survivor_count] {
                                outcomes[batch_index] =
                                    Some(Err(replicate_batch_error(&fence_error)));
                            }
                        }

                        let mut batch_outcomes = BatchOutcomes::new();
                        for idx in 0..count {
                            let receipt = receipts[idx].expect("batch item receipt");
                            let outcome = outcomes[idx].take().unwrap_or_else(|| {
                                Err(Error::OutcomeUnknown(
                                    "approval batch item did not settle".into(),
                                ))
                            });
                            batch_outcomes.push((receipt, outcome));
                        }
                        batch_outcomes
                    }
                }
            })
        }));
        let result = match result {
            Ok(Ok(Some(outcomes))) => {
                let settled = outcomes.len();
                let mut uncertain = false;
                for (idx, (_, outcome)) in outcomes.into_iter().enumerate() {
                    uncertain |= matches!(outcome, Err(Error::OutcomeUnknown(_)));
                    if let Some(reply) = replies[idx].take() {
                        let _ = reply.sender.send(outcome);
                    }
                }
                if uncertain {
                    self.reject_fenced();
                } else {
                    self.maybe_notify_checkpoint();
                }
                return Ok(settled);
            }
            Ok(Ok(None)) => {
                self.maybe_notify_checkpoint();
                return Ok(0);
            }
            Ok(Err(error)) => error,
            Err(panic) => {
                self.reject_fenced();
                resume_unwind(panic);
            }
        };
        self.reject_fenced();
        Err(result)
    }

    fn reject_fenced(&self) {
        self.bound.shared.executor.reject_undispatched(|job| {
            let _ = job.reply.sender.send(Err(Error::Conflict(
                "request did not reach approval before its Store was fenced".into(),
            )));
        });
        self.notify_checkpoint();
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
        if let Some(coord) = self.quorum.get() {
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

    fn count_manifests(&self) -> Result<u64> {
        self.count_stripe_manifests()
    }
}

fn replicate_batch_error(error: &Error) -> Error {
    match error {
        Error::OutcomeUnknown(message) => Error::OutcomeUnknown(message.clone()),
        Error::Conflict(message) => Error::Conflict(message.clone()),
        Error::ResourceExhausted(message) => Error::ResourceExhausted(message.clone()),
        Error::Corruption(message) => Error::Corruption(message.clone()),
        Error::InvalidArgument(message) => Error::InvalidArgument(message),
        Error::NotFound => Error::NotFound,
        Error::Unauthorized => Error::Unauthorized,
        Error::Io(io_err) => Error::Io(std::io::Error::new(io_err.kind(), io_err.to_string())),
        other => Error::OutcomeUnknown(other.to_string()),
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

pub(super) struct Pending<'a> {
    runtime: &'a Runtime,
    receipt: Option<Receipt>,
    trace: Option<Arc<Trace>>,
    credit: Option<Credit>,
    memory: Option<MemoryLease>,
}

impl Pending<'_> {
    pub(super) fn submit(mut self, action: Action, validator_bytes: usize) -> Result<Completion> {
        let (sender, receiver) = oneshot::channel();
        let mut memory = self.memory.take().expect("pending request has memory");
        memory.resize(memory.bytes().saturating_add(validator_bytes))?;
        let trace = self.trace.take();
        let queued = trace.as_ref().map(|trace| trace.span(Stage::ApprovalQueue));
        let envelope = Job {
            action,
            trace,
            queued,
            reply: Reply {
                sender,
                _credit: self.credit.take(),
                _memory: memory,
            },
        };
        let executor = &self.runtime.bound.shared.executor;
        let receipt = self.receipt.expect("pending request has receipt");
        if matches!(
            envelope.action,
            Action::Flush(..) | Action::Control(..) | Action::FileCommit(..)
        ) {
            executor.barrier(receipt, envelope)?;
        } else {
            executor.prepared(receipt, envelope)?;
        }
        self.receipt = None;
        Ok(Completion(receiver))
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(receipt) = self.receipt {
            let _ = self.runtime.bound.shared.executor.cancel(receipt);
        }
    }
}

pub struct Completion(oneshot::Receiver<Result<Outcome>>);

impl Completion {
    pub async fn wait(self) -> Result<Outcome> {
        self.0.await.map_err(|_| result_lost())?
    }

    pub(crate) fn blocking_wait_raw(self) -> Result<Outcome> {
        self.0.blocking_recv().map_err(|_| result_lost())?
    }

    pub(crate) fn blocking_wait(self) -> Result<()> {
        match self.blocking_wait_raw()? {
            Outcome::Complete => Ok(()),
            Outcome::Object(_) => Err(Error::Corruption(
                "unexpected S3 response for non-object request".into(),
            )),
        }
    }

    pub(crate) fn blocking_wait_object(self) -> Result<ObjectInfo> {
        match self.blocking_wait_raw()? {
            Outcome::Object(object) => Ok(*object),
            Outcome::Complete => Err(Error::Corruption(
                "unexpected non-object response for S3 request".into(),
            )),
        }
    }
}

fn result_lost() -> Error {
    Error::OutcomeUnknown("shared approval worker did not return an outcome".into())
}

pub struct FileWrite<'a> {
    pending: Pending<'a>,
    request: files::Request,
    files: Arc<Files>,
}

impl FileWrite<'_> {
    pub fn submit(
        self,
        body: Bytes,
        check: impl Fn(&Attributes) -> filesystem::model::Result<()> + Send + 'static,
    ) -> Result<Completion> {
        let validator_bytes = size_of_val(&check);
        self.pending.submit(
            Action::Files(
                self.files,
                Box::new(self.request.prepare(body)?),
                Box::new(check),
                false,
            ),
            validator_bytes,
        )
    }
}

pub struct Put<'a> {
    pending: Pending<'a>,
    request: s3::Request,
}

impl Put<'_> {
    pub fn submit(
        self,
        body: &Bytes,
        epoch: impl FnOnce() -> Result<u64> + Send + 'static,
    ) -> Result<Completion> {
        let mutation = self
            .request
            .prepare(&self.pending.runtime.bound.pool, body)?;
        let validator_bytes = size_of_val(&epoch);
        self.pending.submit(
            Action::Put(Box::new(mutation), Box::new(epoch)),
            validator_bytes,
        )
    }
}

/// The Block RPC worker retains its request credit over this synchronous call.
pub struct Block {
    runtime: Arc<Runtime>,
    owner: Arc<block::NativeBlockShard>,
}

pub struct BlockWrite<'a> {
    block: &'a Block,
    pending: Pending<'a>,
    request: block::approval::Request,
}

impl BlockWrite<'_> {
    pub fn submit(self, body: Bytes) -> Result<Completion> {
        self.block.submit(self.pending, self.request, Some(body))
    }
}

impl Block {
    pub fn with_cold_storage(self, config: block::ColdConfig) -> Result<Self> {
        let owner = Arc::try_unwrap(self.owner)
            .map_err(|_| Error::Conflict("Block owner is already shared".into()))?;
        Ok(Self {
            runtime: self.runtime,
            owner: Arc::new(owner.with_cold_storage(config)?),
        })
    }

    pub fn cold_stats(&self) -> Option<block::ColdStats> {
        self.owner.cold_stats()
    }

    pub fn with_standalone_attachment_recovery(self) -> Self {
        self.owner.enable_standalone_attachment_recovery();
        self
    }

    pub(crate) fn native(&self) -> &Arc<block::NativeBlockShard> {
        &self.owner
    }

    pub(crate) fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn prepare_owned_cow_relocation(
        self: &Arc<Self>,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<block::CowRelocation<'static>> {
        block::CowRelocation::prepare_shared(
            self.owner.clone(),
            self.runtime.clone(),
            target,
            access,
        )
    }

    pub fn admit_write(
        &self,
        access: Access,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<BlockWrite<'_>> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), Some(credit), 0)?;
        Ok(BlockWrite {
            block: self,
            pending,
            request,
        })
    }

    fn submit(
        &self,
        pending: Pending<'_>,
        request: block::approval::Request,
        body: Option<Bytes>,
    ) -> Result<Completion> {
        let mutation = request.prepare(&self.owner, body)?;
        pending.submit(Action::Block(self.owner.clone(), mutation), 0)
    }
}

impl BlockOwner for Block {
    fn max_io_bytes(&self) -> usize {
        self.owner.max_io_bytes()
    }

    fn has_background_checkpoint(&self) -> bool {
        self.owner.has_background_checkpoint()
    }

    fn background_checkpoint_interval(&self) -> Option<Duration> {
        self.owner.background_checkpoint_interval()
    }

    fn checkpoint_background(&self) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.checkpoint_background()
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.runtime.bound.shared.executor.require_healthy()?;
        self.runtime
            .bound
            .shared
            .block
            .read(&self.owner, access, offset, output)
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, input.len())?;
        self.submit(pending, request, Some(Bytes::copy_from_slice(input)))?
            .blocking_wait()
    }

    fn write_buffered(&self, access: Access, offset: u64, input: Bytes) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, Some(input))?.blocking_wait()
    }

    /// Single durable round-trip using a volume-wide footprint so any earlier
    /// in-flight writes on other ranges of this volume settle before this write
    /// is published and acknowledged.
    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self
            .runtime
            .admit(block::approval::barrier(access), None, input.len())?;
        self.submit(pending, request, Some(Bytes::copy_from_slice(input)))?
            .blocking_wait()
    }

    fn write_buffered_and_flush(&self, access: Access, offset: u64, input: Bytes) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self
            .runtime
            .admit(block::approval::barrier(access), None, 0)?;
        self.submit(pending, request, Some(input))?.blocking_wait()
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, None)?.blocking_wait()
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.runtime
            .admit(block::approval::barrier(access), None, 0)?
            .submit(Action::Flush(self.owner.clone(), access), 0)?
            .blocking_wait()
    }
}

impl Block {
    fn control(&self, volume: VolumeId, epoch: OwnerEpoch, control: Control) -> Result<()> {
        self.runtime
            .admit(
                block::approval::volume_barrier(self.owner.shard(), volume),
                None,
                0,
            )?
            .submit(
                Action::Control(self.owner.clone(), volume, epoch, control),
                0,
            )?
            .blocking_wait()
    }
}

impl BlockAdmin for Block {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }

    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }

    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }

    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.owner.supports_attachment_capacity_recovery()
    }

    fn recover_attachment_capacity(&self) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.recover_attachment_capacity()
    }

    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.control(volume, epoch, Control::Create(bytes))
    }

    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Grant(attachment))
    }

    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Revoke(attachment))
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.control(volume, epoch, Control::Delete)
    }

    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.verify_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(self.owner.shard(), volume))?;
        self.owner
            .activate_relocation(volume, epoch, proof, attachment)
    }
}

impl BlockImport for Block {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        self.runtime.require_healthy()?;
        let shard = self.owner.shard();
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(shard, import.volume))?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .block
                .has_pending_volume(shard, import.volume)
        })?;
        self.owner.begin_import(import, resume)
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        self.runtime.require_healthy()?;
        self.owner.import_rows(import, revision, after)
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.import_batch(import, revision, sequence, changes)
    }

    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner
            .import_reserved_batch(import, revision, sequence, changes)
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.runtime.require_healthy()?;
        self.owner.check_import(import, revision, sequence)
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.runtime.require_healthy()?;
        let shard = self.owner.shard();
        let _barrier = self
            .runtime
            .enter_barrier(block::approval::volume_barrier(shard, import.volume))?;
        self.runtime.settle_pending(|| {
            self.runtime
                .bound
                .shared
                .block
                .has_pending_volume(shard, import.volume)
        })?;
        self.owner.publish_import(import, revision, sequence)
    }
}

#[cfg(test)]
mod tests;
