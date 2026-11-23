//! Durable Files journal binding, approval, and replay.
use super::{
    Pool,
    files_write::{self, ApprovedGroup, FileWrite},
    format::{FORMAT_KEY, PoolFormat},
};
use filesystem::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, BLOCK_BYTES, JournalAccess,
    JournalApproval, JournalGroupApproval, MAX_JOURNAL_OVERWRITES,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{
    io::Write,
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use volume::{
    Address, Limits, Snapshot, Store, budget::MemoryLease, device::Group, journal::Shard,
};

const SHARD: u16 = 5;
const BINDING_KEY: &[u8] = b"\x80pool/files-journal-binding";
const REPLAY_BATCH: u64 = MAX_JOURNAL_OVERWRITES as u64;
const MIN_ONLINE_MEMORY_BYTES: usize = 24 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Binding {
    dataset: DatasetId,
    export: [u8; 16],
}

impl Binding {
    fn encode(self, instance: Option<u128>) -> ([u8; 40], usize) {
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(&self.dataset.0.to_be_bytes());
        bytes[8..24].copy_from_slice(&self.export);
        let length = match instance {
            Some(instance) => {
                bytes[24..].copy_from_slice(&instance.to_be_bytes());
                40
            }
            None => 24,
        };
        (bytes, length)
    }

    fn decode(bytes: &[u8]) -> Result<(Self, Option<u128>)> {
        let invalid = || Error::Corruption("invalid Files journal binding".into());
        let instance = match bytes.len() {
            24 => None,
            40 => {
                let instance = u128::from_be_bytes(bytes[24..].try_into().unwrap());
                if instance == 0 {
                    return Err(invalid());
                }
                Some(instance)
            }
            _ => return Err(invalid()),
        };
        Ok((
            Self {
                dataset: DatasetId(u64::from_be_bytes(bytes[..8].try_into().unwrap())),
                export: bytes[8..24].try_into().unwrap(),
            },
            instance,
        ))
    }
}

fn sidecar(pool: &Pool) -> Result<PathBuf> {
    pool.control_image_sidecar_path(
        ".files-journal",
        "Files journal requires a regular control image",
    )
}

fn current_binding(pool: &Pool, dataset: DatasetId) -> Result<Binding> {
    if dataset == crate::SYSTEM_DATASET {
        return Err(Error::InvalidArgument(
            "dataset is reserved for protocol state",
        ));
    }
    let record = pool.store.get(&crate::filesystem::catalogue_key(dataset))?;
    if !crate::filesystem::read_registration(record.as_deref())? {
        return Err(Error::NotFound);
    }
    let database = kv::Database::raw(pool.store.clone(), &crate::filesystem::namespace(dataset))?;
    let export = filesystem::read_export_identity(&database, dataset)
        .map_err(|e| Error::Backend(Box::new(e)))?;
    Ok(Binding { dataset, export })
}

pub(super) struct FilesJournal {
    binding: Binding,
    store: Arc<Store>,
    projection: Mutex<Projection>,
    capacity_changed: Condvar,
    _projection_memory: MemoryLease,
    mutation: RwLock<()>,
    checkpoint: Mutex<()>,
    closing: AtomicBool,
    wake: OnceLock<Box<dyn Fn() + Send + Sync>>,
    blob: Arc<crate::blob::NativeBlob>,
    reuse_payload: AtomicBool,
    pub(super) shard: Shard,
    pub(super) replay_enabled: bool,
}

#[derive(Default)]
struct Projection {
    approvals: [Option<InstalledApproval>; MAX_JOURNAL_OVERWRITES],
    reused_approvals: u64,
    reused_groups: u64,
    // A waiting writer needs at least this much of the live prefix released earlier.
    pressure_at: Option<u64>,
    // Keep pending approvals intact while the checkpoint lacks an allocatable segment.
    checkpoint_out_of_space: bool,
}

#[derive(Clone)]
struct InstalledApproval {
    group: ApprovedGroup,
    batch: ApprovedBatch,
}

impl Projection {
    fn edits(&self) -> usize {
        self.approvals
            .iter()
            .flatten()
            .map(|approval| approval.group.len())
            .sum()
    }

    fn available_edits(&self) -> usize {
        MAX_JOURNAL_OVERWRITES - self.edits()
    }

    fn request_checkpoint(&mut self) -> bool {
        let pressure = self.approvals[0]
            .as_ref()
            .map(|approval| approval.group.approved.sequence());
        let changed = self.pressure_at != pressure;
        self.pressure_at = pressure;
        changed
    }

    fn check_checkpoint_space(&self) -> Result<()> {
        if self.checkpoint_out_of_space {
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "Files checkpoint cannot allocate a segment",
            )
            .into());
        }
        Ok(())
    }
}

pub(super) fn open_bound(pool: &Pool, format: PoolFormat) -> Result<Option<Arc<FilesJournal>>> {
    let raw = pool.store.get(BINDING_KEY)?;
    let raw = match (format.files_bound(), raw) {
        (false, None) => return Ok(None),
        (true, Some(raw)) => raw,
        _ => {
            return Err(Error::Corruption(
                "Files journal role and Pool format differ".into(),
            ));
        }
    };
    let (binding, directory) = bound_directory(pool, &raw)?;
    if current_binding(pool, binding.dataset)? != binding {
        return Err(Error::Corruption(
            "Files journal export identity differs".into(),
        ));
    }
    let shard = Shard::open_with_frame_verifier(
        &directory,
        pool.store.clone(),
        SHARD,
        files_write::verify_group_frames,
    )?;
    if !shard.is_segmented() || (!format.files_replay() && !shard.is_unused()) {
        return Err(Error::Corruption(
            "Files journal binding format requires an unused segmented shard".into(),
        ));
    }
    let projection_memory = pool.store.reserve_memory(size_of::<Projection>())?;
    Ok(Some(Arc::new(FilesJournal {
        binding,
        store: pool.store.clone(),
        projection: Mutex::new(Projection::default()),
        capacity_changed: Condvar::new(),
        _projection_memory: projection_memory,
        mutation: RwLock::new(()),
        checkpoint: Mutex::new(()),
        closing: AtomicBool::new(false),
        wake: OnceLock::new(),
        blob: pool.blob.clone(),
        reuse_payload: AtomicBool::new(false),
        shard,
        replay_enabled: format.files_replay(),
    })))
}

fn bound_directory(pool: &Pool, raw: &[u8]) -> Result<(Binding, PathBuf)> {
    let (binding, instance) = Binding::decode(raw)?;
    let mut directory = sidecar(pool)?;
    if let Some(instance) = instance {
        directory = Shard::instance_directory(&directory, instance);
    }
    Ok((binding, directory))
}

/// Register the immutable canonical payload addresses of a settled Files log.
pub(super) fn attach_checkpointed_payload(pool: &Pool) -> Result<()> {
    let raw = pool
        .store
        .get(BINDING_KEY)?
        .ok_or_else(|| Error::Corruption("retained Files payload binding missing".into()))?;
    let (_, directory) = bound_directory(pool, &raw)?;
    let shard = Shard::open_checkpointed(
        &directory,
        pool.store.clone(),
        SHARD,
        files_write::verify_group_frames,
    )?;
    if !shard.is_segmented() {
        return Err(Error::Corruption(
            "retained Files payload is not segmented".into(),
        ));
    }
    Ok(())
}

pub(super) struct RawBlock {
    pub(super) address: Address,
    pub(super) hash: ChunkId,
    pub(super) _memory: MemoryLease,
}

impl ApprovedPayload for RawBlock {
    fn copy_range(
        &self,
        snapshot: &Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let mut block = [0; BLOCK_BYTES];
        snapshot.read_bytes(self.address, &mut block)?;
        if ChunkId::from_bytes(&block) != self.hash {
            return Err(Error::Corruption(
                "approved Files payload digest differs".into(),
            ));
        }
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= BLOCK_BYTES as u64)
            .ok_or_else(|| Error::Corruption("approved Files read exceeds payload".into()))?;
        output.write_all(&block[offset as usize..end as usize])?;
        Ok(())
    }
}

struct ExistingBlock {
    blob: Arc<crate::blob::NativeBlob>,
    receipt: PreparedReceipt,
    _memory: MemoryLease,
}

impl ApprovedPayload for ExistingBlock {
    fn copy_range(
        &self,
        snapshot: &Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.blob
            .read_range_at(snapshot, &self.receipt, offset, length, output)
    }

    fn reused_receipt(&self) -> Option<&PreparedReceipt> {
        Some(&self.receipt)
    }
}

struct ExactBody<'a> {
    rest: &'a [u8],
    equal: bool,
}

impl std::io::Write for ExactBody<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let (from, rest) = self
            .rest
            .split_at_checked(data.len())
            .ok_or_else(|| std::io::Error::other("Files reusable block exceeds declared length"))?;
        self.equal &= data == from;
        self.rest = rest;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn projection_error() -> Error {
    Error::Corruption("Files journal projection lock poisoned".into())
}

fn mutation_error<T>(error: TryLockError<T>) -> Error {
    match error {
        TryLockError::WouldBlock => Error::ResourceExhausted("Files mutation gate is busy".into()),
        TryLockError::Poisoned(_) => Error::Corruption("Files mutation gate is poisoned".into()),
    }
}

fn trace_approval_refusal(reason: &str, edits: usize) {
    if model::io::trace::joint_cow_probe_enabled() {
        eprintln!("files_admission_refusal reason={reason} edits={edits}");
    }
}

impl JournalAccess for FilesJournal {
    fn capture(&self) -> Result<(Snapshot, Option<ApprovedView>)> {
        let (snapshot, pending) = {
            let projection = self.projection.lock().map_err(|_| projection_error())?;
            self.shard.healthy()?;
            let snapshot = self.store.snapshot()?;
            let pending = projection.approvals.each_ref().map(|slot| {
                slot.as_ref()
                    .map(|approval| (approval.group.approved.sequence(), approval.batch.clone()))
            });
            (snapshot, pending)
        };
        if pending[0].is_none() {
            return Ok((snapshot, None));
        }
        let cut = self.shard.checkpoint_sequence(&snapshot)?;
        let batches = pending.map(|entry| {
            entry
                .filter(|(sequence, _)| *sequence > cut)
                .map(|(_, batch)| batch)
        });
        Ok((snapshot, ApprovedView::new(batches)))
    }

    fn admit_cow(&self) -> Result<RwLockReadGuard<'_, ()>> {
        let guard = self.mutation.try_read().map_err(mutation_error)?;
        if self.closing.load(Ordering::Acquire) || self.shard.has_pending()? {
            return Err(Error::ResourceExhausted(
                "Files mutation requires an open, checkpointed journal".into(),
            ));
        }
        Ok(guard)
    }

    fn max_group_blocks(&self) -> Option<usize> {
        if self.wake.get().is_none() || self.closing.load(Ordering::Acquire) {
            return None;
        }
        let limit = self.group_block_limit();
        (limit >= 2).then_some(limit)
    }

    fn wait_for_capacity(&self, edits: usize, timeout: Duration) -> Result<Option<bool>> {
        if !(1..=MAX_JOURNAL_OVERWRITES).contains(&edits) {
            return Err(Error::InvalidArgument(
                "Files journal wait edit count outside bound",
            ));
        }
        let Some(wake) = self.wake.get().filter(|_| !timeout.is_zero()) else {
            return Ok(None);
        };
        let started = Instant::now();
        let mut waited = None::<Duration>;
        let result = (|| {
            let mut projection = self.projection.lock().map_err(|_| projection_error())?;
            loop {
                self.approval_health()?;
                if self.closing.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted(
                        "Files mutation admission is closed".into(),
                    ));
                }
                let wait_for_mutation = edits <= projection.available_edits();
                if wait_for_mutation {
                    // This is a hint before protocol execution admission.
                    // Do not hold either lock while probing the other.
                    drop(projection);
                    match self.exclusive() {
                        Ok(_guard) if !self.closing.load(Ordering::Acquire) => {
                            return Ok(Some(true));
                        }
                        Ok(_) | Err(Error::ResourceExhausted(_)) => {}
                        Err(error) => return Err(error),
                    }
                    projection = self.projection.lock().map_err(|_| projection_error())?;
                    if self.closing.load(Ordering::Acquire) {
                        continue;
                    }
                } else {
                    projection.check_checkpoint_space()?;
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return Ok(Some(false));
                }
                if !wait_for_mutation && projection.request_checkpoint() {
                    drop(projection);
                    wake();
                    projection = self.projection.lock().map_err(|_| projection_error())?;
                    continue;
                }
                // Mutation guards do not signal the projection Condvar on
                // release. Recheck briefly only while that gate is contended.
                let remaining = if wait_for_mutation {
                    remaining.min(Duration::from_millis(1))
                } else {
                    remaining
                };
                let waiting = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
                let resumed = self.capacity_changed.wait_timeout(projection, remaining);
                if let Some(waiting) = waiting {
                    *waited.get_or_insert_default() += waiting.elapsed();
                }
                (projection, _) = resumed.map_err(|_| projection_error())?;
            }
        })();
        if let Some(waited) = waited {
            eprintln!(
                "files_capacity_wait waited_ns={} ready={}",
                waited.as_nanos(),
                u8::from(matches!(result, Ok(Some(true))))
            );
        }
        // Projection capacity and journal append slots are independent. The
        // projection guard is already released before the advisory slot wait.
        if matches!(result, Ok(Some(true))) {
            if let Some(available) = self
                .store
                .wait_for_local_journal_capacity(timeout.saturating_sub(started.elapsed()))?
            {
                return Ok(Some(available));
            }
        }
        result
    }

    fn try_approve(
        &self,
        bytes: &[u8; BLOCK_BYTES],
        prepare: &mut dyn FnMut() -> filesystem::model::Result<Option<JournalApproval>>,
    ) -> filesystem::model::Result<bool> {
        self.approve_online(|| {
            self.approve_with(bytes, prepare, || Ok(()))
                .map(|approval| approval.is_some())
        })
    }

    fn reuse_matching_blocks(&self) -> bool {
        self.reuse_payload.load(Ordering::Relaxed)
    }

    fn try_approve_group(
        &self,
        blocks: &[&[u8; BLOCK_BYTES]],
        prepare: &mut dyn FnMut() -> filesystem::model::Result<Option<JournalGroupApproval>>,
    ) -> filesystem::model::Result<bool> {
        self.approve_online(|| {
            if !(2..=self.group_block_limit()).contains(&blocks.len()) {
                return Ok(false);
            }
            let _mutation = self.admit_approval(blocks.len())?;
            let Some(JournalGroupApproval { overwrites, reuse }) = prepare()? else {
                return Ok(false);
            };
            let mut memory = [const { None }; MAX_JOURNAL_OVERWRITES];
            let memory = &mut memory[..blocks.len()];
            for slot in memory.iter_mut() {
                *slot = Some(self.reserve_projection()?);
            }
            let install = |group| {
                self.install_projection(group, memory.iter_mut().map(|slot| slot.take().unwrap()))
            };
            let overwrites = &overwrites[..blocks.len()];
            let mut reused = std::array::from_fn::<_, MAX_JOURNAL_OVERWRITES, _>(|_| None);
            if let Some((snapshot, candidates)) = reuse {
                for ((receipt, candidate), bytes) in reused.iter_mut().zip(candidates).zip(blocks) {
                    if let Some(candidate) = candidate
                        && self.matches_existing_block(&snapshot, &candidate, bytes)?
                    {
                        *receipt = Some(candidate);
                    }
                }
            }
            if reused.iter().any(Option::is_some) {
                files_write::append_group_reusing(
                    &self.shard,
                    overwrites,
                    blocks,
                    &reused[..blocks.len()],
                    install,
                )?;
            } else {
                files_write::append_group(&self.shard, overwrites, blocks, install)?;
            }
            Ok(true)
        })
    }
}

impl FilesJournal {
    fn group_block_limit(&self) -> usize {
        (self.store.limits().max_transfer_bytes / BLOCK_BYTES).min(MAX_JOURNAL_OVERWRITES)
    }

    fn approve_online(
        &self,
        approve: impl FnOnce() -> filesystem::model::Result<bool>,
    ) -> filesystem::model::Result<bool> {
        let Some(wake) = self.wake.get() else {
            return Ok(false);
        };
        let result = approve().and_then(|approved| {
            if approved {
                self.approval_health()?;
            }
            Ok(approved)
        });
        if matches!(result, Ok(true))
            || self.approval_health().is_err()
            || matches!(
                &result,
                Err(filesystem::model::Error::Storage(Error::ResourceExhausted(
                    _
                )))
            ) && self
                .projection
                .lock()
                .is_ok_and(|projection| projection.pressure_at.is_some())
        {
            wake();
        }
        result
    }

    fn approval_health(&self) -> Result<()> {
        if self.store.is_fenced() {
            return Err(Error::OutcomeUnknown(
                "Files checkpoint Store is fenced; reopen".into(),
            ));
        }
        self.shard.healthy()
    }

    fn validate_online(&self) -> Result<()> {
        let supported = Limits::default();
        let limits = self.store.limits();
        if !self.replay_enabled
            || limits.memory_bytes < MIN_ONLINE_MEMORY_BYTES
            || !supported.write_limit().fits(limits.write_limit())
            || limits.max_transfer_bytes < BLOCK_BYTES
        {
            return Err(Error::InvalidArgument(
                "online Files writes require the replay format and standard replay budget",
            ));
        }
        Ok(())
    }

    pub(super) fn set_waker(&self, wake: impl Fn() + Send + Sync + 'static) -> Result<()> {
        self.validate_online()?;
        self.wake
            .set(Box::new(wake))
            .map_err(|_| Error::Conflict("Files checkpoint waker is already installed".into()))
    }

    pub(super) fn checkpoint_ready(&self) -> Result<bool> {
        let projection = self.projection.lock().map_err(|_| projection_error())?;
        self.approval_health()?;
        Ok(projection.approvals[0].is_some())
    }

    pub(super) fn checkpoint_due(&self) -> Result<bool> {
        let projection = self.projection.lock().map_err(|_| projection_error())?;
        self.approval_health()?;
        Ok(projection.pressure_at.is_some() || projection.edits() == MAX_JOURNAL_OVERWRITES)
    }

    pub(super) fn dataset(&self) -> DatasetId {
        self.binding.dataset
    }

    fn exclusive(&self) -> Result<RwLockWriteGuard<'_, ()>> {
        self.mutation.try_write().map_err(mutation_error)
    }

    pub(super) fn close_admission(&self, timeout: Duration) -> Result<()> {
        {
            let _projection = self.projection.lock().map_err(|_| projection_error())?;
            self.closing.store(true, Ordering::Release);
        }
        self.capacity_changed.notify_all();
        let started = Instant::now();
        loop {
            match self.exclusive() {
                Ok(_mutation) => return Ok(()),
                Err(Error::ResourceExhausted(_)) => {
                    let remaining = timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return Err(Error::ResourceExhausted(
                            "Files mutations did not drain before the deadline".into(),
                        ));
                    }
                    std::thread::sleep(remaining.min(Duration::from_millis(1)));
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn approve(
        &self,
        files: &super::Files,
        inode: u64,
        offset: u64,
        bytes: &[u8; BLOCK_BYTES],
        activate: impl FnOnce() -> Result<()>,
    ) -> Result<filesystem::JournalBlockEdit> {
        self.approve_with(
            bytes,
            || {
                files
                    .describe_journal_overwrite(inode, offset)
                    .map(|overwrite| {
                        Some(JournalApproval {
                            edit: overwrite,
                            reuse: None,
                        })
                    })
            },
            activate,
        )
        .map_err(file_error)?
        .ok_or(Error::InvalidArgument("ineligible Files journal overwrite"))
    }

    fn admit_approval(&self, edits: usize) -> Result<RwLockWriteGuard<'_, ()>> {
        let mutation = self.exclusive().inspect_err(|error| {
            if matches!(error, Error::ResourceExhausted(_)) {
                trace_approval_refusal("mutation", edits);
            }
        })?;
        self.approval_health()?;
        if self.closing.load(Ordering::Acquire) {
            trace_approval_refusal("closing", edits);
            return Err(Error::ResourceExhausted(
                "Files mutation admission is closed".into(),
            ));
        }
        let mut projection = self.projection.lock().map_err(|_| projection_error())?;
        let available = projection.available_edits();
        if edits > available {
            projection.check_checkpoint_space()?;
            projection.request_checkpoint();
            drop(projection);
            trace_approval_refusal("capacity", edits);
            return Err(Error::ResourceExhausted(
                "Files journal projection is occupied".into(),
            ));
        }
        drop(projection);
        if available == MAX_JOURNAL_OVERWRITES && self.shard.has_pending()? {
            trace_approval_refusal("unprojected", edits);
            return Err(Error::ResourceExhausted(
                "Files journal has an unprojected approval".into(),
            ));
        }
        Ok(mutation)
    }

    fn reserve_projection(&self) -> Result<MemoryLease> {
        self.store
            .reserve_memory(size_of::<RawBlock>().max(size_of::<ExistingBlock>()) + 128)
    }

    fn install_projection(
        &self,
        group: ApprovedGroup,
        memory: impl ExactSizeIterator<Item = MemoryLease>,
    ) -> Result<()> {
        if group.len() != memory.len() {
            return Err(Error::Corruption(
                "Files approval projection reservations differ".into(),
            ));
        }
        let extent = group.approved.extent();
        let batch = group
            .edits()
            .zip(memory)
            .map(|(edit, memory)| {
                let payload: Arc<dyn ApprovedPayload> =
                    if let Some(operation) = edit.reused_operation {
                        Arc::new(ExistingBlock {
                            blob: self.blob.clone(),
                            receipt: PreparedReceipt {
                                dataset_id: self.binding.dataset,
                                operation_id: operation,
                                content_hash: edit.hash,
                                logical_bytes: BLOCK_BYTES as u64,
                            },
                            _memory: memory,
                        })
                    } else {
                        Arc::new(RawBlock {
                            address: self.shard.segment_address(
                                extent,
                                edit.payload_offset,
                                BLOCK_BYTES,
                            )?,
                            hash: edit.hash,
                            _memory: memory,
                        })
                    };
                Ok(ApprovedEdit::block(edit.write.edit, payload))
            })
            .collect::<Result<ApprovedBatch>>()?;
        let mut projection = self.projection.lock().map_err(|_| projection_error())?;
        let slot = projection
            .approvals
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or_else(|| Error::Corruption("Files approval projection is full".into()))?;
        *slot = Some(InstalledApproval { group, batch });
        let reused = group
            .edits()
            .filter(|edit| edit.reused_operation.is_some())
            .count();
        projection.reused_approvals += reused as u64;
        projection.reused_groups += u64::from(reused > 1 && reused == group.len());
        Ok(())
    }

    fn approve_with(
        &self,
        bytes: &[u8; BLOCK_BYTES],
        prepare: impl FnOnce() -> filesystem::model::Result<Option<JournalApproval>>,
        activate: impl FnOnce() -> Result<()>,
    ) -> filesystem::model::Result<Option<filesystem::JournalBlockEdit>> {
        let _mutation = self.admit_approval(1)?;
        let Some(JournalApproval { edit, reuse }) = prepare()? else {
            return Ok(None);
        };
        let write = FileWrite {
            edit,
            operation: OperationId(self.shard.next_operation_id()?),
        };
        write.validate()?;
        let memory = self.reserve_projection()?;
        activate()?;
        if let Some((receipt, snapshot)) = reuse {
            let matches = self.matches_existing_block(&snapshot, &receipt, bytes)?;
            drop(snapshot);
            if matches {
                files_write::append_reused(&self.shard, write, &receipt, |group| {
                    self.install_projection(group, std::iter::once(memory))
                })?;
                return Ok(Some(edit));
            }
        }
        files_write::append(&self.shard, write, bytes, |record| {
            self.install_projection(ApprovedGroup::singleton(record), std::iter::once(memory))
        })?;
        Ok(Some(edit))
    }

    fn matches_existing_block(
        &self,
        snapshot: &Snapshot,
        receipt: &PreparedReceipt,
        bytes: &[u8; BLOCK_BYTES],
    ) -> Result<bool> {
        if receipt.content_hash != ChunkId::from_bytes(bytes) {
            return Ok(false);
        }
        let mut expected = ExactBody {
            rest: bytes,
            equal: true,
        };
        match self
            .blob
            .read_range_at(snapshot, receipt, 0, BLOCK_BYTES as u64, &mut expected)
        {
            Ok(()) => Ok(expected.equal && expected.rest.is_empty()),
            Err(Error::ResourceExhausted(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(super) fn replay(&self, pool: &Pool) -> Result<()> {
        self.replay_after_seal(pool, || {})
    }

    pub(super) fn replay_with_objects(
        &self,
        pool: &Pool,
        selection: crate::ObjectCheckpointSelection,
    ) -> Result<bool> {
        self.replay_prefix(pool, Some(selection), || {})
    }

    fn replay_after_seal(&self, pool: &Pool, sealed: impl FnOnce()) -> Result<()> {
        self.replay_prefix(pool, None, sealed).map(|_| ())
    }

    fn replay_prefix(
        &self,
        pool: &Pool,
        join_objects: Option<crate::ObjectCheckpointSelection>,
        sealed: impl FnOnce(),
    ) -> Result<bool> {
        if !self.replay_enabled || !self.shard.has_pending()? {
            return Ok(false);
        }
        let files = pool.filesystem_for_checkpoint(self.binding.dataset)?;
        // The installed prefix is sealed independently of append admission.
        let _checkpoint = self.checkpoint.try_lock().map_err(mutation_error)?;
        let _scratch = pool.store.reserve_memory(4096)?;
        let mut prefix = Vec::with_capacity(REPLAY_BATCH as usize);
        {
            let projection = self.projection.lock().map_err(|_| projection_error())?;
            if projection.approvals[0].is_none() && self.wake.get().is_some() {
                return Ok(false);
            }
            prefix.extend(
                projection
                    .approvals
                    .iter()
                    .flatten()
                    .map(|approval| approval.group),
            );
        }
        let live_prefix = !prefix.is_empty();
        sealed();
        let read_prefix = |prefix: &mut Vec<_>| {
            let mut remaining = MAX_JOURNAL_OVERWRITES;
            files_write::visit_pending_groups(&self.shard, REPLAY_BATCH, |record| {
                if record.len() <= remaining {
                    remaining -= record.len();
                    prefix.push(record);
                } else {
                    remaining = 0;
                }
                Ok(())
            })
        };
        if !live_prefix {
            read_prefix(&mut prefix)?;
        }
        while !prefix.is_empty() {
            let started = model::io::trace::joint_cow_probe_enabled().then(Instant::now);
            let prefix_at = started.map(|_| model::io::trace::monotonic_ns());
            let count = prefix.iter().map(files_write::ApprovedGroup::len).sum();
            let edits = || {
                prefix.iter().flat_map(|group| {
                    group
                        .edits()
                        .map(|edit| (group.approved.extent(), edit, edit.reused_operation))
                })
            };
            let mut writes = Vec::with_capacity(count);
            let mut reuse = [false; MAX_JOURNAL_OVERWRITES];
            let mut proof_ids = [0; MAX_JOURNAL_OVERWRITES];
            for (index, (_, edit, reused)) in edits().enumerate() {
                let w = edit.write;
                reuse[index] = reused.is_some();
                if proof_ids[..index].contains(&w.operation.0) {
                    return Err(Error::Corruption(
                        "journal Blob operation identity is occupied".into(),
                    ));
                }
                proof_ids[index] = w.operation.0;
                writes.push((
                    w.edit,
                    PreparedReceipt {
                        dataset_id: self.binding.dataset,
                        operation_id: reused.unwrap_or(w.operation),
                        content_hash: edit.hash,
                        logical_bytes: BLOCK_BYTES as u64,
                    },
                ));
            }
            let reuse = &reuse[..count];
            let mut encoded = Vec::with_capacity(count);
            let mut operations = Vec::with_capacity(count);
            let objects = pool.journal.get().zip(join_objects).filter(|_| live_prefix);
            let mut cost = self.shard.checkpoint_cost();
            if objects.is_some() {
                let (operations, bytes) = files
                    .journal_checkpoint_cost(&writes, reuse)
                    .map_err(file_error)?;
                cost = cost
                    + volume::budget::WriteCost { operations, bytes }
                    + crate::blob::journal::checkpoint_counter_cost(self.binding.dataset);
            }
            for (index, (extent, edit, reused)) in edits().enumerate() {
                if reused.is_some() {
                    continue;
                }
                if !filesystem::journal_edit_survives(&writes, index) {
                    if objects.is_some() {
                        // Shadowed writes still check their named Blob identity for collisions.
                        cost = cost
                            + crate::blob::journal::checkpoint_operation_identity_cost(
                                &writes[index].1,
                            );
                    }
                    continue;
                }
                let receipt = &writes[index].1;
                let resolve = |offset, bytes| {
                    self.shard
                        .segment_address(extent, edit.payload_offset + offset, bytes)
                };
                let frame = [crate::blob::journal::Frame::raw(
                    receipt.content_hash,
                    BLOCK_BYTES as u32,
                )];
                if objects.is_some() {
                    cost = cost + crate::blob::journal::checkpoint_cost(receipt, &frame);
                }
                encoded.push(pool.blob.restore_encoded(
                    receipt,
                    &frame,
                    |_, _| {
                        Err(Error::Corruption(
                            "Files journal replay requires direct payload".into(),
                        ))
                    },
                    Some(&resolve),
                )?);
                operations.push(receipt.operation_id);
            }
            let plans: Vec<_> = encoded.iter().collect();
            let proofs = crate::blob::ProjectionProofs::build(&self.store, &plans)
                .ok()
                .flatten();
            let prepared_nodes = files.prepare_journal_replay(&writes);
            let writer = std::cell::Cell::new(None);
            let prepare = |raw: &mut volume::Transaction<'_>| {
                Pool::check_files_move_with(self.binding.dataset, |key| raw.get_committed(key))?;
                if started.is_some() {
                    writer.set(Some((raw.generation(), model::io::trace::monotonic_ns())));
                }
                for (index, (_, receipt)) in writes.iter().enumerate() {
                    if !reuse[index] && !filesystem::journal_edit_survives(&writes, index) {
                        crate::blob::NativeBlob::check_named_operation(
                            raw,
                            receipt.dataset_id,
                            receipt.operation_id,
                        )?;
                    }
                }
                let prepared = if plans.is_empty() {
                    Vec::new()
                } else {
                    pool.blob
                        .prepare_files_encoded_in(raw, &plans, &operations, proofs.as_ref())?
                };
                if !reuse.contains(&true) {
                    return Ok(prepared);
                }
                let mut prepared = prepared.into_iter();
                writes
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| filesystem::journal_edit_survives(&writes, *index))
                    .map(|(index, (_, expected))| {
                        if reuse[index] {
                            Ok(expected.clone())
                        } else {
                            prepared.next().ok_or_else(|| {
                                Error::Corruption("Files journal receipt count differs".into())
                            })
                        }
                    })
                    .collect()
            };
            let prepared = started.map(|_| Instant::now());
            let mut joint = false;
            let reused_inodes = std::cell::Cell::new(false);
            let result = self.store.observe_files_checkpoint_io(|| {
                self.shard.checkpoint_prefix(
                    prefix[0].approved,
                    prefix.last().unwrap().approved,
                    |cut| {
                        if let Some((objects, selection)) = objects {
                            use crate::objects::journal::JointFiles;
                            let result = objects.checkpoint_step_with_files(
                                JointFiles {
                                    cost,
                                    selection,
                                    stage: &|raw| {
                                        let tx =
                                            files.adopt_journal_checkpoint(raw).map_err(file_error)?;
                                        let receipts = tx.with_native(prepare)?;
                                        let reused = files
                                            .stage_journal_edits(&tx, &writes, receipts, reuse, prepared_nodes.as_ref())
                                            .map_err(file_error)?;
                                        reused_inodes.set(reused);
                                        tx.with_native(cut)?;
                                        tx.into_staged_native()
                                    },
                                },
                                None,
                            );
                            match result {
                                Ok((count, true)) => {
                                    joint = true;
                                    if started.is_some() {
                                        eprintln!(
                                            "files_joint_checkpoint objects={count} files_records={} selection={selection:?}",
                                            prefix.len()
                                        );
                                    }
                                    return Ok(());
                                }
                                Ok((0, false)) => {}
                                Err(Error::ResourceExhausted(_)) if !pool.store.is_fenced() => {}
                                Err(error @ Error::ResourceExhausted(_)) => {
                                    return Err(Error::OutcomeUnknown(format!(
                                        "joint checkpoint fenced the Store: {error}"
                                    )));
                                }
                                Ok(_) => {
                                    return Err(Error::OutcomeUnknown(
                                        "joint checkpoint omitted the Files cut".into(),
                                    ));
                                }
                                Err(error) => return Err(error),
                            }
                        }
                        files
                            .replay_journal_edits(
                                &writes,
                                reuse,
                                prepared_nodes.as_ref(),
                                |tx| {
                                    tx.with_native(prepare)
                                        .map_err(filesystem::model::Error::from)
                                },
                                |tx| tx.with_native(cut).map_err(filesystem::model::Error::from),
                            )
                            .map(|reused| reused_inodes.set(reused))
                            .map_err(file_error)
                    },
                )
            });
            if let Err(error) = result {
                if error.is_segment_reserve_exhausted()
                    && let Ok(mut projection) = self.projection.lock()
                    && !projection.checkpoint_out_of_space
                {
                    projection.checkpoint_out_of_space = true;
                    drop(projection);
                    self.capacity_changed.notify_all();
                }
                return Err(error);
            }
            let through = prefix.last().unwrap().approved.sequence();
            let mut projection = self.projection.lock().map_err(|_| projection_error())?;
            projection.checkpoint_out_of_space = false;
            let remove = projection
                .approvals
                .iter()
                .take_while(|entry| {
                    entry
                        .as_ref()
                        .is_some_and(|approval| approval.group.approved.sequence() <= through)
                })
                .count();
            projection.approvals.rotate_left(remove);
            projection.approvals[MAX_JOURNAL_OVERWRITES - remove..].fill(None);
            if projection
                .pressure_at
                .is_some_and(|sequence| sequence <= through)
            {
                projection.pressure_at = None;
            }
            drop(projection);
            let released_at = started.map(|_| model::io::trace::monotonic_ns());
            if remove != 0 {
                self.capacity_changed.notify_all();
            }
            if let (
                Some(started),
                Some(prepared),
                Some(prefix_at),
                Some(released_at),
                Some((base_generation, stage_at)),
            ) = (started, prepared, prefix_at, released_at, writer.get())
            {
                eprintln!(
                    "files_checkpoint through={through} records={} edits={count} prepare_ns={} publish_ns={} pid={} pool={:032x} live={} joint={} reused_inodes={} base_generation={base_generation} prefix_at={prefix_at} stage_at={stage_at} released_at={released_at}",
                    prefix.len(),
                    (prepared - started).as_nanos(),
                    prepared.elapsed().as_nanos(),
                    std::process::id(),
                    u128::from_be_bytes(pool.id()),
                    u8::from(live_prefix),
                    u8::from(joint),
                    u8::from(reused_inodes.get()),
                );
            }
            if live_prefix {
                return Ok(joint);
            }
            prefix.clear();
            read_prefix(&mut prefix)?;
        }
        Ok(false)
    }
}

pub(super) fn file_error(error: filesystem::model::Error) -> Error {
    match error {
        filesystem::model::Error::Storage(error) => error,
        error => Error::Backend(Box::new(error)),
    }
}

impl Pool {
    /// Check that this existing dataset can use this Pool's online Files journal.
    pub fn validate_files_journal_for(&self, dataset: DatasetId) -> Result<()> {
        let journal = self
            .files_journal
            .as_ref()
            .ok_or(Error::InvalidArgument("Files journal is not provisioned"))?;
        if journal.dataset() != dataset {
            return Err(Error::InvalidArgument(
                "Files journal is bound to another dataset",
            ));
        }
        journal.validate_online()
    }

    pub fn files_reused_approvals(&self) -> Result<Option<u64>> {
        Ok(self
            .files_overwrite_reuse_metrics()?
            .map(|(edits, _)| edits))
    }

    pub fn files_overwrite_reuse_metrics(&self) -> Result<Option<(u64, u64)>> {
        self.files_journal
            .as_ref()
            .map(|journal| {
                let projection = journal.projection.lock().map_err(|_| projection_error())?;
                Ok((projection.reused_approvals, projection.reused_groups))
            })
            .transpose()
    }

    pub fn enable_files_overwrite_payload_reuse(&self) -> Result<()> {
        let journal = self
            .files_journal
            .as_ref()
            .ok_or(Error::InvalidArgument("Files journal is not provisioned"))?;
        journal.reuse_payload.store(true, Ordering::Relaxed);
        Ok(())
    }
    /// Approve one pre-sized aligned Files overwrite while the owner is stopped.
    /// The returned approval is discoverable by ordinary Files after reopening the Pool.
    pub fn approve_files_overwrite(
        paths: &[PathBuf],
        limits: Limits,
        inode: u64,
        offset: u64,
        bytes: &[u8; BLOCK_BYTES],
    ) -> Result<()> {
        // The offline pilot is validated at the ordinary native replay budget.
        // Refuse to acknowledge new work under a smaller configuration.
        let supported = Limits::default();
        if limits.memory_bytes < supported.memory_bytes
            || !supported.write_limit().fits(limits.write_limit())
        {
            return Err(Error::InvalidArgument(
                "Files journal approval requires the standard native replay budget",
            ));
        }
        if limits.max_transfer_bytes < BLOCK_BYTES {
            return Err(Error::InvalidArgument(
                "Files journal approval requires a 64 KiB transfer",
            ));
        }
        let (store, format) = Self::open_store(Group::open_without_repair(paths)?, limits)?;
        let next = format.files_replay_transition()?;
        let mut pool = Self::from_open_store(store)?;
        let journal = open_bound(&pool, format)?
            .ok_or_else(|| Error::Corruption("Files journal binding missing".into()))?;
        pool.files_journal = Some(journal.clone());
        pool.load_object_journal(format)?;
        journal.replay(&pool)?;
        let files = pool.filesystem(journal.binding.dataset, false)?;
        journal
            .approve(&files, inode, offset, bytes, || {
                let Some(next) = next else {
                    return Ok(());
                };
                pool.store
                    .transaction(|tx| tx.put(FORMAT_KEY, next.encoded()))
            })
            .map(|_| ())
    }

    /// Provision the dedicated Files address space for an existing offline dataset.
    /// The binding-only format keeps Files on its ordinary COW write path.
    pub fn provision_files_journal(
        paths: &[PathBuf],
        limits: Limits,
        dataset: DatasetId,
    ) -> Result<()> {
        let (store, format) = Self::open_store(Group::open_without_repair(paths)?, limits)?;
        let next = format.bind_files()?;
        if store.get(BINDING_KEY)?.is_some() || Shard::has_binding(&store, SHARD)? {
            return Err(Error::Conflict(
                "Files journal binding or shard slot is already occupied".into(),
            ));
        }
        // Read only the Files registration; unrelated object work is not replayed during provisioning.
        let pool = Self::from_open_store(store)?;
        let binding = current_binding(&pool, dataset)?;
        let directory = sidecar(&pool)?;
        let bind = |tx: &mut volume::Transaction<'_>, instance| {
            if PoolFormat::read(tx.get(FORMAT_KEY)?.as_deref())? != format
                || tx.get(BINDING_KEY)?.is_some()
            {
                return Err(Error::Conflict(
                    "Pool format or Files binding changed".into(),
                ));
            }
            let (encoded, length) = binding.encode(instance);
            tx.put(BINDING_KEY, &encoded[..length])?;
            tx.put(FORMAT_KEY, next.encoded())
        };
        match std::fs::symlink_metadata(&directory) {
            Ok(_) => Shard::create_segmented_instance_with_binding(
                &directory,
                pool.store.clone(),
                SHARD,
                files_write::verify_group_frames,
                |tx, instance| bind(tx, Some(instance)),
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Shard::create_segmented_with_binding(
                    &directory,
                    pool.store.clone(),
                    SHARD,
                    Some(files_write::verify_group_frames),
                    |tx| bind(tx, None),
                )?
            }
            Err(error) => return Err(error.into()),
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filesystem::JournalBlockEdit;

    #[test]
    fn files_binding_reopens_with_direct_s3_and_requires_its_sidecar() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let alias = root.path().join("alias.img");
        let limits = Limits::default();
        let dataset = DatasetId(7);
        drop(Pool::create_image(&image, 128 << 20, limits.clone())?);
        std::os::unix::fs::symlink(&image, &alias)?;
        let paths = [alias];
        let mut pool = Pool::open(&paths, limits.clone())?;
        pool.enable_object_journal()?;
        let canonical = image.canonicalize()?;
        let s3_anchor = canonical.with_file_name("pool.img.s3-journal");
        let s3_path = pool.saved_journal_path()?;
        assert_eq!(s3_path.parent(), Some(s3_anchor.as_path()));
        let expected = {
            let files = pool.filesystem(dataset, true)?;
            files.export_id().unwrap()
        };
        let journal_path = sidecar(&pool)?;
        assert_eq!(
            journal_path,
            canonical.with_file_name("pool.img.files-journal")
        );
        drop(pool);

        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        let pool = Pool::open(&paths, limits.clone())?;
        assert!(pool.has_object_journal());
        assert!(pool.files_journal.is_some());
        assert!(matches!(
            pool.validate_device_replacement(0),
            Err(Error::Conflict(_))
        ));
        let target = root.path().join("replacement.img");
        assert!(matches!(
            pool.replace_device(0, &target, Some(128 << 20), |_, _| {
                panic!("a bound control member cannot begin copying")
            }),
            Err(Error::Conflict(_))
        ));
        assert!(!target.exists());
        pool.validate_device_replacement(1)?;
        assert_eq!(
            pool.filesystem(dataset, false)?.export_id().unwrap(),
            expected
        );
        drop(pool);

        assert!(matches!(
            Pool::provision_files_journal(&paths, limits.clone(), dataset),
            Err(Error::Conflict(_))
        ));
        let relocated = root.path().join("moved-journal");
        std::fs::rename(&journal_path, &relocated)?;
        assert!(Pool::open(&paths, limits.clone()).is_err());
        std::fs::rename(&relocated, &journal_path)?;

        let destination = root.path().join("partial.img");
        assert!(matches!(
            crate::migration::manifest_image(&image, &destination, limits.clone()),
            Err(Error::InvalidArgument(
                "image-only migration cannot copy a Files journal binding"
            ))
        ));
        let pool = Pool::open(&paths, limits)?;
        assert!(pool.has_object_journal());
        Ok(())
    }

    #[test]
    fn files_provision_refuses_a_preexisting_generic_slot_without_changing_root() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        pool.filesystem(dataset, true)?;
        let existing = Shard::create(&root.path().join("other"), pool.raw_store(), SHARD, 1 << 20)?;
        let generation = pool.store.generation()?;
        let journal_path = sidecar(&pool)?;
        drop((existing, pool));

        assert!(matches!(
            Pool::provision_files_journal(&paths, limits.clone(), dataset),
            Err(Error::Conflict(_))
        ));
        assert!(!journal_path.exists());
        let pool = Pool::open(&paths, limits)?;
        assert_eq!(pool.store.generation()?, generation);
        assert!(pool.store.get(BINDING_KEY)?.is_none());
        assert!(pool.files_journal.is_none());
        Ok(())
    }

    #[test]
    fn interrupted_files_provision_retries_without_adopting_its_prepared_sidecar() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        use std::fs;

        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; BLOCK_BYTES])
            .map_err(file_error)?;
        drop(files);
        let anchor = sidecar(&pool)?;
        let generation = pool.store.generation()?;
        assert!(matches!(
            Shard::create_segmented_with_binding(
                &anchor,
                pool.raw_store(),
                SHARD,
                Some(files_write::verify_group_frames),
                |_| Err(Error::Conflict("stop before binding publication".into())),
            ),
            Err(Error::Conflict(message)) if message == "stop before binding publication"
        ));
        let orphan_log = fs::read(anchor.join("publication"))?;
        let orphan_payload = fs::read(anchor.join("payload"))?;
        drop(pool);

        let pool = Pool::open(&paths, limits.clone())?;
        assert_eq!(pool.store.generation()?, generation);
        assert!(pool.store.get(BINDING_KEY)?.is_none());
        assert!(!Shard::has_binding(&pool.store, SHARD)?);
        assert!(pool.files_journal.is_none());
        drop(pool);

        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        let pool = Pool::open(&paths, limits.clone())?;
        let raw = pool.store.get(BINDING_KEY)?.unwrap();
        assert_eq!(raw.len(), 40);
        let (binding, instance) = Binding::decode(&raw)?;
        assert_eq!(binding, current_binding(&pool, dataset)?);
        assert!(matches!(
            Binding::decode(&raw[..39]),
            Err(Error::Corruption(_))
        ));
        let mut no_instance = [0; 40];
        no_instance[..24].copy_from_slice(&raw[..24]);
        assert!(matches!(
            Binding::decode(&no_instance),
            Err(Error::Corruption(_))
        ));
        let committed = Shard::instance_directory(&anchor, instance.unwrap());
        assert_eq!(pool.store.generation()?, generation + 1);
        assert!(pool.files_journal.as_ref().unwrap().shard.is_unused());
        assert!(committed.join("publication").is_file());
        assert_eq!(fs::read(anchor.join("publication"))?, orphan_log);
        assert_eq!(fs::read(anchor.join("payload"))?, orphan_payload);
        assert!(pool.validate_files_journal_for(dataset).is_err());
        drop((raw, pool));

        let detached = root.path().join("temporarily-moved-instance");
        fs::rename(&committed, &detached)?;
        assert!(Pool::open(&paths, limits.clone()).is_err());
        fs::rename(&detached, &committed)?;
        let payload = [5; BLOCK_BYTES];
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &payload)?;
        let reopened = Pool::open(&paths, limits)?;
        reopened.validate_files_journal_for(dataset)?;
        assert!(reopened.validate_files_journal_for(DatasetId(8)).is_err());
        let mut output = [0; BLOCK_BYTES];
        reopened
            .filesystem(dataset, false)?
            .read(inode, 0, &mut output)
            .map_err(file_error)?;
        assert_eq!(output, payload);
        assert!(!reopened.has_pending_files_journal()?);
        reopened.drain(Duration::from_secs(1))?;
        assert_eq!(fs::read(anchor.join("publication"))?, orphan_log);
        Ok(())
    }

    #[test]
    fn bound_only_pool_refuses_an_approval_even_after_the_cursor_advances() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        pool.filesystem(dataset, true)?;
        let path = sidecar(&pool)?;
        drop(pool);
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;

        let (store, _) = Pool::open_store(Group::open_without_repair(&paths)?, limits.clone())?;
        let shard = Shard::open(&path, store.clone(), SHARD)?;
        let publication = shard
            .append(b"test payload")?
            .publish(b"future Files operation")?;
        let approved = publication.approved_extent();
        shard.checkpoint_prefix(approved, approved, |cut| store.transaction(|tx| cut(tx)))?;
        assert!(!shard.is_unused());
        drop((publication, shard, store));

        assert!(matches!(
            Pool::open(&paths, limits),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn offline_approval_precedes_cow_and_replay_references_the_original_payload() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let mut pool = Pool::create_image(&image, 256 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        let insufficient = Limits {
            max_write_operations: 16,
            ..limits.clone()
        };
        assert!(matches!(
            Pool::approve_files_overwrite(&paths, insufficient, inode, 0, &[4; BLOCK_BYTES]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            Pool::approve_files_overwrite(
                &paths,
                Limits {
                    max_transfer_bytes: 4096,
                    ..limits.clone()
                },
                inode,
                0,
                &[4; BLOCK_BYTES]
            ),
            Err(Error::InvalidArgument(
                "Files journal approval requires a 64 KiB transfer"
            ))
        ));
        assert!(
            Pool::approve_files_overwrite(&paths, limits.clone(), inode, 1, &[4; BLOCK_BYTES])
                .is_err()
        );
        let (store, format) =
            Pool::open_store(Group::open_without_repair(&paths)?, limits.clone())?;
        assert!(!format.files_replay());
        drop(store);
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &[5; BLOCK_BYTES])?;
        let pool = Pool::open(&paths, limits.clone())?;
        let before = pool.store.generation()?;
        let before_change = pool
            .filesystem(dataset, false)?
            .getattr(inode)
            .map_err(file_error)?
            .change;
        drop(pool);

        let body = [7; BLOCK_BYTES];
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &body)?;
        // Open the raw owner without invoking Pool startup replay.
        let (store, format) =
            Pool::open_store(Group::open_without_repair(&paths)?, limits.clone())?;
        assert!(format.files_replay() && format.s3_journal() == Some(true));
        assert_eq!(store.generation()?, before);
        let pool = Pool::from_open_store(store)?;
        let journal = open_bound(&pool, format)?.unwrap();
        assert!(journal.shard.has_pending()?);
        let mut timestamp = None;
        files_write::visit_pending_prefix(&journal.shard, 1, |entry| {
            timestamp = Some(entry.write.edit.timestamp);
            Ok(())
        })?;
        let mut tx = pool.store.begin_write()?;
        tx.inject_fault(Some(volume::device::FaultInjection {
            event: 1,
            action: volume::device::FaultAction::FailBefore,
        }))?;
        tx.abort()?;
        assert!(journal.replay(&pool).is_err());
        assert!(pool.store.is_fenced());
        drop((journal, pool));

        let pool = Pool::open(&paths, limits.clone())?;
        assert_eq!(pool.store.generation()?, before + 1);
        let files = pool.filesystem(dataset, false)?;
        let mut readback = [0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, 0, &mut readback).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(readback, body);
        let attr = files.getattr(inode).map_err(file_error)?;
        assert_eq!(attr.change, before_change + 1);
        assert_eq!(Some(attr.mtime), timestamp);
        assert_eq!(Some(attr.ctime), timestamp);
        assert!(!pool.has_pending_files_journal()?);
        drop(files);

        let hash = ChunkId::from_bytes(&body);
        let snapshot = pool.store.snapshot()?;
        let mut receipt = None;
        crate::roots::visit_live_receipts(&snapshot, &mut |root| {
            if root.receipt.dataset_id == dataset && root.receipt.content_hash == hash {
                receipt = Some(root.receipt);
            }
            Ok(())
        })?;
        drop(snapshot);
        let blob = pool.blob();
        let mut manifest = blob.manifest(&receipt.unwrap())?;
        let chunk = manifest.next_chunk()?.unwrap();
        assert_eq!(
            manifest.locator(chunk.handle)?.address.device,
            u32::MAX - u32::from(SHARD)
        );
        drop((manifest, blob));
        pool.drain(std::time::Duration::from_secs(1))?;
        crate::gc::collect(&pool, crate::gc::Options::default())?;
        drop(pool);
        let pool = Pool::open(&paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        files.read(inode, 0, &mut readback).map_err(file_error)?;
        assert_eq!(readback, body);
        Ok(())
    }

    #[test]
    fn pinned_files_select_approved_payload_before_cow_and_keep_it_through_pruning() -> Result<()> {
        use contracts::ObjectService;
        use filesystem::model::EntryCondition;
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 256 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let mut expected = vec![3; 3 * BLOCK_BYTES];
        let (node, _) = files
            .replace_object(
                1,
                "target",
                &mut expected.as_slice(),
                EntryCondition::Missing,
                b"original",
            )
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(&paths, limits.clone(), node.inode, 0, &[3; BLOCK_BYTES])?;
        let pool = Pool::open(&paths, limits.clone())?;
        let journal = pool.files_journal.as_ref().unwrap();
        let files = pool.filesystem(dataset, false)?;
        let (old, old_body) = files.pin_file(node.inode).map_err(file_error)?;
        let before = pool.store.generation()?;
        files.open_inode(node.inode).map_err(file_error)?;
        let active = journal.admit_cow()?;
        assert!(matches!(
            journal.approve(
                &files,
                node.inode,
                BLOCK_BYTES as u64,
                &[7; BLOCK_BYTES],
                || Ok(())
            ),
            Err(Error::ResourceExhausted(_))
        ));
        drop(active);
        let overwrite = journal.approve(
            &files,
            node.inode,
            BLOCK_BYTES as u64,
            &[7; BLOCK_BYTES],
            || Ok(()),
        )?;
        files.close_inode(node.inode).map_err(file_error)?;
        assert!(matches!(
            files.close_inode(node.inode),
            Err(filesystem::model::Error::Stale)
        ));
        assert_eq!(pool.store.generation()?, before);
        assert!(matches!(
            files
                .write(node.inode, BLOCK_BYTES as u64 + 1, &[99])
                .map_err(file_error),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            files
                .setattr(
                    node.inode,
                    &filesystem::model::SetAttributes {
                        size: Some(1),
                        ..Default::default()
                    }
                )
                .map_err(file_error),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            files.rename(1, "target", 1, "renamed").map_err(file_error),
            Err(Error::ResourceExhausted(_))
        ));
        let pinned = files.pin_object("target").map_err(file_error)?.unwrap();
        assert_eq!(pinned.attributes.change, old.change + 1);
        assert_eq!(pinned.attributes.mtime, overwrite.timestamp);
        assert_eq!(pinned.attributes.ctime, overwrite.timestamp);
        assert!(pinned.metadata.is_empty());
        assert!(pinned.hash.is_none());
        assert!(!pinned.body.supports_frames());
        assert_eq!(
            files.getattr(node.inode).map_err(file_error)?,
            pinned.attributes
        );
        let objects = objects::FileObjects::new(files.clone())?;
        let head = objects.head_object(dataset, "target")?;
        let opened = objects.open_read(dataset, "target").unwrap()?;
        assert_eq!(head, opened.object);
        drop(opened);
        let offset = BLOCK_BYTES as u64 - 2;
        let mut bytes = [0; 4];
        assert_eq!(
            files
                .read(node.inode, offset, &mut bytes)
                .map_err(file_error)?,
            4
        );
        assert_eq!(bytes, [3, 3, 7, 7]);
        assert!(
            files
                .read_version(node.inode, old.generation, old.change, offset, &mut bytes)
                .is_err()
        );
        assert_eq!(
            files
                .read_version(
                    node.inode,
                    pinned.attributes.generation,
                    pinned.attributes.change,
                    offset,
                    &mut bytes
                )
                .map_err(file_error)?,
            4
        );
        assert_eq!(bytes, [3, 3, 7, 7]);

        let installed = journal.projection.lock().unwrap().approvals[0]
            .clone()
            .unwrap();
        journal.replay(&pool)?;
        assert!(journal.projection.lock().unwrap().approvals[0].is_none());
        // Model capture between root publication and pruning the now-redundant descriptor.
        journal.projection.lock().unwrap().approvals[0] = Some(installed);
        let (new, new_body) = files.pin_file(node.inode).map_err(file_error)?;
        assert_eq!(new.change, old.change + 1);
        journal.projection.lock().unwrap().approvals[0].take();

        let mut output = Vec::new();
        old_body
            .unwrap()
            .copy(1, (expected.len() - 2) as u64, &mut output)?;
        assert_eq!(output, expected[1..expected.len() - 1]);
        expected[BLOCK_BYTES..2 * BLOCK_BYTES].fill(7);
        for body in [pinned.body, new_body.unwrap()] {
            output.clear();
            body.copy(1, (expected.len() - 2) as u64, &mut output)?;
            assert_eq!(output, expected[1..expected.len() - 1]);
        }
        assert_eq!(pool.store.activity().read_views, 0);
        let active = journal.admit_cow()?;
        assert!(matches!(
            pool.drain(Duration::ZERO),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            journal.admit_cow(),
            Err(Error::ResourceExhausted(_))
        ));
        drop(active);
        pool.drain(Duration::from_secs(1))?;
        drop((objects, files, pool));

        let pool = Pool::open(
            &paths,
            Limits {
                max_read_views: 1,
                ..limits
            },
        )?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let attrs = files.getattr(node.inode).map_err(file_error)?;
        let online = |change| {
            files.write_journal_checked(
                node.inode,
                attrs.generation,
                change,
                BLOCK_BYTES as u64,
                &[11; BLOCK_BYTES],
            )
        };
        assert_eq!(online(attrs.change).map_err(file_error)?, None);
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let wake = wakes.clone();
        pool.set_files_journal_waker(move || {
            wake.fetch_add(1, Ordering::Relaxed);
        })?;
        assert!(matches!(
            online(attrs.change - 1),
            Err(filesystem::model::Error::Conflict)
        ));
        let before = pool.store.generation()?;
        assert_eq!(online(attrs.change).map_err(file_error)?, Some(BLOCK_BYTES));
        assert_eq!(pool.store.generation()?, before);
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        let busy = journal.checkpoint.lock().unwrap();
        assert!(matches!(
            pool.checkpoint_files_journal(),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(pool.files_checkpoint_ready()?);
        drop(busy);
        let pinned = files.pin_object("target").map_err(file_error)?.unwrap();
        assert_eq!(pool.store.activity().read_views, 1);
        output.clear();
        pinned.body.copy(offset, 4, &mut output)?;
        assert_eq!(output, [3, 3, 11, 11]);
        assert_eq!(pool.store.activity().read_views, 0);
        pool.checkpoint_files_journal()?;
        pool.checkpoint_files_journal()?;
        assert_eq!(pool.store.generation()?, before + 1);
        assert!(!pool.files_checkpoint_ready()?);
        journal.approve(
            &files,
            node.inode,
            BLOCK_BYTES as u64,
            &[12; BLOCK_BYTES],
            || Ok(()),
        )?;
        pool.drain(std::time::Duration::from_secs(1))?;
        assert!(!journal.shard.has_pending()?);
        assert!(matches!(
            journal.approve(
                &files,
                node.inode,
                BLOCK_BYTES as u64,
                &[13; BLOCK_BYTES],
                || Ok(())
            ),
            Err(Error::ResourceExhausted(_))
        ));
        Ok(())
    }

    #[test]
    fn eof_append_projects_size_and_keeps_old_pin_through_shadowing_and_checkpoint() -> Result<()> {
        use contracts::ObjectService;
        use filesystem::model::{EntryCondition, Kind, SetAttributes};

        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits {
            memory_bytes: MIN_ONLINE_MEMORY_BYTES,
            ..Limits::default()
        };
        let bootstrap_limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, bootstrap_limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let bootstrap = files
            .create_node(1, "bootstrap", Kind::File, &Default::default(), None)
            .map_err(file_error)?;
        files
            .write(bootstrap, 0, &[1; BLOCK_BYTES])
            .map_err(file_error)?;
        let base = [3; BLOCK_BYTES];
        let (target, _) = files
            .replace_object(
                1,
                "target",
                &mut base.as_slice(),
                EntryCondition::Missing,
                b"old",
            )
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(paths, bootstrap_limits.clone(), dataset)?;
        Pool::approve_files_overwrite(paths, bootstrap_limits, bootstrap, 0, &[1; BLOCK_BYTES])?;

        let pool = Pool::open(paths, limits.clone())?;
        pool.set_files_journal_waker(|| {})?;
        let files = pool.filesystem(dataset, false)?;
        let objects = objects::FileObjects::new(files.clone())?;
        let old = files.pin_file(target.inode).map_err(file_error)?;
        let old_object = objects.head_object(dataset, "target")?;
        let before = pool.store.generation()?;
        let eof = BLOCK_BYTES as u64;
        let write = |change, offset, bytes: &[u8]| {
            files
                .write_journal_checked(target.inode, old.0.generation, change, offset, bytes)
                .map_err(file_error)
        };
        assert_eq!(write(old.0.change, 2 * eof, &[5; BLOCK_BYTES])?, None);
        assert_eq!(write(old.0.change, eof, &[5])?, None);
        assert_eq!(
            write(old.0.change, eof, &[7; BLOCK_BYTES])?,
            Some(BLOCK_BYTES)
        );
        let projected = files.getattr(target.inode).map_err(file_error)?;
        assert_eq!(
            (projected.size, projected.change),
            (2 * eof, old.0.change + 1)
        );
        assert_eq!(pool.store.generation()?, before);
        let new = objects.open_read(dataset, "target").unwrap()?;
        assert_eq!(new.object.size, 2 * eof);
        assert_ne!(new.object.version, old_object.version);
        let mut bytes = Vec::new();
        new.body.copy(eof - 1, 2, &mut bytes)?;
        assert_eq!(bytes, [3, 7]);
        assert!(
            files
                .write_journal_checked(
                    target.inode,
                    old.0.generation,
                    old.0.change,
                    eof,
                    &[8; BLOCK_BYTES]
                )
                .is_err()
        );

        // Replace the first append's body before checkpointing it. Its size transition still applies.
        assert_eq!(
            write(projected.change, eof, &[9; BLOCK_BYTES])?,
            Some(BLOCK_BYTES)
        );
        assert!(matches!(
            files.rename(1, "target", 1, "renamed").map_err(file_error),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            files
                .setattr(
                    target.inode,
                    &SetAttributes {
                        size: Some(0),
                        ..Default::default()
                    }
                )
                .map_err(file_error),
            Err(Error::ResourceExhausted(_))
        ));
        let journal = pool.files_journal.as_ref().unwrap();
        let mut magic = Vec::new();
        journal.shard.visit_pending(|record| {
            assert!(!record.is_framed());
            assert_eq!(record.mutation().len(), 68);
            magic.push(<[u8; 8]>::try_from(&record.mutation()[..8]).unwrap());
            Ok(())
        })?;
        assert_eq!(magic, [*b"GJFW0006", *b"GJFW0001"]);
        let mut kinds = Vec::new();
        files_write::visit_pending_groups(&journal.shard, REPLAY_BATCH, |group| {
            kinds.extend(group.edits().map(|edit| edit.write.edit.kind));
            Ok(())
        })?;
        assert_eq!(
            kinds,
            [
                filesystem::JournalEditKind::AppendAtEof,
                filesystem::JournalEditKind::Overwrite
            ]
        );
        pool.checkpoint_files_journal()?;
        assert_eq!(pool.store.generation()?, before + 1);
        assert!(!pool.has_pending_files_journal()?);
        let attrs = files.getattr(target.inode).map_err(file_error)?;
        assert_eq!((attrs.size, attrs.change), (2 * eof, old.0.change + 2));
        bytes.clear();
        old.1.unwrap().copy(0, eof, &mut bytes)?;
        assert_eq!(bytes, base);
        files
            .rename(1, "target", 1, "renamed")
            .map_err(file_error)?;
        drop((objects, files, pool));

        let pool = Pool::open(paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        let inode = files.lookup(1, "renamed").map_err(file_error)?;
        assert_eq!(inode, target.inode);
        let mut bytes = [0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, eof, &mut bytes).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(bytes, [9; BLOCK_BYTES]);
        assert_eq!(files.getattr(inode).map_err(file_error)?.size, 2 * eof);
        Ok(())
    }

    #[test]
    fn failed_online_projection_wakes_checkpointer_and_fences_until_reopen() -> Result<()> {
        check_failed_online_projection(false)?;
        check_failed_online_projection(true)
    }

    fn check_failed_online_projection(append: bool) -> Result<()> {
        use std::{
            panic::{AssertUnwindSafe, catch_unwind},
            sync::atomic::AtomicUsize,
        };
        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(
                1,
                "target",
                filesystem::model::Kind::File,
                &Default::default(),
                None,
            )
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &[3; BLOCK_BYTES])?;

        let pool = Pool::open(&paths, limits.clone())?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let before = pool.store.generation()?;
        let mut overwrite = files
            .describe_journal_overwrite(inode, 0)
            .map_err(file_error)?;
        if append {
            overwrite.offset = BLOCK_BYTES as u64;
            overwrite.kind = filesystem::JournalEditKind::AppendAtEof;
        }
        let wakes = Arc::new(AtomicUsize::new(0));
        let wake = wakes.clone();
        pool.set_files_journal_waker(move || {
            wake.fetch_add(1, Ordering::Relaxed);
        })?;
        let approved = [7; BLOCK_BYTES];
        let result = journal.try_approve(&approved, &mut || {
            // Inject failure after the initial check so publication reaches the actual installer.
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _projection = journal.projection.lock().unwrap();
                    panic!("inject Files projection failure");
                }))
                .is_err()
            );
            Ok(Some(JournalApproval {
                edit: overwrite,
                reuse: None,
            }))
        });
        assert!(matches!(
            result.map_err(file_error),
            Err(Error::OutcomeUnknown(message)) if message.contains("Files journal projection lock poisoned")
        ));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);

        // Remove the local injection so subsequent calls depend on the shard fence.
        journal.projection.clear_poison();
        assert!(matches!(
            pool.files_checkpoint_ready(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            files
                .wait_for_journal_capacity(1, Duration::from_secs(1))
                .map_err(file_error),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            files
                .write_journal_checked(
                    inode,
                    overwrite.generation,
                    overwrite.predecessor_change,
                    overwrite.offset,
                    &[9; BLOCK_BYTES]
                )
                .map_err(file_error),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
        assert!(matches!(
            files.write(inode, 0, &[9; BLOCK_BYTES]).map_err(file_error),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(pool.store.generation()?, before);
        drop((files, pool));

        let pool = Pool::open(&paths, limits)?;
        assert_eq!(pool.store.generation()?, before + 1);
        assert!(!pool.has_pending_files_journal()?);
        let files = pool.filesystem(dataset, false)?;
        let mut body = [0; BLOCK_BYTES];
        assert_eq!(
            files
                .read(inode, overwrite.offset, &mut body)
                .map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(body, approved);
        let attrs = files.getattr(inode).map_err(file_error)?;
        assert_eq!(attrs.change, overwrite.predecessor_change + 1);
        assert_eq!(attrs.size, overwrite.offset + BLOCK_BYTES as u64);
        Ok(())
    }

    #[test]
    fn advisory_capacity_wait_wakes_after_checkpoint_and_close() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        use std::{sync::mpsc, thread};

        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 256 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; 2 * BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &[3; BLOCK_BYTES])?;
        let pool = Pool::open(paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let timeout = Duration::from_secs(10);
        assert_eq!(
            files
                .wait_for_journal_capacity(4, timeout)
                .map_err(file_error)?,
            None
        );

        let (wake, signalled) = mpsc::channel();
        pool.set_files_journal_waker(move || {
            let _ = wake.send(());
        })?;
        assert_eq!(
            files
                .wait_for_journal_capacity(4, timeout)
                .map_err(file_error)?,
            Some(true)
        );
        assert_eq!(
            files
                .wait_for_journal_capacity(4, Duration::ZERO)
                .map_err(file_error)?,
            None
        );
        assert!(matches!(
            files.wait_for_journal_capacity(5, timeout),
            Err(filesystem::model::Error::Invalid)
        ));

        {
            let _mutation = journal.exclusive()?;
            assert_eq!(
                journal.wait_for_capacity(1, Duration::from_millis(5))?,
                Some(false)
            );
            assert!(signalled.try_recv().is_err());
        }
        assert_eq!(journal.wait_for_capacity(1, timeout)?, Some(true));

        let body = [7; BLOCK_BYTES];
        let fill_half = || -> Result<()> {
            assert_eq!(
                files
                    .write_journal_group_checked(
                        inode,
                        &[(0, &body), (BLOCK_BYTES as u64, &body)],
                        |_| Ok(())
                    )
                    .map_err(file_error)?,
                Some(vec![BLOCK_BYTES; 2])
            );
            signalled.recv_timeout(timeout).unwrap();
            assert!(!pool.files_checkpoint_due()?);
            Ok(())
        };

        fill_half()?;
        journal.projection.lock().unwrap().checkpoint_out_of_space = true;
        assert_eq!(journal.wait_for_capacity(2, timeout)?, Some(true));
        for error in [
            journal.wait_for_capacity(3, timeout).unwrap_err(),
            journal.admit_approval(3).unwrap_err(),
        ] {
            assert!(matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::StorageFull));
        }
        pool.checkpoint_files_journal()?;
        assert!(!journal.projection.lock().unwrap().checkpoint_out_of_space);

        fill_half()?;
        thread::scope(|threads| -> Result<()> {
            let waiter = threads.spawn(|| files.wait_for_journal_capacity(3, timeout));
            signalled.recv_timeout(timeout).unwrap();
            assert!(pool.files_checkpoint_due()?);
            let tail = journal.shard.committed_payload_tail();
            pool.checkpoint_files_journal()?;
            assert_eq!(waiter.join().unwrap().map_err(file_error)?, Some(true));
            assert_eq!(journal.shard.committed_payload_tail(), tail);
            Ok(())
        })?;

        fill_half()?;
        let before = pool.store.generation()?;
        assert_eq!(
            files
                .wait_for_journal_capacity(3, Duration::from_millis(20))
                .map_err(file_error)?,
            Some(false)
        );
        assert_eq!(pool.store.generation()?, before);
        signalled.recv_timeout(timeout).unwrap();
        pool.checkpoint_files_journal()?;

        fill_half()?;
        thread::scope(|threads| -> Result<()> {
            let (done, result) = mpsc::channel();
            let files = &files;
            threads.spawn(move || {
                done.send(files.wait_for_journal_capacity(3, timeout))
                    .unwrap()
            });
            signalled.recv_timeout(timeout).unwrap();
            journal.close_admission(timeout)?;
            assert!(matches!(
                result
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap()
                    .map_err(file_error),
                Err(Error::ResourceExhausted(_))
            ));
            Ok(())
        })?;
        pool.drain(timeout)?;
        Ok(())
    }

    #[test]
    fn grouped_reuse_compacts_raw_payload_in_both_orders_and_reopens() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};

        let directory = tempfile::tempdir()?;
        let paths = [directory.path().join("pool.img")];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&paths[0], 64 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let bodies = [3, 4, 5, 6].map(|byte| vec![byte; BLOCK_BYTES]);
        let left = files
            .create_node(1, "left", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        let right = files
            .create_node(1, "right", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files.write(left, 0, &bodies[0]).map_err(file_error)?;
        files.write(right, 0, &bodies[1]).map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(
            &paths,
            limits.clone(),
            left,
            0,
            bodies[0].as_slice().try_into().unwrap(),
        )?;
        let pool = Pool::open(&paths, limits.clone())?;
        pool.set_files_journal_waker(|| {})?;
        pool.enable_files_overwrite_payload_reuse()?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let tail = journal.shard.committed_payload_tail();
        let change = |inode| {
            files
                .getattr(inode)
                .map(|attrs| attrs.change)
                .map_err(file_error)
        };
        let initial = [change(left)?, change(right)?];
        let approve = |first: usize, second: usize, expected: [bool; 2]| {
            let result = files
                .write_journal_group_across_inodes_checked(
                    &[
                        (left, 0, bodies[first].as_slice()),
                        (right, 0, bodies[second].as_slice()),
                    ],
                    |_| Ok(()),
                )
                .map_err(|error| Error::Corruption(format!("group should approve: {error:?}")))?;
            assert_eq!(result, Some(vec![BLOCK_BYTES; 2]));
            let projection = journal.projection.lock().unwrap();
            let group = projection.approvals[0].as_ref().unwrap().group;
            assert!(
                group
                    .edits()
                    .zip(expected)
                    .all(|(edit, reused)| edit.reused_operation.is_some() == reused
                        && (reused || edit.payload_offset == 0))
            );
            Ok::<_, Error>(())
        };

        approve(0, 1, [true, true])?;
        assert_eq!(pool.files_overwrite_reuse_metrics()?, Some((2, 1)));
        assert_eq!(journal.shard.committed_payload_tail(), tail);
        pool.checkpoint_files_journal()?;

        approve(2, 1, [false, true])?;
        assert_eq!(
            journal.shard.committed_payload_tail(),
            tail + BLOCK_BYTES as u64
        );
        pool.checkpoint_files_journal()?;

        approve(2, 3, [true, false])?;
        assert_eq!(pool.files_overwrite_reuse_metrics()?, Some((4, 1)));
        assert_eq!(
            journal.shard.committed_payload_tail(),
            tail + 2 * BLOCK_BYTES as u64
        );
        let check = |files: &crate::Files| -> Result<()> {
            let mut output = vec![0; BLOCK_BYTES];
            for (index, inode) in [left, right].into_iter().enumerate() {
                assert_eq!(
                    files.getattr(inode).map_err(file_error)?.change,
                    initial[index] + 3
                );
                assert_eq!(
                    files.read(inode, 0, &mut output).map_err(file_error)?,
                    BLOCK_BYTES
                );
                assert_eq!(output, bodies[2 + index]);
            }
            Ok(())
        };
        check(&files)?;
        drop((files, pool));
        let pool = Pool::open(&paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        check(&files)?;
        assert!(!pool.has_pending_files_journal()?);
        Ok(())
    }

    #[test]
    fn identical_overwrites_share_a_receipt_across_a_concurrent_cut_and_reopen() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};

        let directory = tempfile::tempdir()?;
        let paths = [directory.path().join("pool.img")];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&paths[0], 64 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        let identical = vec![7; BLOCK_BYTES];
        files.write(inode, 0, &identical).map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        let block: &[u8; BLOCK_BYTES] = identical.as_slice().try_into().unwrap();
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, block)?;

        let pool = Pool::open(&paths, limits.clone())?;
        pool.set_files_journal_waker(|| {})?;
        pool.enable_files_overwrite_payload_reuse()?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let before = files.getattr(inode).map_err(file_error)?;
        let tail = journal.shard.committed_payload_tail();
        let cut = journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?;
        let approve = |bytes: &[u8]| {
            let attrs = files.getattr(inode).map_err(file_error)?;
            assert_eq!(
                files
                    .write_journal_checked(inode, attrs.generation, attrs.change, 0, bytes)
                    .map_err(file_error)?,
                Some(BLOCK_BYTES)
            );
            Ok::<(), Error>(())
        };
        approve(&identical)?;
        let retained = journal.projection.lock().unwrap().approvals[0]
            .as_ref()
            .unwrap()
            .group
            .edits()
            .next()
            .unwrap()
            .reused_operation
            .expect("existing durable receipt");
        let mut body = vec![0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, 0, &mut body).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(body, identical);
        assert_eq!(pool.files_reused_approvals()?, Some(1));
        let pinned = std::thread::scope(|threads| {
            let (seal, ready) = std::sync::mpsc::channel();
            let (resume, resumed) = std::sync::mpsc::channel::<()>();
            let pool = &pool;
            let worker = threads.spawn(move || {
                journal.replay_after_seal(pool, || {
                    seal.send(()).unwrap();
                    let _ = resumed.recv();
                })
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            approve(&identical)?;
            approve(&identical)?;
            let (attrs, pinned) = files.pin_file(inode).map_err(file_error)?;
            assert_eq!(attrs.change, before.change + 3);
            assert_eq!(journal.shard.committed_payload_tail(), tail);
            assert_eq!(pool.files_reused_approvals()?, Some(3));
            assert_eq!(
                journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
                cut
            );
            drop(resume);
            worker.join().unwrap()?;
            Ok::<_, Error>(pinned.unwrap())
        })?;
        assert_eq!(
            journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
            cut + 1
        );
        assert!(pool.files_checkpoint_ready()?);

        let different = vec![8; BLOCK_BYTES];
        approve(&different)?;
        let (attrs, changed) = files.pin_file(inode).map_err(file_error)?;
        assert_eq!(attrs.change, before.change + 4);
        // This input matches the durable block, but an earlier ordinary approval changes it.
        approve(&identical)?;
        assert_eq!(pool.files_reused_approvals()?, Some(3));
        assert_eq!(
            journal.shard.committed_payload_tail(),
            tail + 2 * BLOCK_BYTES as u64
        );
        assert_eq!(
            journal
                .projection
                .lock()
                .unwrap()
                .approvals
                .each_ref()
                .map(|approval| approval
                    .as_ref()
                    .unwrap()
                    .group
                    .edits()
                    .next()
                    .unwrap()
                    .reused_operation),
            [Some(retained), Some(retained), None, None]
        );
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            before.change + 5
        );
        body.clear();
        pinned.copy(0, BLOCK_BYTES as u64, &mut body)?;
        assert_eq!(body, identical);
        body.clear();
        changed.unwrap().copy(0, BLOCK_BYTES as u64, &mut body)?;
        assert_eq!(body, different);
        drop((files, pool));

        // Recovery runs with reuse admission disabled and validates the old receipt before the newer body.
        let pool = Pool::open(&paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            before.change + 5
        );
        assert_eq!(
            files.read(inode, 0, &mut body).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(body, identical);
        assert!(!pool.has_pending_files_journal()?);
        Ok(())
    }

    #[test]
    fn checkpoint_reuses_canonical_body_and_still_checks_later_frames() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        use std::os::unix::fs::FileExt;

        let dir = tempfile::tempdir()?;
        let paths = [dir.path().join("pool.img")];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&paths[0], 128 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &vec![3; 4 * BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;

        let body = [7; BLOCK_BYTES];
        // Seed the canonical locator from a direct RAW frame in an earlier root.
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &body)?;
        let pool = Pool::open(&paths, limits)?;
        pool.set_files_journal_waker(|| {})?;
        let files = pool.filesystem(dataset, false)?;
        let journal = pool.files_journal.as_ref().unwrap();
        let writes = [0, 1, 2, 3].map(|block| (block * BLOCK_BYTES as u64, body.as_slice()));
        let approve = || {
            assert_eq!(
                files
                    .write_journal_group_checked(inode, &writes, |_| Ok(()))
                    .map_err(file_error)?,
                Some(vec![BLOCK_BYTES; 4]),
            );
            Ok::<_, Error>(())
        };
        approve()?;
        let pre = pool.store.telemetry();
        pool.checkpoint_files_journal()?;
        let post = pool.store.telemetry();
        // This fixture uses whole raw frames. The byte range admits five
        // bodies (four approvals and one canonical) plus small metadata
        // lookups, but rejects an extra full body read.
        let read_bytes = post.read_bytes - pre.read_bytes;
        let block = BLOCK_BYTES as u64;
        assert!(
            (5 * block..6 * block).contains(&read_bytes),
            "read {read_bytes} bytes"
        );

        approve()?;
        let cut = journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?;
        let generation = pool.store.generation()?;
        let address = {
            let projection = journal.projection.lock().unwrap();
            let group = projection.approvals[0].as_ref().unwrap().group;
            let later = group.edits().last().unwrap();
            journal.shard.segment_address(
                group.approved.extent(),
                later.payload_offset,
                BLOCK_BYTES,
            )?
        };
        let payload = sidecar(&pool)?.join(format!("payload-{:016x}", address.segment));
        std::fs::OpenOptions::new()
            .write(true)
            .open(payload)?
            .write_all_at(&[9], u64::from(address.offset))?;
        assert!(matches!(
            pool.checkpoint_files_journal(),
            Err(Error::Corruption(message)) if message == "approved journal frame digest differs"
        ));
        assert_eq!(pool.store.generation()?, generation);
        assert_eq!(
            journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
            cut
        );
        assert!(journal.shard.has_pending()?);
        Ok(())
    }

    #[test]
    fn online_group_projects_in_approval_order_and_replays_one_cut() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("pool.img");
        let paths = [path.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&path, 512 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &vec![3; 3 * BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &[3; BLOCK_BYTES])?;
        let pool = Pool::open(&paths, limits.clone())?;
        let files = pool.filesystem(dataset, false)?;
        pool.set_files_journal_waker(|| {})?;
        let (old, initial) = files.pin_file(inode).map_err(file_error)?;
        let initial = initial.unwrap();
        let before = pool.store.generation()?;
        // Non-sorted offsets exercise distinct approval order and streaming order.
        let high = [7; BLOCK_BYTES];
        let low = [9; BLOCK_BYTES];
        let writes = [
            (2 * BLOCK_BYTES as u64, high.as_slice()),
            (0, low.as_slice()),
        ];
        assert!(matches!(
            files.write_journal_group_checked(inode, &writes, |_| Err(
                filesystem::model::Error::Permission
            )),
            Err(filesystem::model::Error::Permission)
        ));
        assert!(!pool.files_checkpoint_ready()?);
        assert_eq!(
            files
                .write_journal_group_checked(inode, &writes, |a| {
                    assert_eq!(a, &old);
                    Ok(())
                })
                .map_err(file_error)?,
            Some(vec![BLOCK_BYTES; 2])
        );
        assert_eq!(pool.store.generation()?, before);
        let (current, pinned) = files.pin_file(inode).map_err(file_error)?;
        assert_eq!(current.change, old.change + 2);
        let mut out = Vec::new();
        initial.copy(0, current.size, &mut out)?;
        assert!(out.iter().all(|&value| value == 3));
        out.clear();
        pinned.unwrap().copy(0, current.size, &mut out)?;
        assert_eq!(&out[..BLOCK_BYTES], &low);
        assert!(
            out[BLOCK_BYTES..2 * BLOCK_BYTES]
                .iter()
                .all(|&value| value == 3)
        );
        assert_eq!(&out[2 * BLOCK_BYTES..], &high);
        let second = [
            (0, high.as_slice()),
            (2 * BLOCK_BYTES as u64, low.as_slice()),
        ];
        let journal = pool.files_journal.as_ref().unwrap();
        std::thread::scope(|threads| -> Result<()> {
            let (sealed, ready) = std::sync::mpsc::channel();
            let (resume, resume_rx) = std::sync::mpsc::channel::<()>();
            let pool = &pool;
            let worker = threads.spawn(move || {
                journal.replay_after_seal(pool, || {
                    sealed.send(()).unwrap();
                    let _ = resume_rx.recv();
                })
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(!pool.files_checkpoint_due()?);
            let rejected = [
                (0, high.as_slice()),
                (BLOCK_BYTES as u64, high.as_slice()),
                (2 * BLOCK_BYTES as u64, high.as_slice()),
            ];
            let tail = journal.shard.committed_payload_tail();
            assert!(matches!(
                files
                    .write_journal_group_checked(inode, &rejected, |_| Ok(()))
                    .map_err(file_error),
                Err(Error::ResourceExhausted(_))
            ));
            assert!(pool.files_checkpoint_due()?);
            assert_eq!(journal.shard.committed_payload_tail(), tail);
            assert_eq!(pool.store.generation()?, before);
            assert_eq!(
                files.getattr(inode).map_err(file_error)?.change,
                old.change + 2
            );
            assert!(
                files
                    .write_journal_group_checked(inode, &second, |attrs| {
                        assert_eq!(attrs.change, old.change + 2);
                        Ok(())
                    })
                    .map_err(file_error)?
                    .is_some()
            );
            assert!(pool.files_checkpoint_due()?);
            assert!(matches!(
                files
                    .write_journal_group_checked(inode, &writes, |_| Ok(()))
                    .map_err(file_error),
                Err(Error::ResourceExhausted(_))
            ));
            assert_eq!(pool.store.generation()?, before);
            drop(resume);
            worker.join().unwrap()
        })?;
        assert_eq!(pool.store.generation()?, before + 1);
        assert!(pool.files_checkpoint_ready()?);
        assert!(!pool.files_checkpoint_due()?);
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            old.change + 4
        );
        assert_eq!(
            files.read(inode, 0, &mut out).map_err(file_error)?,
            3 * BLOCK_BYTES
        );
        assert_eq!(&out[..BLOCK_BYTES], &high);
        assert_eq!(&out[2 * BLOCK_BYTES..], &low);
        drop((files, pool));
        let pool = Pool::open(&paths, limits.clone())?;
        let files = pool.filesystem(dataset, false)?;
        assert_eq!(pool.store.generation()?, before + 2);
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            old.change + 4
        );
        assert_eq!(
            files.read(inode, 0, &mut out).map_err(file_error)?,
            3 * BLOCK_BYTES
        );
        assert_eq!(&out[..BLOCK_BYTES], &high);
        assert_eq!(&out[2 * BLOCK_BYTES..], &low);
        assert!(!pool.has_pending_files_journal()?);
        pool.set_files_journal_waker(|| {})?;
        assert!(
            files
                .write_journal_group_checked(inode, &writes, |_| Ok(()))
                .map_err(file_error)?
                .is_some()
        );
        let (_, earlier) = files.pin_file(inode).map_err(file_error)?;
        let discarded: Vec<_> = {
            let journal = pool.files_journal.as_ref().unwrap();
            let projection = journal.projection.lock().unwrap();
            projection.approvals[0]
                .as_ref()
                .unwrap()
                .group
                .edits()
                .map(|edit| PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: edit.write.operation,
                    content_hash: edit.hash,
                    logical_bytes: BLOCK_BYTES as u64,
                })
                .collect()
        };
        assert!(
            files
                .write_journal_group_checked(inode, &second, |_| Ok(()))
                .map_err(file_error)?
                .is_some()
        );
        assert!(pool.files_checkpoint_due()?);
        assert_eq!(pool.store.generation()?, before + 2);
        pool.checkpoint_files_journal()?;
        assert_eq!(pool.store.generation()?, before + 3);
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            old.change + 8
        );
        assert!(!pool.has_pending_files_journal()?);
        out.clear();
        earlier.unwrap().copy(0, 3 * BLOCK_BYTES as u64, &mut out)?;
        assert_eq!(&out[..BLOCK_BYTES], &low);
        assert_eq!(&out[2 * BLOCK_BYTES..], &high);
        for receipt in &discarded {
            assert!(matches!(
                pool.blob().manifest(receipt),
                Err(Error::NotFound)
            ));
        }
        drop(files);
        pool.drain(Duration::from_secs(1))?;
        crate::gc::collect(&pool, crate::gc::Options::default())?;
        drop(pool);
        let pool = Pool::open(&paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        out.fill(0);
        assert_eq!(
            files.read(inode, 0, &mut out).map_err(file_error)?,
            3 * BLOCK_BYTES
        );
        assert_eq!(&out[..BLOCK_BYTES], &high);
        assert_eq!(&out[2 * BLOCK_BYTES..], &low);
        Ok(())
    }

    #[test]
    fn mixed_inode_approval_recovers_one_cut_with_original_locators() -> Result<()> {
        check_mixed_inode_approval_reopen(Limits::default(), false)
    }

    #[test]
    fn split_files_budget_reopens_four_durable_edits_with_pending_s3() -> Result<()> {
        check_mixed_inode_approval_reopen(split_files_limits(), true)
    }

    fn split_files_limits() -> Limits {
        Limits {
            memory_bytes: 24 << 20,
            cache_bytes: 1536 << 10,
            max_read_views: 12,
            max_write_waiters: 12,
            max_result_bytes: 12 << 20,
            ..Limits::default()
        }
    }

    #[test]
    fn split_files_budget_certifies_online_with_s3_input_held() -> Result<()> {
        use filesystem::model::{Kind, SetAttributes};
        use std::{
            io::{self, Cursor, Read},
            sync::mpsc,
            thread,
        };

        struct GatedInput<'a> {
            body: Cursor<&'a [u8]>,
            ready: Option<mpsc::Sender<()>>,
            release: mpsc::Receiver<()>,
        }
        impl Read for GatedInput<'_> {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                if self.body.position() == self.body.get_ref().len() as u64
                    && let Some(ready) = self.ready.take()
                {
                    ready.send(()).map_err(io::Error::other)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(io::Error::other)?;
                }
                self.body.read(output)
            }
        }

        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let mut pool = Pool::create_image(&image, 256 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "target", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[1; 4 * BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(paths, limits, inode, 0, &[1; BLOCK_BYTES])?;

        let limits = split_files_limits();
        let pool = Pool::open(paths, limits.clone())?;
        let journal = pool.files_journal.as_ref().unwrap();
        assert_eq!(pool.store.limits().memory_bytes, 24 << 20);
        let files = pool.filesystem(dataset, false)?;
        assert_eq!(files.max_atomic_write_blocks(), None);
        assert_eq!(files.max_write_group_blocks(), None);
        assert!(
            files
                .reserve_write_buffer(BLOCK_BYTES)
                .map_err(file_error)?
                .is_none()
        );
        pool.set_files_journal_waker(|| {})?;
        assert_eq!(files.max_atomic_write_blocks(), None);
        assert_eq!(files.max_write_group_blocks(), Some(4));
        let start = files.getattr(inode).map_err(file_error)?;
        let cut = journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?;
        let generation = pool.store.generation()?;
        let bodies = [2, 3, 4, 5].map(|byte| [byte; BLOCK_BYTES]);
        for (index, body) in bodies.iter().enumerate() {
            let attrs = files.getattr(inode).map_err(file_error)?;
            assert_eq!(
                files
                    .write_journal_checked(
                        inode,
                        attrs.generation,
                        attrs.change,
                        (index * BLOCK_BYTES) as u64,
                        body,
                    )
                    .map_err(file_error)?,
                Some(BLOCK_BYTES)
            );
        }
        assert!(pool.files_checkpoint_due()?);
        assert_eq!(pool.store.generation()?, generation);

        let objects = pool.user_objects();
        let first_body = [6; BLOCK_BYTES];
        let pending = objects.put_object_bytes(
            dataset,
            "already-approved",
            &first_body,
            model::ObjectCondition::Missing,
            &[],
        )?;
        let mut s3_body = vec![0; 1024 * 1024];
        blake3::Hasher::new()
            .update(b"active S3 buffer during Files checkpoint")
            .finalize_xof()
            .fill(&mut s3_body);
        let usage = || {
            let stats = pool.store.budget_stats();
            stats.used_bytes - stats.cache_bytes
        };
        let hold_checkpoint_pressure = || {
            // Keep 1 MiB free so the 2 MiB writer workspace is denied without
            // relying on the size of a codec's temporary reservation.
            let remaining = limits
                .memory_bytes
                .checked_sub(usage() + (1 << 20))
                .expect("fixture leaves 1 MiB before memory pressure");
            pool.store.reserve_memory(remaining)
        };
        let before_input = usage();
        let active = thread::scope(|threads| -> Result<_> {
            let (ready, parked) = mpsc::channel();
            let (release, resumed) = mpsc::channel();
            let mut input = GatedInput {
                body: Cursor::new(s3_body.as_slice()),
                ready: Some(ready),
                release: resumed,
            };
            let objects = &objects;
            let worker = threads.spawn(move || {
                objects.put_object(
                    dataset,
                    "active-upload",
                    &mut input,
                    model::ObjectCondition::Missing,
                    &[],
                )
            });
            parked.recv_timeout(Duration::from_secs(5)).unwrap();
            let input_held = usage();
            assert!(input_held > before_input + s3_body.len());
            {
                let _pressure = hold_checkpoint_pressure()?;
                assert!(matches!(
                    pool.checkpoint_files_journal(),
                    Err(Error::ResourceExhausted(message)) if message == "raw store memory budget exhausted"
                ));
                assert!(pool.has_pending_files_journal()?);
                assert_eq!(pool.store.generation()?, generation);
            }
            pool.checkpoint_files_journal()?;
            assert_eq!(pool.store.generation()?, generation + 1);
            assert_eq!(
                journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
                cut + 4
            );
            assert!(!pool.has_pending_files_journal()?);
            assert!(pool.has_pending_object_journal()?);
            let held_after_cut = usage();
            release.send(()).unwrap();
            let object = worker.join().unwrap()?;
            let after_upload = usage();
            assert!(held_after_cut > after_upload + s3_body.len());
            let peak = pool.store.budget_stats().peak_bytes;
            eprintln!(
                "24 MiB Store online peak={peak} input_held={} input_released={}",
                input_held - before_input,
                held_after_cut - after_upload,
            );
            Ok(object)
        })?;

        // Two bodies already have canonical locators. The other two share a new
        // body and must be compared across separate approved journal extents.
        let new_body = vec![45; BLOCK_BYTES];
        let revised = [
            bodies[0].as_slice(),
            bodies[1].as_slice(),
            &new_body,
            &new_body,
        ];
        let writes =
            std::array::from_fn::<_, 4, _>(|index| ((index * BLOCK_BYTES) as u64, revised[index]));
        let before_group = usage();
        let receive_bytes = 4 * BLOCK_BYTES;
        let buffer = files
            .reserve_write_buffer(receive_bytes)
            .map_err(file_error)?
            .expect("online journal can reserve grouped receive buffers at 24 MiB");
        assert_eq!(usage(), before_group + receive_bytes);
        assert_eq!(
            files
                .write_journal_group_checked(inode, &writes, |_| Ok(()))
                .map_err(file_error)?,
            Some(vec![BLOCK_BYTES; 4])
        );
        drop(buffer);

        let views = (0..limits.max_read_views)
            .map(|_| pool.store.snapshot())
            .collect::<Result<Vec<_>>>()?;
        let retained = |view: &Snapshot| -> Result<()> {
            assert!(!pool.store.is_fenced());
            journal.shard.healthy()?;
            assert!(pool.has_pending_files_journal()?);
            assert_eq!(pool.store.generation()?, generation + 1);
            assert_eq!(journal.shard.checkpoint_sequence(view)?, cut + 4);
            Ok(())
        };
        let pressure = hold_checkpoint_pressure()?;
        assert!(matches!(
            pool.checkpoint_files_journal(),
            Err(Error::ResourceExhausted(message)) if message == "raw store memory budget exhausted"
        ));
        retained(&views[0])?;
        drop(pressure);

        pool.checkpoint_files_journal()?;
        assert_eq!(pool.store.generation()?, generation + 2);
        assert!(matches!(
            pool.store.snapshot(),
            Err(Error::ResourceExhausted(message)) if message == "raw read-view limit reached"
        ));
        drop(views);
        assert_eq!(
            journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
            cut + 5
        );
        assert!(!pool.has_pending_files_journal()?);
        drop((files, objects));
        pool.drain(Duration::from_secs(5))?;
        drop(pool);

        let below_floor = Limits {
            memory_bytes: MIN_ONLINE_MEMORY_BYTES - 1,
            ..limits.clone()
        };
        let pool = Pool::open(paths, limits)?;
        let files = pool.filesystem(dataset, false)?;
        let attrs = files.getattr(inode).map_err(file_error)?;
        assert_eq!(attrs.generation, start.generation);
        assert_eq!(attrs.change, start.change + 8);
        let mut actual = [0; BLOCK_BYTES];
        for (index, expected) in revised.iter().enumerate() {
            assert_eq!(
                files
                    .read(inode, (index * BLOCK_BYTES) as u64, &mut actual)
                    .map_err(file_error)?,
                BLOCK_BYTES
            );
            assert_eq!(actual.as_slice(), *expected);
        }
        for (object, expected) in [
            (&pending, first_body.as_slice()),
            (&active, s3_body.as_slice()),
        ] {
            let mut actual = Vec::new();
            pool.user_objects()
                .get_range(object, 0, expected.len() as u64, &mut actual)?;
            assert_eq!(actual, expected);
        }
        drop((files, pool));
        let below = Pool::open(paths, below_floor)?;
        let generation = below.store.generation()?;
        assert!(matches!(
            below.set_files_journal_waker(|| {}),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(below.store.generation()?, generation);
        assert!(!below.has_pending_files_journal()?);
        Ok(())
    }

    fn check_mixed_inode_approval_reopen(reopen_limits: Limits, pending_s3: bool) -> Result<()> {
        use filesystem::{
            PreparedGroupError,
            model::{Kind, SetAttributes},
        };

        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let mut pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        if pending_s3 {
            pool.enable_object_journal()?;
        }
        let files = pool.filesystem(dataset, true)?;
        let create = |name| {
            let inode = files
                .create_node(1, name, Kind::File, &SetAttributes::default(), None)
                .map_err(file_error)?;
            files
                .write(inode, 0, &vec![1; 2 * BLOCK_BYTES])
                .map_err(file_error)?;
            Ok::<_, Error>(inode)
        };
        let (a, b) = (create("first")?, create("second")?);
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(&paths, limits.clone(), a, 0, &[1; BLOCK_BYTES])?;

        let pool = Pool::open(&paths, limits.clone())?;
        pool.set_files_journal_waker(|| {})?;
        let journal = pool.files_journal.as_ref().unwrap();
        let files = pool.filesystem(dataset, false)?;
        let prior = [a, b].map(|inode| files.getattr(inode).unwrap());
        let generation = pool.store.generation()?;
        let cut = journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?;
        let tail = journal.shard.committed_payload_tail();
        let bodies = [2, 3, 4, 5].map(|byte| [byte; BLOCK_BYTES]);
        let writes = [
            (a, 0, bodies[0].as_slice()),
            (b, 0, bodies[1].as_slice()),
            (a, BLOCK_BYTES as u64, bodies[2].as_slice()),
            (b, BLOCK_BYTES as u64, bodies[3].as_slice()),
        ];
        assert!(matches!(
            files.write_journal_group_across_inodes_checked(&writes, |attrs| {
                if attrs.inode == b {
                    return Err(filesystem::model::Error::Permission);
                }
                Ok(())
            }),
            Err(PreparedGroupError::Rejected {
                inode,
                error: filesystem::model::Error::Permission,
            }) if inode == b
        ));
        assert!(!journal.shard.has_pending()?);
        assert_eq!(journal.shard.committed_payload_tail(), tail);
        assert_eq!(pool.store.generation()?, generation);
        assert_eq!(
            files
                .write_journal_group_across_inodes_checked(&writes, |_| Ok(()))
                .unwrap(),
            Some(vec![BLOCK_BYTES; 4])
        );
        assert_eq!(pool.store.generation()?, generation);
        let mut receipts = Vec::new();
        let mut modified = None;
        files_write::visit_pending_groups(&journal.shard, 4, |group| {
            assert!(receipts.is_empty());
            assert_eq!(group.approved.sequence(), cut + 1);
            assert_eq!(group.len(), 4);
            for edit in group.edits() {
                let address = journal.shard.segment_address(
                    group.approved.extent(),
                    edit.payload_offset,
                    BLOCK_BYTES,
                )?;
                receipts.push((
                    PreparedReceipt {
                        dataset_id: dataset,
                        operation_id: edit.write.operation,
                        content_hash: edit.hash,
                        logical_bytes: BLOCK_BYTES as u64,
                    },
                    address,
                ));
                modified = Some(edit.write.edit.timestamp);
            }
            Ok(())
        })?;
        assert_eq!(receipts.len(), 4);

        let object = if pending_s3 {
            let mut body = vec![0; 1024 * 1024];
            blake3::Hasher::new()
                .update(b"four-edit Files replay with pending S3")
                .finalize_xof()
                .fill(&mut body);
            let object = pool.user_objects().put_object_bytes(
                dataset,
                "pending-object",
                &body,
                model::ObjectCondition::Missing,
                &[],
            )?;
            assert!(pool.has_pending_object_journal()?);
            assert_eq!(pool.store.generation()?, generation);
            Some((object, body))
        } else {
            None
        };

        let mut tx = pool.store.begin_write()?;
        tx.inject_fault(Some(volume::device::FaultInjection {
            event: 1,
            action: volume::device::FaultAction::FailBefore,
        }))?;
        tx.abort()?;
        assert!(pool.checkpoint_files_journal().is_err());
        assert!(pool.store.is_fenced());
        assert_eq!(pool.store.generation()?, generation);
        drop((files, pool));

        let pool = Pool::open(&paths, reopen_limits.clone())?;
        if pending_s3 {
            let peak = pool.raw_store().budget_stats().peak_bytes;
            assert!(peak <= reopen_limits.memory_bytes);
            eprintln!("Files and pending S3 restart Store peak {peak} bytes");
        }
        let files = pool.filesystem(dataset, false)?;
        assert_eq!(pool.store.limits().memory_bytes, reopen_limits.memory_bytes);
        let recovered_generation = generation + 1 + u64::from(pending_s3);
        assert_eq!(pool.store.generation()?, recovered_generation);
        assert!(!pool.has_pending_files_journal()?);
        let journal = pool.files_journal.as_ref().unwrap();
        assert_eq!(
            journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?,
            cut + 1
        );
        if let Some((object, body)) = object {
            assert!(!pool.has_pending_object_journal()?);
            let objects = pool.user_objects();
            assert_eq!(objects.head_object(dataset, "pending-object")?, object);
            let mut actual = Vec::new();
            objects.get_range(&object, 0, body.len() as u64, &mut actual)?;
            assert_eq!(actual, body);
        }
        for (index, inode) in [a, b].into_iter().enumerate() {
            let attrs = files.getattr(inode).map_err(file_error)?;
            assert_eq!(attrs.generation, prior[index].generation);
            assert_eq!(attrs.change, prior[index].change + 2);
            assert_eq!(Some(attrs.mtime), modified);
            assert_eq!(Some(attrs.ctime), modified);
            let mut actual = [0; BLOCK_BYTES];
            for block in 0..2 {
                let offset = (block * BLOCK_BYTES) as u64;
                assert_eq!(
                    files.read(inode, offset, &mut actual).map_err(file_error)?,
                    BLOCK_BYTES
                );
                assert_eq!(actual, bodies[2 * block + index]);
            }
        }
        for (receipt, address) in receipts {
            let mut manifest = pool.blob().manifest(&receipt)?;
            let chunk = manifest.next_chunk()?.unwrap();
            assert_eq!(manifest.locator(chunk.handle)?.address, address);
            assert!(manifest.next_chunk()?.is_none());
        }
        drop((files, pool));
        let pool = Pool::open(&paths, reopen_limits)?;
        assert_eq!(pool.store.generation()?, recovered_generation);
        assert!(!pool.has_pending_files_journal()?);
        Ok(())
    }

    #[test]
    fn replay_preserves_a_group_across_the_four_overwrite_cut() -> Result<()> {
        use std::os::unix::fs::FileExt;

        let root = tempfile::tempdir()?;
        let image = root.path().join("pool.img");
        let paths = [image.clone()];
        let limits = Limits::default();
        let dataset = DatasetId(7);
        let pool = Pool::create_image(&image, 128 << 20, limits.clone())?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(
                1,
                "target",
                filesystem::model::Kind::File,
                &filesystem::model::SetAttributes::default(),
                None,
            )
            .map_err(file_error)?;
        files
            .write(inode, 0, &vec![1; 3 * BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(&paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(&paths, limits.clone(), inode, 0, &[2; BLOCK_BYTES])?;
        drop(Pool::open(&paths, limits.clone())?);

        let (store, format) =
            Pool::open_store(Group::open_without_repair(&paths)?, limits.clone())?;
        let before = store.generation()?;
        let pool = Pool::from_open_store(store)?;
        let journal = open_bound(&pool, format)?.unwrap();
        let start = journal.shard.checkpoint_sequence(&pool.store.snapshot()?)?;
        let files = pool.filesystem(dataset, false)?;
        let write = files
            .describe_journal_overwrite(inode, 0)
            .map_err(file_error)?;
        let append_single = |step: u64| {
            let approved = FileWrite {
                edit: filesystem::JournalBlockEdit {
                    predecessor_change: write.predecessor_change + step,
                    ..write
                },
                operation: OperationId(journal.shard.next_operation_id()?),
            };
            files_write::append(
                &journal.shard,
                approved,
                &[10 + step as u8; BLOCK_BYTES],
                |_| Ok(()),
            )
        };
        for step in 0..3 {
            append_single(step)?;
        }
        let group = [1, 2].map(|block| JournalBlockEdit {
            offset: block * BLOCK_BYTES as u64,
            predecessor_change: write.predecessor_change + block + 2,
            ..write
        });
        files_write::append_group(
            &journal.shard,
            &group,
            &[&[13; BLOCK_BYTES], &[14; BLOCK_BYTES]],
            |_| Ok(()),
        )?;
        append_single(5)?;
        assert_eq!(pool.store.generation()?, before);
        let mut block = [0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, 0, &mut block).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(block, [2; BLOCK_BYTES]);
        drop((files, journal, pool));
        let pool = Pool::open(&paths, limits)?;
        assert_eq!(pool.store.generation()?, before + 2);
        // The previous root must stop before the group, even though it has one free edit slot.
        let image = std::fs::File::open(&image)?;
        let mut first = None;
        for offset in volume::format::ROOT_OFFSETS {
            let mut page = [0; volume::PAGE_BYTES];
            image.read_exact_at(&mut page, offset)?;
            let root = volume::format::Root::decode(&page)?;
            if root.generation == before + 1 {
                first = Some(root);
            }
        }
        let snapshot = pool.store.snapshot()?;
        let mut cut_key = *b"\x80volume/shard-cut/\x00\x00";
        cut_key[18..].copy_from_slice(&SHARD.to_be_bytes());
        let cut = volume::tree::Tree::new(first.unwrap().app_root)
            .get(&snapshot, &cut_key)?
            .unwrap();
        assert_eq!(
            u64::from_be_bytes(cut[16..24].try_into().unwrap()),
            start + 3
        );
        drop(snapshot);
        let files = pool.filesystem(dataset, false)?;
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            write.predecessor_change + 6
        );
        assert_eq!(
            pool.files_journal
                .as_ref()
                .unwrap()
                .shard
                .checkpoint_sequence(&pool.store.snapshot()?)?,
            start + 5
        );
        for (index, byte) in [15, 13, 14].into_iter().enumerate() {
            assert_eq!(
                files
                    .read(inode, (index * BLOCK_BYTES) as u64, &mut block)
                    .map_err(file_error)?,
                BLOCK_BYTES
            );
            assert_eq!(block, [byte; BLOCK_BYTES]);
        }
        assert!(!pool.has_pending_files_journal()?);
        Ok(())
    }
}
