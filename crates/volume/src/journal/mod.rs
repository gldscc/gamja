//! Shard-local append and durability. Namespace materialization is a separate COW transaction.
#[cfg(test)]
mod derived;
mod format;
use crate::device::frame_io as frames;
mod index;
mod intake;
#[cfg(any(test, feature = "journal-pipeline-experiment"))]
mod pipeline;
mod proof;
mod segments;

pub use format::{ApprovedExtent, Extent, MAX_MUTATION_BYTES, Record};
use format::{Cursor, HEADER, INTAKE_BIT, Identity, Page, corrupt, lane};
pub use index::{CheckpointedPages, Index, IndexPage, ProjectedCheckpoint};
#[cfg(feature = "journal-pipeline-experiment")]
pub use index::{
    PipelineCheckpointPlan, PipelinePageIndex, PipelineReuseScan, PipelineReuseWindow,
};
pub use intake::{Intake, SealedIntake};
#[cfg(any(test, feature = "journal-pipeline-experiment"))]
pub use pipeline::PipelineShard;
use proof::ProofIo;
pub use segments::is_segment_address;
pub(crate) use segments::{DEVICES, Segments};

/// A durable reuse frontier and a cold, per-owner report of completed grants.
#[derive(Clone, Copy, Default)]
pub struct PipelineReuseStatus {
    pub cycles: u64,
    pub grants: u64,
    pub prepared_windows: u64,
    pub retired_through: u64,
    pub last_start_unix_ns: u64,
    pub last_elapsed_ns: u64,
    pub last_moved_pages: usize,
}

use crate::{
    Error, PAGE_BYTES, Result, Snapshot, Store, Transaction,
    budget::MemoryLease,
    device::{IoFile, JournalPhase},
    transaction::{Kind, Permit},
};
use std::{
    cell::Cell,
    fs::{self, File, OpenOptions},
    ops::Deref,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const DATA_MAGIC: &[u8; 8] = b"GJDATA01";
const SEGMENTED_LOG_MAGIC: &[u8; 8] = b"GJPACK01";
const MIXED_LOG_MAGIC: &[u8; 8] = b"GJPACK02";
const LOG_MAGIC: &[u8; 8] = b"GJJOUR01";
pub const SLOTS: u64 = 64;
const LOG_LENGTH: u64 = PAGE_BYTES as u64 * (1 + 2 * SLOTS);
const MIXED_LOG_LENGTH: u64 = LOG_LENGTH + HEADER * (SLOTS + 1);
const BUFFER_CHARGE: usize = PAGE_BYTES * 6;

struct State {
    committed: Cursor,
    checkpointed: Cursor,
    #[cfg(test)]
    derived: Option<Cursor>,
}

/// Verify the descriptor and its complete payload via a reader bounded to this record.
pub type FrameVerifier =
    fn(&Record, &Store, &mut dyn FnMut(u64, &mut [u8]) -> Result<()>) -> Result<()>;

pub struct Shard {
    frame_verifier: Option<FrameVerifier>,
    owner: u64,
    identity: Identity,
    data: IoFile,
    segments: Option<Arc<Segments>>,
    log: IoFile,
    compact_proof: Option<ProofIo>,
    compact_slots_written: AtomicU64,
    // One append may own the unpublished tail while checkpoints advance their cut.
    writer: Mutex<()>,
    state: Mutex<State>,
    published_tail: AtomicU64,
    published_sequence: AtomicU64,
    fenced: AtomicBool,
    // Checkpoint never holds the state lock during COW or sync.
    checkpointer: Mutex<()>,
    store: Arc<Store>,
}

pub struct Append<'a> {
    shard: &'a Shard,
    cursor: Cursor,
    _writer: MutexGuard<'a, ()>,
    offset: u64,
    segment: Option<Arc<IoFile>>,
    bytes: u64,
    hash: [u8; 32],
    framed: bool,
    joinable: bool,
    payload_stable: bool,
    reply_memory: MemoryLease,
    _permit: Permit,
    _memory: MemoryLease,
    _intake: Option<intake::IntakeLease>,
}

pub struct PublishedRecord {
    record: Record,
    _memory: MemoryLease,
}

enum AppendMode {
    Buffered,
    StableSingleTransfer,
    EmptyIndexEdit,
    ProofOnly,
}

impl Deref for PublishedRecord {
    type Target = Record;

    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

fn page_at(file: &IoFile, offset: u64) -> Result<Page> {
    let mut page = [0; PAGE_BYTES];
    file.read_exact_at(&mut page, offset)?;
    Ok(page)
}

fn offsets(sequence: u64) -> [u64; 2] {
    let start = 1 + 2 * proof_slot(sequence);
    [start * PAGE_BYTES as u64, (start + 1) * PAGE_BYTES as u64]
}

fn proof_slot(sequence: u64) -> u64 {
    (sequence - 1) % SLOTS
}

fn compact_offset(sequence: u64) -> u64 {
    // Each pair straddles a page boundary. Neighbors share one page only.
    LOG_LENGTH + proof_slot(sequence) * HEADER
}

fn open_file(path: &Path, create: bool, directory: &IoFile) -> Result<IoFile> {
    IoFile::from_directory(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(create)
            .open(path)?,
        directory,
    )
}

fn lock(file: &File) -> Result<()> {
    file.try_lock()
        .map_err(|e| Error::Conflict(format!("shard journal already owned: {e}")))
}

fn sync_parent(path: &Path) -> Result<()> {
    IoFile::new(File::open(
        path.parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?)
    .sync_all()?;
    Ok(())
}

fn next_owner() -> Result<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| Error::ResourceExhausted("shard owner identities exhausted".into()))
}

impl Shard {
    pub fn checkpoint_cost(&self) -> crate::budget::WriteCost {
        let marker = self.identity.checkpoint_key();
        crate::budget::WriteCost {
            operations: 2,
            bytes: 2 * marker.len() + if self.is_segmented() { 40 } else { 32 },
        }
    }

    pub fn has_binding(store: &Store, shard: u16) -> Result<bool> {
        Ok(store.get(&Identity::checkpoint_key_for(shard))?.is_some())
    }

    /// Create an independent shard in a fresh directory belonging to this Pool.
    pub fn create(directory: &Path, store: Arc<Store>, shard: u16, capacity: u64) -> Result<Self> {
        Self::create_with_payload(directory, store, shard, capacity, false, None, |_| Ok(()))
    }

    pub fn create_segmented(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        Self::create_with_payload(directory, store, shard, i64::MAX as u64, true, None, |_| {
            Ok(())
        })
    }

    pub fn create_segmented_with_frame_verifier(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        verify: FrameVerifier,
    ) -> Result<Self> {
        Self::create_segmented_with_binding(directory, store, shard, verify, |_| Ok(()))
    }

    /// Publish application binding records and the zero cursor in one transaction after syncing
    /// the journal files. The callback must only stage records in the supplied transaction.
    pub fn create_segmented_with_binding(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        verify: FrameVerifier,
        bind: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<Self> {
        Self::create_with_payload(
            directory,
            store,
            shard,
            i64::MAX as u64,
            true,
            Some(verify),
            bind,
        )
    }

    /// Prepare two private lanes, then publish both zero cursors and the application binding.
    /// The callback only stages records in the supplied transaction and receives the durable path.
    pub fn create_segmented_pair_with_binding(
        anchor: &Path,
        store: Arc<Store>,
        shards: [u16; 2],
        verify: FrameVerifier,
        bind: impl FnOnce(&mut Transaction<'_>, &Path) -> Result<()>,
    ) -> Result<[Self; 2]> {
        if !anchor.is_absolute()
            || shards[0] == shards[1]
            || !shards.into_iter().all(Segments::supports_shard)
        {
            return Err(Error::InvalidArgument("invalid segmented journal pair"));
        }
        let snapshot = store.snapshot()?;
        for shard in shards {
            if snapshot
                .get(&Identity::checkpoint_key_for(shard))?
                .is_some()
                || store.inner.journal_segments[usize::from(shard)]
                    .get()
                    .is_some()
            {
                return Err(Error::Conflict(
                    "Pool already has this shard binding".into(),
                ));
            }
        }
        drop(snapshot);

        let (_, directory) = Self::prepare_instance_path(anchor)?;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&directory)?;
        sync_parent(&directory)?;

        let prepare = |lane: usize| {
            Self::prepare_payload(
                &directory.join(lane.to_string()),
                store.clone(),
                shards[lane],
                i64::MAX as u64,
                true,
                Some(verify),
            )
        };
        Self::bind_prepared([prepare(0)?, prepare(1)?], &store, |tx| {
            bind(tx, &directory)
        })
    }

    /// Publish a segmented lane in a fresh instance without adopting existing sidecar files.
    pub fn create_segmented_instance_with_binding(
        anchor: &Path,
        store: Arc<Store>,
        shard: u16,
        verify: FrameVerifier,
        bind: impl FnOnce(&mut Transaction<'_>, u128) -> Result<()>,
    ) -> Result<Self> {
        if !anchor.is_absolute() || !Segments::supports_shard(shard) {
            return Err(Error::InvalidArgument("invalid segmented journal instance"));
        }
        if Self::has_binding(&store, shard)? {
            return Err(Error::Conflict(
                "Pool already has this shard binding".into(),
            ));
        }
        let (instance, directory) = Self::prepare_instance_path(anchor)?;
        Self::create_segmented_with_binding(&directory, store, shard, verify, |tx| {
            bind(tx, instance)
        })
    }

    /// Resolve the exact instance published by the application binding.
    pub fn instance_directory(anchor: &Path, instance: u128) -> PathBuf {
        anchor.join(format!("instance-{instance:032x}"))
    }

    fn prepare_instance_path(anchor: &Path) -> Result<(u128, PathBuf)> {
        match fs::DirBuilder::new().mode(0o700).create(anchor) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !fs::symlink_metadata(anchor)?.is_dir() {
                    return Err(Error::InvalidArgument("journal anchor is not a directory"));
                }
            }
            Err(error) => return Err(error.into()),
        }
        sync_parent(anchor)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
        let instance = u128::from_be_bytes(nonce);
        if instance == 0 {
            return Err(Error::ResourceExhausted(
                "empty journal instance identity".into(),
            ));
        }
        Ok((instance, Self::instance_directory(anchor, instance)))
    }

    fn create_with_payload(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        capacity: u64,
        segmented: bool,
        frame_verifier: Option<FrameVerifier>,
        bind: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<Self> {
        let prepared = Self::prepare_payload(
            directory,
            store.clone(),
            shard,
            capacity,
            segmented,
            frame_verifier,
        )?;
        let [shard] = Self::bind_prepared([prepared], &store, bind)?;
        Ok(shard)
    }

    fn bind_prepared<const N: usize>(
        prepared: [Self; N],
        store: &Store,
        bind: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<[Self; N]> {
        store.transaction(|tx| {
            for shard in &prepared {
                if tx.get(&shard.identity.checkpoint_key())?.is_some() {
                    return Err(Error::Conflict(
                        "Pool already has this shard binding".into(),
                    ));
                }
            }
            bind(tx)?;
            for shard in &prepared {
                shard.identity.put_cursor(tx, Cursor::EMPTY)?;
            }
            Ok(())
        })?;
        for shard in &prepared {
            if let Some(segments) = &shard.segments {
                shard.store.bind_journal_segments(segments.clone())?;
            }
        }
        Ok(prepared)
    }

    fn prepare_payload(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        capacity: u64,
        segmented: bool,
        frame_verifier: Option<FrameVerifier>,
    ) -> Result<Self> {
        if segmented && !Segments::supports_shard(shard) {
            return Err(Error::InvalidArgument(
                "journal shard has no segment address space",
            ));
        }
        if capacity <= PAGE_BYTES as u64 || capacity > i64::MAX as u64 {
            return Err(Error::InvalidArgument("invalid shard capacity"));
        }
        let owner = next_owner()?;
        let mut incarnation = [0; 16];
        getrandom::fill(&mut incarnation)
            .map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let identity = Identity {
            pool: store.id(),
            incarnation,
            shard,
            capacity,
        };
        if store.get(&identity.checkpoint_key())?.is_some() {
            return Err(Error::Conflict(
                "Pool already has this shard checkpoint".into(),
            ));
        }
        fs::create_dir(directory)?;
        let io_directory = IoFile::new(File::open(directory)?);
        store.attach_journal_io_file(&io_directory)?;
        let log_path = directory.join("publication");
        let log = open_file(&log_path, true, &io_directory)?;
        lock(&log)?;
        let data = open_file(&directory.join("payload"), true, &io_directory)?;
        data.write_all_at(&identity.encode(DATA_MAGIC), 0)?;
        data.sync_all()?;
        let mixed = segmented && ProofIo::supports_compact(&log);
        log.set_len(if mixed { MIXED_LOG_LENGTH } else { LOG_LENGTH })?;
        let magic = if mixed {
            MIXED_LOG_MAGIC
        } else if segmented {
            SEGMENTED_LOG_MAGIC
        } else {
            LOG_MAGIC
        };
        log.write_all_at(&identity.encode(magic), 0)?;
        let compact_proof = mixed.then(|| ProofIo::compact(&log_path, &log));
        log.sync_all()?;
        io_directory.sync_all()?;
        sync_parent(directory)?;
        let zero = Cursor::EMPTY;
        let segments = segmented
            .then(|| Segments::open(directory, identity, io_directory))
            .transpose()?
            .map(Arc::new);
        Ok(Self {
            frame_verifier,
            owner,
            identity,
            log,
            compact_proof,
            compact_slots_written: AtomicU64::new(0),
            data,
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: zero,
                checkpointed: zero,
                #[cfg(test)]
                derived: None,
            }),
            published_tail: AtomicU64::new(zero.tails[0]),
            published_sequence: AtomicU64::new(0),
            fenced: AtomicBool::new(false),
            checkpointer: Mutex::new(()),
            store,
        })
    }

    /// Reopen with the checkpoint cursor selected by the Pool's own durable COW root.
    pub fn open(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        Self::open_verified(directory, store, shard, None, true)
    }

    pub fn open_with_frame_verifier(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        verify: FrameVerifier,
    ) -> Result<Self> {
        Self::open_verified(directory, store, shard, Some(verify), true)
    }

    /// Open a settled journal for copying without repairing its source files.
    pub fn open_checkpointed(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        verify: FrameVerifier,
    ) -> Result<Self> {
        Self::open_verified(directory, store, shard, Some(verify), false)
    }

    fn open_verified(
        directory: &Path,
        store: Arc<Store>,
        shard: u16,
        frame_verifier: Option<FrameVerifier>,
        repair: bool,
    ) -> Result<Self> {
        let owner = next_owner()?;
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        let directory_file = if repair {
            File::open(directory)?
        } else {
            use rustix::fs::{Mode, OFlags, open};
            File::from(
                open(
                    directory,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            )
        };
        let io_directory = IoFile::new(directory_file);
        store.attach_journal_io_file(&io_directory)?;
        let open_member = |name| {
            let path = directory.join(name);
            if repair {
                return open_file(&path, false, &io_directory);
            }
            use rustix::fs::{Mode, OFlags, open};
            let file = File::from(
                open(
                    path,
                    OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)?,
            );
            if !file.metadata()?.is_file() {
                return Err(corrupt("journal member is not a regular file"));
            }
            Ok(IoFile::from_directory(file, &io_directory)?)
        };
        let log = open_member("publication")?;
        lock(&log)?;
        let header = page_at(&log, 0)?;
        let mixed = &header[..8] == MIXED_LOG_MAGIC;
        let segmented = mixed || &header[..8] == SEGMENTED_LOG_MAGIC;
        let identity = Identity::decode(
            &header,
            if mixed {
                MIXED_LOG_MAGIC
            } else if segmented {
                SEGMENTED_LOG_MAGIC
            } else {
                LOG_MAGIC
            },
        )?;
        if identity.pool != store.id()
            || identity.shard != shard
            || log.metadata()?.len() != if mixed { MIXED_LOG_LENGTH } else { LOG_LENGTH }
            || (segmented && identity.capacity != i64::MAX as u64)
        {
            return Err(corrupt("shard journal geometry or Pool mismatch"));
        }
        if mixed && !ProofIo::supports_compact(&log) {
            return Err(Error::InvalidArgument(
                "compact publication requires 4 KiB filesystem blocks",
            ));
        }
        let compact_proof = mixed.then(|| ProofIo::compact(&directory.join("publication"), &log));
        let data = open_member("payload")?;
        if Identity::decode(&page_at(&data, 0)?, DATA_MAGIC)? != identity {
            return Err(corrupt("payload and publication identities disagree"));
        }
        let marker = store
            .get(&identity.checkpoint_key())?
            .ok_or_else(|| corrupt("Pool has no durable binding for this shard"))?;
        let checkpointed = identity.read_cursor(Some(&marker))?;
        if !segmented && checkpointed.tails[1] != HEADER {
            return Err(corrupt("legacy shard contains an intake tail"));
        }
        let segments = segmented
            .then(|| Segments::open(directory, identity, io_directory))
            .transpose()?
            .map(Arc::new);
        let mut this = Self {
            frame_verifier,
            owner,
            identity,
            log,
            compact_proof,
            compact_slots_written: AtomicU64::new(0),
            data,
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: checkpointed,
                checkpointed,
                #[cfg(test)]
                derived: None,
            }),
            published_tail: AtomicU64::new(checkpointed.tails[0]),
            published_sequence: AtomicU64::new(checkpointed.sequence),
            fenced: AtomicBool::new(false),
            checkpointer: Mutex::new(()),
            store,
        };
        let committed = this.recover(checkpointed, repair)?;
        this.state.get_mut().unwrap().committed = committed;
        *this.published_tail.get_mut() = committed.tails[0];
        *this.published_sequence.get_mut() = committed.sequence;
        if let Some(segments) = &this.segments {
            this.store.bind_journal_segments(segments.clone())?;
        }
        Ok(this)
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        let state = self
            .state
            .lock()
            .map_err(|_| corrupt("shard state lock poisoned"))?;
        self.healthy()?;
        Ok(state)
    }

    /// Reject publication and new projections until an uncertain shard is reopened.
    pub fn healthy(&self) -> Result<()> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "shard journal is fenced; reopen".into(),
            ));
        }
        Ok(())
    }

    /// Stop serving this owner after its projection worker has failed.
    pub fn fence(&self) {
        self.fenced.store(true, Ordering::Release);
    }

    /// Stage a leased payload. Dropping the handle before publish leaves no visible decision.
    pub fn append(&self, payload: &[u8]) -> Result<Append<'_>> {
        self.append_parts(&[], payload)
    }

    /// Stabilize a contiguous payload as part of its write when it fits one device transfer.
    /// A larger payload retains the buffered append and one final payload barrier.
    pub fn append_single_transfer(&self, payload: &[u8]) -> Result<Append<'_>> {
        let parts = std::iter::once(payload);
        let bytes = self.checked_frame_bytes(&[], parts.clone())?;
        self.append_parts_checked(parts, bytes as u64, false, AppendMode::StableSingleTransfer)
    }

    fn append_empty_index_edit(&self) -> Result<Append<'_>> {
        self.append_parts_checked(std::iter::empty(), 0, false, AppendMode::EmptyIndexEdit)
    }

    /// Reserve an approval for a typed proof of existing data, with no new payload.
    /// Recovery passes the zero-length framed record to the shard's registered verifier.
    pub fn append_proof_only(&self) -> Result<Append<'_>> {
        self.append_parts_checked(std::iter::empty(), 0, true, AppendMode::ProofOnly)
    }

    /// Stage a bounded descriptor and caller-owned bytes without joining buffers.
    pub fn append_parts(&self, descriptor: &[u8], payload: &[u8]) -> Result<Append<'_>> {
        self.append_frames(descriptor, std::iter::once(payload))
    }

    /// Stage independently encoded frames, borrowing their existing byte reservations.
    pub fn append_frames<'a>(
        &self,
        descriptor: &'a [u8],
        frames: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<Append<'_>> {
        self.append_frame_record(descriptor, frames, false)
    }

    /// Stage a descriptor whose certified checksums authenticate every following frame.
    pub fn append_frames_with_proof<'a>(
        &self,
        descriptor: &'a [u8],
        frames: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<Append<'_>> {
        self.append_frame_record(descriptor, frames, true)
    }

    fn append_frame_record<'a>(
        &self,
        descriptor: &'a [u8],
        frames: impl Iterator<Item = &'a [u8]> + Clone,
        framed: bool,
    ) -> Result<Append<'_>> {
        let bytes = self.checked_frame_bytes(descriptor, frames.clone())?;
        let mut append = self.append_parts_checked(
            std::iter::once(descriptor).chain(frames),
            bytes as u64,
            framed,
            AppendMode::Buffered,
        )?;
        append.joinable = framed;
        Ok(append)
    }

    /// Two complete record bodies can use the same data and publication barriers.
    pub fn append_frame_pair<'a, I: Iterator<Item = &'a [u8]> + Clone>(
        &self,
        [first, second]: [(&'a [u8], I); 2],
    ) -> Result<Append<'_>> {
        self.append_paired_records([first, second], false)
    }

    pub fn append_frame_pair_with_proof<'a, I: Iterator<Item = &'a [u8]> + Clone>(
        &self,
        parts: [(&'a [u8], I); 2],
    ) -> Result<Append<'_>> {
        self.append_paired_records(parts, true)
    }

    fn append_paired_records<'a, I: Iterator<Item = &'a [u8]> + Clone>(
        &self,
        [first, second]: [(&'a [u8], I); 2],
        framed: bool,
    ) -> Result<Append<'_>> {
        let first_size = self.checked_frame_bytes(first.0, first.1.clone())?;
        let second_size = self.checked_frame_bytes(second.0, second.1.clone())?;
        let bytes = first_size
            .checked_add(second_size)
            .ok_or(Error::InvalidArgument(
                "paired journal payload size overflow",
            ))?;
        let parts = std::iter::once(first.0)
            .chain(first.1)
            .chain(std::iter::once(second.0).chain(second.1));
        self.append_parts_checked(parts, bytes as u64, framed, AppendMode::Buffered)
    }

    fn checked_frame_bytes<'a>(
        &self,
        descriptor: &[u8],
        mut frames: impl Iterator<Item = &'a [u8]>,
    ) -> Result<usize> {
        let payload = frames.try_fold(0usize, |sum, frame| sum.checked_add(frame.len()));
        match payload {
            Some(bytes)
                if descriptor.len() <= 32 * 1024
                    && bytes <= self.store.limits().max_transfer_bytes =>
            {
                bytes
                    .checked_add(descriptor.len())
                    .ok_or(Error::InvalidArgument("journal payload size overflow"))
            }
            _ => Err(Error::InvalidArgument(
                "payload outside the existing transfer limit",
            )),
        }
    }

    fn append_parts_checked<'a>(
        &self,
        parts: impl Iterator<Item = &'a [u8]> + Clone,
        bytes: u64,
        framed: bool,
        mode: AppendMode,
    ) -> Result<Append<'_>> {
        if framed && (self.segments.is_none() || self.frame_verifier.is_none()) {
            return Err(Error::InvalidArgument(
                "framed publication requires a segmented verifier",
            ));
        }
        let memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let reply_memory = self
            .store
            .reserve_memory(MAX_MUTATION_BYTES + std::mem::size_of::<PublishedRecord>())?;
        let hash = if framed {
            [0; 32]
        } else {
            let mut hash = blake3::Hasher::new();
            for frame in parts.clone() {
                hash.update(frame);
            }
            *hash.finalize().as_bytes()
        };
        // Only ordered append work needs a node slot.
        let permit = self.store.admit(Kind::Journal)?;
        let writer = self.lock_writer()?;
        let cursor = {
            let state = self.state()?;
            if state.committed.sequence - state.checkpointed.sequence >= SLOTS {
                return Err(Error::ResourceExhausted(
                    "shard journal needs a checkpoint".into(),
                ));
            }
            state.committed
        };
        cursor.sequence.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("shard publication sequence exhausted".into())
        })?;
        let proof_only = matches!(mode, AppendMode::ProofOnly);
        let offset = if proof_only {
            cursor.tails[0]
        } else {
            self.payload_start(cursor.tails[0], bytes)?
        };
        if offset
            .checked_add(bytes)
            .is_none_or(|end| !self.identity.fits([end, cursor.tails[1]]))
        {
            return Err(Error::ResourceExhausted(
                "shard payload capacity exhausted".into(),
            ));
        }
        let write = (|| {
            // An index tombstone carries no bytes to stabilize. Prior appends
            // already synchronized their own payload before publishing proof.
            if proof_only || matches!(mode, AppendMode::EmptyIndexEdit) {
                return Ok((None, true));
            }
            let segment = self
                .segments
                .as_ref()
                .map(|segments| segments.append_file(offset))
                .transpose()?;
            let data = segment.as_deref().unwrap_or(&self.data);
            let at = if segment.is_some() {
                offset % crate::SEGMENT_BYTES
            } else {
                offset
            };
            let stable = matches!(mode, AppendMode::StableSingleTransfer)
                && bytes <= data.max_transfer() as u64;
            if stable {
                data.observe_journal_phase(JournalPhase::Payload, || {
                    frames::write_durable(data, at, parts)
                })?;
            } else {
                frames::write(data, at, parts)?;
            }
            Ok::<_, Error>((segment, stable))
        })();
        let (segment, payload_stable) =
            write.inspect_err(|_| self.fenced.store(true, Ordering::Release))?;
        Ok(Append {
            shard: self,
            cursor,
            _writer: writer,
            offset,
            segment,
            bytes,
            hash,
            framed,
            joinable: false,
            payload_stable,
            reply_memory,
            _permit: permit,
            _memory: memory,
            _intake: None,
        })
    }

    /// Read an already-issued immutable extent into the caller's existing byte budget.
    pub fn read_payload(&self, extent: Extent, out: &mut [u8]) -> Result<()> {
        if extent.bytes != out.len() as u64 {
            return Err(Error::InvalidArgument("shard payload length differs"));
        }
        if extent.hash == [0; 32] {
            return Err(Error::InvalidArgument(
                "framed extent requires descriptor verification",
            ));
        }
        self.read_part(extent, 0, out)?;
        if *blake3::hash(out).as_bytes() != extent.hash {
            return Err(corrupt("published payload digest differs"));
        }
        Ok(())
    }

    /// Read a frame within an immutable published extent. The caller verifies its frame digest.
    pub fn read_part(&self, extent: Extent, offset: u64, out: &mut [u8]) -> Result<()> {
        if extent.incarnation != self.identity.incarnation
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > extent.bytes)
        {
            return Err(Error::InvalidArgument(
                "shard extent identity or range differs",
            ));
        }
        if extent
            .offset
            .checked_add(extent.bytes)
            .is_none_or(|end| match &self.segments {
                Some(segments) => !segments.published(extent.offset, end),
                None => end > self.published_tail.load(Ordering::Acquire),
            })
        {
            return Err(corrupt("referenced extent has no durable publication"));
        }
        self.read_at(extent.offset + offset, out)?;
        Ok(())
    }

    pub fn is_segmented(&self) -> bool {
        self.segments.is_some()
    }

    /// Whether this shard has never published an approval, including checkpointed history.
    pub fn is_unused(&self) -> bool {
        self.published_sequence.load(Ordering::Acquire) == 0
    }

    fn payload_start(&self, tail: u64, bytes: u64) -> Result<u64> {
        if self.is_segmented() {
            Segments::position(tail, bytes)
        } else {
            Ok(tail)
        }
    }

    fn advance(&self, mut before: Cursor, extent: Extent) -> Result<Cursor> {
        let i = lane(extent.offset);
        let tail = before.tails[i];
        let offset = extent.offset & !INTAKE_BIT;
        let expected = self.payload_start(tail, extent.bytes)?;
        // Intake reserves a maximum before it knows the final encoded length.
        let advance_segment =
            tail.checked_add(crate::SEGMENT_BYTES - tail % crate::SEGMENT_BYTES + HEADER);
        if (i != 0 && (!self.is_segmented() || extent.bytes == 0))
            || (offset != expected
                && !(i != 0 && advance_segment == Some(offset))
                && !(self.is_segmented()
                    && extent.bytes == 0
                    && extent.hash == [0; 32]
                    && offset == tail))
        {
            return Err(corrupt("shard payload sequence has a hole"));
        }
        before.tails[i] = offset
            .checked_add(extent.bytes)
            .ok_or_else(|| corrupt("shard payload range overflow"))?;
        if !self.identity.fits(before.tails) {
            return Err(corrupt("shard payload exceeds its capacity"));
        }
        before.sequence = before
            .sequence
            .checked_add(1)
            .ok_or_else(|| corrupt("shard sequence exhausted"))?;
        Ok(before)
    }

    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        match &self.segments {
            Some(segments) => segments.read(offset, output),
            None => {
                self.data.read_exact_at(output, offset)?;
                Ok(())
            }
        }
    }

    /// Resolve a frame in a durable canonical payload extent.
    pub fn segment_address(
        &self,
        extent: Extent,
        offset: u64,
        bytes: usize,
    ) -> Result<crate::Address> {
        let segments = self
            .segments
            .as_ref()
            .ok_or_else(|| corrupt("shard payload is not canonical"))?;
        if extent.incarnation != self.identity.incarnation
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > extent.bytes)
        {
            return Err(corrupt("journal locator is outside its approved record"));
        }
        segments.payload_address(extent.offset + offset, bytes)
    }

    /// Called from drained logical GC after publishing its replacement root.
    pub fn reclaim_segments(
        &self,
        maintenance: &crate::Maintenance<'_>,
        keep: &mut dyn FnMut(crate::Address) -> Result<bool>,
    ) -> Result<u64> {
        let Some(segments) = &self.segments else {
            return Ok(0);
        };
        let state = self.state()?;
        if !maintenance.belongs_to(&self.store) || state.committed != state.checkpointed {
            return Err(Error::Conflict(
                "journal GC requires drained, checkpointed payload".into(),
            ));
        }
        segments.reclaim(keep)
    }

    /// Candidate identity for an owner that serializes its appends.
    pub fn next_operation_id(&self) -> Result<u128> {
        self.next_operation_id_for_part(0)
    }

    pub fn next_operation_id_for_part(&self, part: u8) -> Result<u128> {
        Ok(self.operation_id(self.next_sequence()?, part))
    }

    /// Candidate IDs for consecutive parts of one append, under owner serialization.
    pub fn next_operation_ids(&self, output: &mut [u128]) -> Result<()> {
        if output.len() > usize::from(u8::MAX) + 1 {
            return Err(Error::InvalidArgument("too many parts in shard operation"));
        }
        let sequence = self.next_sequence()?;
        for (part, id) in output.iter_mut().enumerate() {
            *id = self.operation_id(sequence, part as u8);
        }
        Ok(())
    }

    fn next_sequence(&self) -> Result<u64> {
        self.state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))
    }

    fn operation_id(&self, sequence: u64, part: u8) -> u128 {
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/journal/operation/v1");
        hash.update(&self.identity.incarnation);
        hash.update(&sequence.to_be_bytes());
        if part != 0 {
            hash.update(&[part]);
        }
        u128::from_be_bytes(hash.finalize().as_bytes()[..16].try_into().unwrap()) >> 1
    }

    /// Recycle an empty redo file. The owner must exclude appends and extent readers.
    pub fn recycle_redo(&self) -> Result<bool> {
        if self.is_segmented() {
            return Err(Error::InvalidArgument(
                "canonical journal payload must be collected by GC",
            ));
        }
        let _checkpoint = self
            .checkpointer
            .lock()
            .map_err(|_| corrupt("checkpointer poisoned"))?;
        let _writer = self.lock_writer()?;
        let mut state = self.state()?;
        if state.committed.sequence != state.checkpointed.sequence
            || state.committed.tails[0] == HEADER
        {
            return Ok(false);
        }
        let cursor = Cursor {
            tails: [HEADER; 2],
            ..state.committed
        };
        let marker = self.identity.checkpoint_key();
        self.store
            .transaction(|tx| {
                let saved = tx.get(&marker)?;
                if self.identity.read_cursor(saved.as_deref())? != state.checkpointed {
                    return Err(corrupt("redo cursor changed"));
                }
                self.identity.put_cursor(tx, cursor)
            })
            .inspect_err(|e| {
                if matches!(e, Error::OutcomeUnknown(_)) {
                    self.fenced.store(true, Ordering::Release);
                }
            })?;
        state.committed = cursor;
        state.checkpointed = cursor;
        self.published_tail
            .store(cursor.tails[0], Ordering::Release);
        self.data.set_len(cursor.tails[0])?;
        Ok(true)
    }

    fn lock_writer(&self) -> Result<MutexGuard<'_, ()>> {
        use model::io::trace::{self, Stage};
        let trace = trace::enabled().then(trace::current).flatten();
        let _waiting = trace
            .as_ref()
            .map(|trace| trace.span(Stage::ShardWriterWait));
        self.writer
            .lock()
            .map_err(|_| corrupt("shard writer lock poisoned"))
    }

    pub fn committed_payload_tail(&self) -> u64 {
        self.segments.as_ref().map_or_else(
            || self.published_tail.load(Ordering::Acquire),
            |segments| segments.tail(0),
        )
    }

    /// Commit a caller's ordered prefix and its cut from already approved publications.
    pub fn checkpoint_prefix(
        &self,
        first: ApprovedExtent,
        last: ApprovedExtent,
        materialize: impl FnOnce(&dyn Fn(&mut Transaction<'_>) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        let _checkpoint = self
            .checkpointer
            .lock()
            .map_err(|_| corrupt("checkpointer poisoned"))?;
        let (start, committed) = {
            let state = self.state()?;
            #[cfg(test)]
            if state.derived.is_some() {
                return Err(Error::Conflict(
                    "derived checkpoint requires certification".into(),
                ));
            }
            (state.checkpointed, state.committed)
        };
        let cursor = self.validate_prefix(start, committed, first, last)?;
        let applied = Cell::new(false);
        materialize(&|tx| {
            self.stage_checkpoint_cursor(tx, start, cursor)?;
            applied.set(true);
            Ok(())
        })
        .inspect_err(|e| {
            if matches!(e, Error::OutcomeUnknown(_)) {
                self.fenced.store(true, Ordering::Release);
            }
        })?;
        if !applied.get() {
            self.fenced.store(true, Ordering::Release);
            return Err(corrupt("typed checkpoint did not write the durable cursor"));
        }
        self.state()?.checkpointed = cursor;
        Ok(())
    }

    fn validate_prefix(
        &self,
        start: Cursor,
        committed: Cursor,
        first: ApprovedExtent,
        last: ApprovedExtent,
    ) -> Result<Cursor> {
        let cursor = last.cut;
        if first.owner != self.owner
            || last.owner != self.owner
            || first.extent.incarnation != self.identity.incarnation
            || last.extent.incarnation != self.identity.incarnation
            || start.sequence.checked_add(1) != Some(first.sequence())
            || last.sequence() > committed.sequence
            || last
                .sequence()
                .checked_sub(first.sequence())
                .is_none_or(|distance| distance >= SLOTS)
            || self.advance(start, first.extent)? != first.cut
            || (0..2).any(|i| !(first.cut.tails[i]..=committed.tails[i]).contains(&cursor.tails[i]))
            || (first.sequence() == last.sequence() && first != last)
        {
            return Err(corrupt("checkpoint does not cover the pending prefix"));
        }
        Ok(cursor)
    }

    fn stage_checkpoint_cursor(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        let saved = tx.get(&self.identity.checkpoint_key())?;
        if tx.id() != self.store.id() || self.identity.read_cursor(saved.as_deref())? != start {
            return Err(corrupt("typed checkpoint is bound to a different root"));
        }
        self.identity.put_cursor(tx, cursor)
    }

    /// The checkpoint sequence recorded in this exact admitted root.
    pub fn checkpoint_sequence(&self, snapshot: &Snapshot) -> Result<u64> {
        if !snapshot.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "journal snapshot belongs to another store",
            ));
        }
        let value = snapshot
            .get(&self.identity.checkpoint_key())?
            .ok_or_else(|| corrupt("shard checkpoint missing from snapshot"))?;
        Ok(self.identity.read_cursor(Some(&value))?.sequence)
    }

    /// Visit the uncheckpointed publication prefix without materializing it in RAM.
    /// The callback must not reenter the shard while inspecting a record.
    pub fn visit_pending(&self, visit: impl FnMut(&Record) -> Result<()>) -> Result<()> {
        self.visit_pending_prefix(u64::MAX, visit)
    }

    pub fn has_pending(&self) -> Result<bool> {
        self.healthy()?;
        let state = self.state()?;
        Ok(state.checkpointed != state.committed)
    }

    /// A nonblocking sample of the shard's durable proof and checkpoint sequences.
    pub fn try_publication_sequences(&self) -> Option<(u64, u64)> {
        let state = self.state.try_lock().ok()?;
        Some((state.committed.sequence, state.checkpointed.sequence))
    }

    /// Read the proof for a publication that the caller keeps in the journal's retained window.
    /// The callback borrows the decoded mutation within the journal's read memory reservation.
    pub fn with_approved_mutation<T>(
        &self,
        approval: ApprovedExtent,
        read: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let latest = self.published_sequence.load(Ordering::Acquire);
        let sequence = approval.sequence();
        if approval.owner != self.owner
            || approval.extent.incarnation != self.identity.incarnation
            || latest
                .checked_sub(sequence)
                .is_none_or(|distance| distance >= SLOTS)
        {
            return Err(corrupt(
                "approved publication is outside the retained window",
            ));
        }
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        // Pool projections can retain the entry until they observe the completed checkpoint.
        let record = self
            .record(sequence, 0)?
            .filter(|record| record.extent() == approval.extent)
            .ok_or_else(|| corrupt("retained publication differs from its approval"))?;
        read(record.mutation())
    }

    pub fn visit_pending_prefix(
        &self,
        maximum: u64,
        mut visit: impl FnMut(&Record) -> Result<()>,
    ) -> Result<()> {
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let state = self.state()?;
        if state.checkpointed.sequence < state.committed.sequence {
            let mut cursor = state.checkpointed;
            let end = state
                .committed
                .sequence
                .min(state.checkpointed.sequence.saturating_add(maximum));
            for sequence in state.checkpointed.sequence + 1..=end {
                let mut record = self
                    .record(sequence, state.checkpointed.sequence)?
                    .ok_or_else(|| corrupt("pending publication missing"))?;
                cursor = self.advance(cursor, record.extent())?;
                record.cut = cursor;
                visit(&record)?;
            }
        }
        Ok(())
    }

    /// Apply at most `maximum` decisions and move the cut in the same durable COW transaction.
    /// Payload already resides in the shard; the callback materializes references and metadata.
    pub fn checkpoint(
        &self,
        maximum: usize,
        apply: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        self.checkpoint_through(maximum, u64::MAX, apply)
    }

    fn checkpoint_through(
        &self,
        maximum: usize,
        through: u64,
        mut apply: impl FnMut(&mut Transaction<'_>, &Record) -> Result<()>,
    ) -> Result<usize> {
        self.validate_checkpoint_maximum(maximum)?;
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let _checkpoint = self
            .checkpointer
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("shard checkpoint is busy".into()))?;
        let (start, end) = self.checkpoint_range(maximum, through)?;
        if start.sequence >= end {
            return Ok(0);
        }
        self.commit_checkpoint(start, Duration::from_secs(2), |tx| {
            self.walk_checkpoint(start, end, |record| apply(tx, record))
        })?;
        Ok((end - start.sequence) as usize)
    }

    /// The caller pins the checkpoint gate until the range is read.
    fn checkpoint_range(&self, maximum: usize, through: u64) -> Result<(Cursor, u64)> {
        let state = self.state()?;
        #[cfg(test)]
        if state.derived.is_some() {
            return Err(Error::Conflict(
                "derived checkpoint requires certification".into(),
            ));
        }
        let start = state.checkpointed;
        let end = state
            .committed
            .sequence
            .min(through)
            .min(start.sequence.saturating_add(maximum as u64));
        Ok((start, end))
    }

    fn walk_checkpoint(
        &self,
        start: Cursor,
        end: u64,
        mut visit: impl FnMut(&Record) -> Result<()>,
    ) -> Result<Cursor> {
        let mut cursor = start;
        for sequence in start.sequence + 1..=end {
            let mut record = self
                .record(sequence, start.sequence)?
                .ok_or_else(|| corrupt("checkpoint publication missing"))?;
            cursor = self.advance(cursor, record.extent())?;
            record.cut = cursor;
            visit(&record)?;
        }
        Ok(cursor)
    }

    fn validate_checkpoint_maximum(&self, maximum: usize) -> Result<()> {
        if maximum == 0
            || maximum as u64 > SLOTS
            || maximum >= self.store.limits().max_write_operations
        {
            return Err(Error::InvalidArgument(
                "checkpoint batch outside Store limits",
            ));
        }
        Ok(())
    }

    fn commit_checkpoint(
        &self,
        start: Cursor,
        writer_wait: Duration,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<Cursor>,
    ) -> Result<()> {
        let tx = self.begin_checkpoint_write(writer_wait)?;
        self.commit_checkpoint_in(start, tx, materialize)
    }

    fn begin_checkpoint_write(&self, writer_wait: Duration) -> Result<Transaction<'_>> {
        if writer_wait.is_zero() {
            self.store.begin_write()
        } else {
            self.store.begin_write_wait(writer_wait)
        }
    }

    fn commit_checkpoint_in(
        &self,
        start: Cursor,
        mut tx: Transaction<'_>,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<Cursor>,
    ) -> Result<()> {
        self.validate_checkpoint_cursor(start, tx.get(&self.identity.checkpoint_key())?)?;
        let cursor = materialize(&mut tx)?;
        self.identity.put_cursor(&mut tx, cursor)?;
        self.finish_checkpoint(cursor, tx.commit())
    }

    fn validate_checkpoint_cursor(&self, start: Cursor, saved: Option<crate::Value>) -> Result<()> {
        let saved = saved.ok_or_else(|| corrupt("shard checkpoint binding disappeared"))?;
        if self.identity.read_cursor(Some(&saved))? != start {
            return Err(corrupt("durable checkpoint and shard cut disagree"));
        }
        Ok(())
    }

    fn finish_checkpoint(&self, cursor: Cursor, committed: Result<u64>) -> Result<()> {
        if let Err(e) = committed {
            // Store fences any failed publication or rollback. A resource
            // refusal before publication with successful rollback leaves the cut live.
            if !matches!(e, Error::ResourceExhausted(_)) || self.store.is_fenced() {
                self.fenced.store(true, Ordering::Release);
            }
            return Err(e);
        }
        self.state()?.checkpointed = cursor;
        Ok(())
    }

    fn write_approval(&self, record: &Record) -> std::io::Result<()> {
        let sequence = record.sequence();
        if let Some(proof) = &self.compact_proof
            && record.mutation().len() <= proof.mutation_limit()
        {
            let slot = 1u64 << proof_slot(sequence);
            let reused = self.compact_slots_written.load(Ordering::Relaxed) & slot != 0;
            proof.publish(&self.log, compact_offset(sequence), record, None, reused)?;
            self.compact_slots_written.fetch_or(slot, Ordering::Relaxed);
            return Ok(());
        }
        ProofIo::Full.publish(&self.log, offsets(sequence)[0], record, None, false)
    }

    fn record(&self, sequence: u64, checkpoint: u64) -> Result<Option<Record>> {
        self.read_approval(sequence, checkpoint, false)
    }

    fn read_approval(
        &self,
        sequence: u64,
        checkpoint: u64,
        recovery: bool,
    ) -> Result<Option<Record>> {
        // The other ring can still contain the previous, checkpointed occupant.
        let minimum = checkpoint.max(sequence.saturating_sub(SLOTS));
        let full = || {
            ProofIo::Full.read(
                &self.log,
                offsets(sequence)[0],
                self.identity,
                self.owner,
                minimum,
            )
        };
        let result = if let Some(proof) = &self.compact_proof {
            match proof.read(
                &self.log,
                compact_offset(sequence),
                self.identity,
                self.owner,
                minimum,
            ) {
                Ok(Some(compact)) => {
                    if recovery
                        && let Ok(Some(other)) = full()
                        && other != compact
                    {
                        return Err(corrupt("conflicting compact and full publications"));
                    }
                    Some(compact)
                }
                Ok(None) => full()?,
                Err(compact_error) => Some(full()?.ok_or(compact_error)?),
            }
        } else {
            full()?
        };
        if result
            .as_ref()
            .is_some_and(|record| record.sequence() != sequence)
        {
            return Err(corrupt("publication sequence is outside its slot"));
        }
        Ok(result)
    }

    fn recover(&self, checkpointed: Cursor, repair: bool) -> Result<Cursor> {
        let mut tail = checkpointed;
        let mut missing = false;
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpointed.sequence.checked_add(delta) else {
                break;
            };
            let Some(mut record) = self.read_approval(sequence, checkpointed.sequence, true)?
            else {
                missing = true;
                continue;
            };
            if !repair {
                return Err(Error::Conflict(
                    "object owner copy requires a checkpointed journal".into(),
                ));
            }
            if missing {
                return Err(corrupt("shard publication has a gap"));
            }
            tail = self.advance(tail, record.extent())?;
            record.cut = tail;
            self.verify(&record)?;
        }
        if let Some(segments) = &self.segments {
            segments.recover_tails(tail.tails, repair)?;
            return Ok(tail);
        }
        let length = self.data.metadata()?.len();
        if length < tail.tails[0] {
            return Err(corrupt("acknowledged shard payload is missing"));
        }
        if length > tail.tails[0] {
            if !repair {
                return Err(Error::Conflict("journal tail requires recovery".into()));
            }
            self.data.set_len(tail.tails[0])?;
        }
        Ok(tail)
    }

    fn verify(&self, record: &Record) -> Result<()> {
        if record.framed {
            let verify = self
                .frame_verifier
                .filter(|_| self.segments.is_some())
                .ok_or_else(|| corrupt("verified frame publication requires its parser"))?;
            return verify(record, &self.store, &mut |offset, out| {
                if offset
                    .checked_add(out.len() as u64)
                    .is_none_or(|end| end > record.bytes)
                {
                    return Err(corrupt("frame proof exceeds published payload range"));
                }
                self.read_at(record.offset + offset, out)
                    .map_err(|e| match e {
                        Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                            corrupt("published frame payload is truncated")
                        }
                        e => e,
                    })
            });
        }
        let mut hash = blake3::Hasher::new();
        let mut scratch = [0; PAGE_BYTES];
        let mut read = 0;
        while read < record.bytes {
            let n = (record.bytes - read).min(PAGE_BYTES as u64) as usize;
            self.read_at(record.offset + read, &mut scratch[..n])
                .map_err(|e| match e {
                    Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        corrupt("published payload is truncated")
                    }
                    e => e,
                })?;
            hash.update(&scratch[..n]);
            read += n as u64;
        }
        if *hash.finalize().as_bytes() != record.payload_hash {
            return Err(corrupt("published payload digest differs"));
        }
        Ok(())
    }
}

impl Append<'_> {
    pub fn payload_bytes(&self) -> u64 {
        self.bytes
    }

    /// Both bodies in the append share one sequence, with distinct operation identities.
    pub fn operation_id_for_part(&self, part: u8) -> u128 {
        self.shard.operation_id(self.cursor.sequence + 1, part)
    }

    /// Extend a single framed object in place while its data barrier is still pending.
    /// A pair that would start in a different segment falls back without writing bytes.
    pub fn try_join_frames<'a>(
        &mut self,
        descriptor: &'a [u8],
        frames: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<bool> {
        if !self.joinable {
            return Ok(false);
        }
        let next = self.shard.checked_frame_bytes(descriptor, frames.clone())? as u64;
        let total = self.bytes.checked_add(next).ok_or(Error::InvalidArgument(
            "paired journal payload size overflow",
        ))?;
        let Some(file) = &self.segment else {
            return Ok(false);
        };
        if self.offset % crate::SEGMENT_BYTES + total > crate::SEGMENT_BYTES
            || self.shard.payload_start(self.cursor.tails[0], total)? != self.offset
            || self
                .offset
                .checked_add(total)
                .is_none_or(|end| !self.shard.identity.fits([end, self.cursor.tails[1]]))
        {
            return Ok(false);
        }
        frames::write(
            file,
            self.offset % crate::SEGMENT_BYTES + self.bytes,
            std::iter::once(descriptor).chain(frames),
        )
        .inspect_err(|_| self.shard.fenced.store(true, Ordering::Release))?;
        self.bytes = total;
        self.joinable = false;
        Ok(true)
    }

    /// First stabilize payload, then publish two independently checksummed copies.
    /// A returned record can be acknowledged without COW materialization.
    pub fn publish(self, mutation: &[u8]) -> Result<PublishedRecord> {
        self.publish_observed(mutation, None)
    }

    /// Install the live projection before acknowledging. The caller serializes
    /// publish and projection with its namespace publication gate.
    pub fn publish_projecting(
        self,
        mutation: &[u8],
        observe: Option<&dyn Fn(Duration, Duration)>,
        project: impl FnOnce(&Record) -> Result<()>,
    ) -> Result<()> {
        let shard = self.shard;
        let record = self.publish_observed(mutation, observe)?;
        project(&record).map_err(|error| {
            shard.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("durable shard publication needs replay: {error}"))
        })
    }

    pub fn publish_observed(
        self,
        mutation: &[u8],
        observe: Option<&dyn Fn(Duration, Duration)>,
    ) -> Result<PublishedRecord> {
        self.publish_inner(mutation, observe, |_, _| Ok(()))
    }

    // For the exact-key index, the shard writer orders projection installation as well as
    // durable publication. The callback must not acquire the checkpoint gate.
    fn publish_inner(
        mut self,
        mutation: &[u8],
        observe: Option<&dyn Fn(Duration, Duration)>,
        project: impl FnOnce(&Record, u64) -> Result<()>,
    ) -> Result<PublishedRecord> {
        self.shard.healthy()?;
        if mutation.is_empty() || mutation.len() > MAX_MUTATION_BYTES {
            return Err(Error::InvalidArgument(
                "publication mutation outside page bound",
            ));
        }
        self.reply_memory
            .resize(mutation.len() + std::mem::size_of::<PublishedRecord>())?;
        let start = observe.map(|_| Instant::now());
        if !self.payload_stable {
            let file = self.segment.as_deref().unwrap_or(&self.shard.data);
            if let Err(e) = file.observe_journal_phase(JournalPhase::Payload, || file.sync_data()) {
                self.shard.fenced.store(true, Ordering::Release);
                return Err(e.into());
            }
        }
        self.shard.healthy()?;
        let mut record = Record {
            owner: self.shard.owner,
            incarnation: self.shard.identity.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            payload_hash: self.hash,
            framed: self.framed,
            mutation: mutation.to_vec(),
            cut: Cursor::EMPTY,
        };
        record.cut = self.shard.advance(self.cursor, record.extent())?;
        let data_flush = start.map(|time| (time.elapsed(), Instant::now()));
        let result = self.shard.write_approval(&record);
        if let Err(e) = result {
            self.shard.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(format!(
                "shard publication may have reached storage: {e}"
            )));
        }
        if let Some((observer, (data, journal_start))) = observe.zip(data_flush) {
            observer(data, journal_start.elapsed());
        }
        let mut state = self.shard.state().map_err(|error| {
            self.shard.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("shard publication reached storage: {error}"))
        })?;
        state.committed = record.cut;
        if let Some(segments) = &self.shard.segments {
            segments.publish(self.offset, state.committed.tails[lane(self.offset)]);
        } else {
            self.shard
                .published_tail
                .store(state.committed.tails[0], Ordering::Release);
        }
        self.shard
            .published_sequence
            .store(record.sequence(), Ordering::Release);
        let checkpointed = state.checkpointed.sequence;
        drop(state);
        project(&record, checkpointed).map_err(|error| {
            self.shard.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("durable index publication needs replay: {error}"))
        })?;
        Ok(PublishedRecord {
            record,
            _memory: self.reply_memory,
        })
    }
}

#[cfg(test)]
mod tests;
