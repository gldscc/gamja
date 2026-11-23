//! Shard-local append and durability. Namespace materialization is a separate COW transaction.
pub mod approval;
mod format;
mod proof;
mod segments;

use crate::device::frame_io as frames;
use format::{Cursor, HEADER, Identity, Page, corrupt};
pub use format::{Extent, MAX_MUTATION_BYTES, Record};
use proof::ProofIo;
pub use segments::is_segment_address;
pub(crate) use segments::{DEVICES, Segments};

use crate::{
    Error, PAGE_BYTES, Result, Store, Transaction,
    budget::MemoryLease,
    device::{IoFile, JournalPhase},
    transaction::{Kind, Permit},
};
use std::{
    fs::{self, File, OpenOptions},
    ops::Deref,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const SEGMENTED_LOG_MAGIC: &[u8; 8] = b"GJPACK01";
const MIXED_LOG_MAGIC: &[u8; 8] = b"GJPACK02";
pub const SLOTS: u64 = 64;
const LOG_LENGTH: u64 = PAGE_BYTES as u64 * (1 + 2 * SLOTS);
const MIXED_LOG_LENGTH: u64 = LOG_LENGTH + HEADER * (SLOTS + 1);
const BUFFER_CHARGE: usize = PAGE_BYTES * 6;

struct State {
    committed: Cursor,
    checkpointed: Cursor,
}

pub struct Shard {
    identity: Identity,
    segments: Arc<Segments>,
    log: IoFile,
    compact_proof: Option<ProofIo>,
    compact_slots_written: AtomicU64,
    // One append may own the unpublished tail while checkpoints advance their cut.
    writer: Mutex<()>,
    state: Mutex<State>,
    fenced: AtomicBool,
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
    payload_stable: bool,
    reply_memory: MemoryLease,
    _permit: Permit,
    _memory: MemoryLease,
}

pub struct PublishedRecord {
    record: Record,
    _memory: MemoryLease,
}

enum AppendMode {
    Buffered,
    StableSingleTransfer,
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
    if directory.restricts_members() {
        use rustix::fs::{Mode, OFlags, openat};
        let name = path
            .file_name()
            .ok_or(Error::InvalidArgument("invalid journal member"))?;
        let mut flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if create {
            flags |= OFlags::CREATE | OFlags::EXCL;
        }
        let file = openat(&**directory, name, flags, Mode::from_bits_truncate(0o666))
            .map_err(std::io::Error::from)?;
        return IoFile::from_directory(File::from(file), directory);
    }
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
    IoFile::new(File::open(parent_path(path))?).sync_all()?;
    Ok(())
}

fn parent_path(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn create_directory(directory: &Path, store: &Store) -> Result<(IoFile, Option<IoFile>)> {
    use rustix::fs::{Mode, OFlags, mkdirat, openat};

    let (file, parent) = if store.inner.approved_backings.get().is_some() {
        let mut parent = IoFile::new(File::open(parent_path(directory))?);
        store.attach_journal_io_file(&mut parent)?;
        let name = directory
            .file_name()
            .ok_or(Error::InvalidArgument("invalid journal directory"))?;
        mkdirat(&*parent, name, Mode::from_bits_truncate(0o777)).map_err(std::io::Error::from)?;
        let file = openat(
            &*parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        (File::from(file), Some(parent))
    } else {
        fs::create_dir(directory)?;
        (File::open(directory)?, None)
    };
    let mut file = IoFile::new(file);
    store.attach_journal_io_file(&mut file)?;
    Ok((file, parent))
}

fn sync_created_parent(path: &Path, parent: Option<IoFile>) -> Result<()> {
    if let Some(parent) = parent {
        parent.sync_all()?;
        return Ok(());
    }
    sync_parent(path)
}

fn next_owner() -> Result<u64> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .map_err(|_| Error::ResourceExhausted("shard owner identities exhausted".into()))
}

impl Shard {
    pub fn has_binding(store: &Store, shard: u16) -> Result<bool> {
        Ok(store.get(&Identity::checkpoint_key_for(shard))?.is_some())
    }

    pub fn create_segmented(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        if Self::has_binding(&store, shard)? {
            return Err(Error::Conflict(
                "Pool already has this shard checkpoint".into(),
            ));
        }
        let prepared = Self::prepare_payload(directory, store.clone(), shard)?;
        let [shard] = Self::bind_prepared([prepared], &store, |_| Ok(()))?;
        Ok(shard)
    }

    /// Prepare two private lanes, then publish both zero cursors and the application binding.
    /// The callback only stages records in the supplied transaction and receives the durable path.
    pub fn create_segmented_pair_with_binding(
        anchor: &Path,
        store: Arc<Store>,
        shards: [u16; 2],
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
            if store.inner.journal_segments[usize::from(shard)]
                .get()
                .is_some()
            {
                return Err(Error::Conflict(
                    "Pool already has this shard address space".into(),
                ));
            }
            if snapshot
                .get(&Identity::checkpoint_key_for(shard))?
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
            )
        };
        Self::bind_prepared([prepare(0)?, prepare(1)?], &store, |tx| {
            bind(tx, &directory)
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

    fn bind_prepared<const N: usize>(
        prepared: [Self; N],
        store: &Store,
        bind: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<[Self; N]> {
        store.transaction(|tx| {
            for shard in &prepared {
                if tx
                    .get_committed(&shard.identity.checkpoint_key())?
                    .is_some()
                {
                    return Err(Error::Conflict(
                        "Pool shard binding changed before publication".into(),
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
            shard.store.bind_journal_segments(shard.segments.clone())?;
        }
        Ok(prepared)
    }

    fn prepare_payload(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        if !Segments::supports_shard(shard) {
            return Err(Error::InvalidArgument(
                "journal shard has no segment address space",
            ));
        }
        let mut incarnation = [0; 16];
        getrandom::fill(&mut incarnation)
            .map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let identity = Identity {
            pool: store.id(),
            incarnation,
            shard,
        };
        let (io_directory, parent) = create_directory(directory, &store)?;
        let log_path = directory.join("publication");
        let log = open_file(&log_path, true, &io_directory)?;
        lock(&log)?;
        let mixed = ProofIo::supports_compact(&log);
        log.set_len(if mixed { MIXED_LOG_LENGTH } else { LOG_LENGTH })?;
        let magic = if mixed {
            MIXED_LOG_MAGIC
        } else {
            SEGMENTED_LOG_MAGIC
        };
        log.write_all_at(&identity.encode(magic), 0)?;
        let compact_proof = mixed.then(|| ProofIo::compact(&log_path, &log));
        log.sync_all()?;
        io_directory.sync_all()?;
        sync_created_parent(directory, parent)?;
        let zero = Cursor::EMPTY;
        let segments = Arc::new(Segments::open(directory, identity, io_directory)?);
        Ok(Self {
            identity,
            log,
            compact_proof,
            compact_slots_written: AtomicU64::new(0),
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: zero,
                checkpointed: zero,
            }),
            fenced: AtomicBool::new(false),
            store,
        })
    }

    /// Reopen with the checkpoint cursor selected by the Pool's own durable COW root.
    pub fn open(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        let mut io_directory = IoFile::new(File::open(directory)?);
        store.attach_journal_io_file(&mut io_directory)?;
        let log_path = directory.join("publication");
        let log = open_file(&log_path, false, &io_directory)?;
        lock(&log)?;
        let header = page_at(&log, 0)?;
        let mixed = &header[..8] == MIXED_LOG_MAGIC;
        let magic = if mixed {
            MIXED_LOG_MAGIC
        } else {
            SEGMENTED_LOG_MAGIC
        };
        let identity = Identity::decode(&header, magic)?;
        if identity.pool != store.id()
            || identity.shard != shard
            || log.metadata()?.len() != if mixed { MIXED_LOG_LENGTH } else { LOG_LENGTH }
        {
            return Err(corrupt("shard journal geometry or Pool mismatch"));
        }
        if mixed && !ProofIo::supports_compact(&log) {
            return Err(Error::InvalidArgument(
                "compact publication requires 4 KiB filesystem blocks",
            ));
        }
        let compact_proof = mixed.then(|| ProofIo::compact(&log_path, &log));
        let marker = store
            .get(&identity.checkpoint_key())?
            .ok_or_else(|| corrupt("Pool has no durable binding for this shard"))?;
        let checkpointed = identity.read_cursor(Some(&marker))?;
        let segments = Arc::new(Segments::open(directory, identity, io_directory)?);
        let mut this = Self {
            identity,
            log,
            compact_proof,
            compact_slots_written: AtomicU64::new(0),
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: checkpointed,
                checkpointed,
            }),
            fenced: AtomicBool::new(false),
            store,
        };
        let committed = this.recover(checkpointed)?;
        this.state.get_mut().unwrap().committed = committed;
        this.store.bind_journal_segments(this.segments.clone())?;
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
        self.append_parts_checked(parts, bytes as u64, AppendMode::StableSingleTransfer)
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
        let bytes = self.checked_frame_bytes(descriptor, frames.clone())?;
        self.append_parts_checked(
            std::iter::once(descriptor).chain(frames),
            bytes as u64,
            AppendMode::Buffered,
        )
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
        mode: AppendMode,
    ) -> Result<Append<'_>> {
        let memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let reply_memory = self
            .store
            .reserve_memory(MAX_MUTATION_BYTES + std::mem::size_of::<PublishedRecord>())?;
        let mut hash = blake3::Hasher::new();
        for frame in parts.clone() {
            hash.update(frame);
        }
        let hash = *hash.finalize().as_bytes();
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
        let offset = Segments::position(cursor.tail, bytes)?;
        if offset
            .checked_add(bytes)
            .is_none_or(|end| !Identity::fits(end))
        {
            return Err(Error::ResourceExhausted(
                "shard payload capacity exhausted".into(),
            ));
        }
        let write = (|| {
            if bytes == 0 {
                return Ok((None, true));
            }
            let segment = self.segments.append_file(offset)?;
            let at = offset % crate::SEGMENT_BYTES;
            let stable = matches!(mode, AppendMode::StableSingleTransfer)
                && bytes <= segment.max_transfer() as u64;
            if stable {
                segment.observe_journal_phase(JournalPhase::Payload, || {
                    frames::write_durable(&segment, at, parts)
                })?;
            } else {
                frames::write(&segment, at, parts)?;
            }
            Ok::<_, Error>((Some(segment), stable))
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
            payload_stable,
            reply_memory,
            _permit: permit,
            _memory: memory,
        })
    }

    /// Read an already-issued immutable extent into the caller's existing byte budget.
    pub fn read_payload(&self, extent: Extent, out: &mut [u8]) -> Result<()> {
        if extent.bytes != out.len() as u64 {
            return Err(Error::InvalidArgument("shard payload length differs"));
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
            .is_none_or(|end| !self.segments.published(end))
        {
            return Err(corrupt("referenced extent has no durable publication"));
        }
        if !out.is_empty() {
            self.segments
                .read(extent.offset + offset, out)
                .map_err(segments::missing_segment)?;
        }
        Ok(())
    }

    fn advance(&self, mut before: Cursor, extent: Extent) -> Result<Cursor> {
        let expected = Segments::position(before.tail, extent.bytes)?;
        if extent.offset != expected {
            return Err(corrupt("shard payload sequence has a hole"));
        }
        before.tail = extent
            .offset
            .checked_add(extent.bytes)
            .ok_or_else(|| corrupt("shard payload range overflow"))?;
        if !Identity::fits(before.tail) {
            return Err(corrupt("shard payload exceeds its capacity"));
        }
        before.sequence = before
            .sequence
            .checked_add(1)
            .ok_or_else(|| corrupt("shard sequence exhausted"))?;
        Ok(before)
    }

    /// Resolve a frame in a durable canonical payload extent.
    pub fn segment_address(
        &self,
        extent: Extent,
        offset: u64,
        bytes: usize,
    ) -> Result<crate::Address> {
        if extent.incarnation != self.identity.incarnation
            || offset
                .checked_add(bytes as u64)
                .is_none_or(|end| end > extent.bytes)
        {
            return Err(corrupt("journal locator is outside its approved record"));
        }
        self.segments.payload_address(extent.offset + offset, bytes)
    }

    fn next_operation_id_for_part(&self, part: u8) -> Result<u128> {
        let sequence = self
            .state()?
            .committed
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        Ok(self.operation_id(sequence, part))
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

    fn stage_checkpoint_cursor(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        if !tx.belongs_to(&self.store) {
            return Err(corrupt("checkpoint transaction belongs to another store"));
        }
        let saved = tx.get(&self.identity.checkpoint_key())?;
        if self.identity.read_cursor(saved.as_deref())? != start {
            return Err(corrupt("durable checkpoint and shard cut disagree"));
        }
        self.identity.put_cursor(tx, cursor)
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

    pub fn has_pending(&self) -> Result<bool> {
        self.healthy()?;
        let state = self.state()?;
        Ok(state.checkpointed != state.committed)
    }

    fn write_approval(&self, record: &Record) -> std::io::Result<()> {
        let sequence = record.sequence();
        if let Some(proof) = &self.compact_proof
            && record.mutation().len() <= proof.mutation_limit()
        {
            let slot = 1u64 << proof_slot(sequence);
            let reused = self.compact_slots_written.load(Ordering::Relaxed) & slot != 0;
            proof.publish(&self.log, compact_offset(sequence), record, reused)?;
            self.compact_slots_written.fetch_or(slot, Ordering::Relaxed);
            return Ok(());
        }
        ProofIo::Full.publish(&self.log, offsets(sequence)[0], record, false)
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
        let full = || ProofIo::Full.read(&self.log, offsets(sequence)[0], self.identity, minimum);
        let result = if let Some(proof) = &self.compact_proof {
            match proof.read(&self.log, compact_offset(sequence), self.identity, minimum) {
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

    fn recover(&self, checkpointed: Cursor) -> Result<Cursor> {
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
            if missing {
                return Err(corrupt("shard publication has a gap"));
            }
            tail = self.advance(tail, record.extent())?;
            record.cut = tail;
            self.verify(&record)?;
        }
        self.segments.recover_tail(tail.tail)?;
        Ok(tail)
    }

    fn verify(&self, record: &Record) -> Result<()> {
        let mut hash = blake3::Hasher::new();
        let mut scratch = [0; PAGE_BYTES];
        let mut read = 0;
        while read < record.bytes {
            let n = (record.bytes - read).min(PAGE_BYTES as u64) as usize;
            self.segments
                .read(record.offset + read, &mut scratch[..n])
                .map_err(segments::missing_segment)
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

    /// First stabilize payload, then publish two independently checksummed copies.
    /// A returned record can be acknowledged without COW materialization.
    pub fn publish(mut self, mutation: &[u8]) -> Result<PublishedRecord> {
        self.shard.healthy()?;
        if mutation.is_empty() || mutation.len() > MAX_MUTATION_BYTES {
            return Err(Error::InvalidArgument(
                "publication mutation outside page bound",
            ));
        }
        self.reply_memory
            .resize(mutation.len() + std::mem::size_of::<PublishedRecord>())?;
        if !self.payload_stable {
            let file = self
                .segment
                .as_ref()
                .expect("non-empty unstable append owns its segment file");
            if let Err(e) = file.observe_journal_phase(JournalPhase::Payload, || file.sync_data()) {
                self.shard.fenced.store(true, Ordering::Release);
                return Err(e.into());
            }
        }
        self.shard.healthy()?;
        let mut record = Record {
            incarnation: self.shard.identity.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            payload_hash: self.hash,
            mutation: mutation.to_vec(),
            cut: Cursor::EMPTY,
        };
        record.cut = self.shard.advance(self.cursor, record.extent())?;
        if let Err(e) = self.shard.write_approval(&record) {
            self.shard.fenced.store(true, Ordering::Release);
            return Err(Error::OutcomeUnknown(format!(
                "shard publication may have reached storage: {e}"
            )));
        }
        let mut state = self.shard.state().map_err(|error| {
            self.shard.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("shard publication reached storage: {error}"))
        })?;
        state.committed = record.cut;
        self.shard.segments.publish(state.committed.tail);
        drop(state);
        Ok(PublishedRecord {
            record,
            _memory: self.reply_memory,
        })
    }
}

#[cfg(test)]
mod tests;
