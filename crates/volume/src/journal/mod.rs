//! Shard-local append and durability. Namespace materialization is a separate COW transaction.
pub mod approval;
mod format;
mod proof;
mod segments;

use crate::device::frame_io as frames;
use format::{Cursor, HEADER, Identity, Page, corrupt};
pub use format::{Extent, MAX_MUTATION_BYTES, Record};
pub use segments::is_segment_address;
pub(crate) use segments::{DEVICES, Segments};

use crate::{
    Error, PAGE_BYTES, Result, Store, Transaction,
    budget::MemoryLease,
    device::{AlignedPage, AlignedPool, DirectOp, IoFile, IoOp, JournalPhase, direct_io},
    transaction::{Kind, Permit},
};
use std::{
    fs::{self, File},
    ops::Deref,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

const LOG_MAGIC: &[u8; 8] = b"GJPACK03";
pub const SLOTS: u64 = 64;
const LOG_LENGTH: u64 = PAGE_BYTES as u64 * (1 + 2 * SLOTS);
const BUFFER_CHARGE: usize = PAGE_BYTES * 6;
static ZERO_PAGE: [u8; PAGE_BYTES] = [0; PAGE_BYTES];

struct State {
    committed: Cursor,
    checkpointed: Cursor,
}

/// Cumulative physical durability barriers issued by one journal shard.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BarrierCounts {
    pub payload: u64,
    pub proof: u64,
}

pub struct Shard {
    identity: Identity,
    segments: Arc<Segments>,
    log: IoFile,
    // One append or group-commit batch owns the unpublished tail while checkpoints advance their cut.
    writer: Mutex<()>,
    state: Mutex<State>,
    fenced: AtomicBool,
    payload_barriers: AtomicU64,
    proof_barriers: AtomicU64,
    aligned_pool: AlignedPool,
    store: Arc<Store>,
    #[cfg(test)]
    fail_proof_write: AtomicBool,
}

pub struct Append<'a> {
    shard: &'a Shard,
    cursor: Cursor,
    _writer: MutexGuard<'a, ()>,
    offset: u64,
    segment: Option<Arc<IoFile>>,
    bytes: u64,
    hash: [u8; 32],
    reply_memory: MemoryLease,
    _permit: Permit,
    _memory: MemoryLease,
}

pub(super) struct BatchPayload<'a> {
    pub encoded: &'a mut [u8],
    pub descriptor: &'a [u8],
    pub frames: &'a [&'a [u8]],
}

pub struct PublishedRecord {
    record: Record,
    _memory: MemoryLease,
}

impl Deref for PublishedRecord {
    type Target = Record;

    fn deref(&self) -> &Self::Target {
        &self.record
    }
}

fn page_at(file: &IoFile, offset: u64) -> Result<Page> {
    let mut page = AlignedPage::zeroed();
    file.read_exact_at(page.as_mut_slice(), offset)?;
    Ok(page.into_inner())
}

fn offsets(sequence: u64) -> [u64; 2] {
    let start = 1 + 2 * proof_slot(sequence);
    [start * PAGE_BYTES as u64, (start + 1) * PAGE_BYTES as u64]
}

fn proof_slot(sequence: u64) -> u64 {
    (sequence - 1) % SLOTS
}

fn open_file(path: &Path, create: bool, directory: &IoFile) -> Result<IoFile> {
    direct_io::open_journal_file(path, create, directory)
}

fn lock(file: &mut IoFile) -> Result<()> {
    file.try_lock()
        .map_err(|e| Error::Conflict(format!("shard journal already owned: {e}")))?;
    file.mark_locked();
    Ok(())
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
        direct_io::verify_io_backend()?;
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
        let mut log = open_file(&log_path, true, &io_directory)?;
        lock(&mut log)?;
        log.set_len(LOG_LENGTH)?;
        // Pre-allocate all 2 * SLOTS proof pages so first-cycle writes never allocate extents.
        let header = identity.encode(LOG_MAGIC);
        frames::write(
            &log,
            0,
            std::iter::once(header.as_slice()).chain(std::iter::repeat_n(
                ZERO_PAGE.as_slice(),
                (2 * SLOTS) as usize,
            )),
        )?;
        log.sync_all()?;
        io_directory.sync_all()?;
        sync_created_parent(directory, parent)?;
        let zero = Cursor::EMPTY;
        let segments = Arc::new(Segments::open(directory, identity, io_directory)?);
        Ok(Self {
            identity,
            log,
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: zero,
                checkpointed: zero,
            }),
            fenced: AtomicBool::new(false),
            payload_barriers: AtomicU64::new(0),
            proof_barriers: AtomicU64::new(0),
            aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            store,
            #[cfg(test)]
            fail_proof_write: AtomicBool::new(false),
        })
    }

    /// Reopen with the checkpoint cursor selected by the Pool's own durable COW root.
    pub fn open(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        Self::open_inner(directory, store, shard, true)
    }

    /// Reopen a settled shard without repairing or mutating files; fails closed if
    /// any uncheckpointed or torn publication record exists beyond the COW checkpoint.
    pub fn open_settled(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        Self::open_inner(directory, store, shard, false)
    }

    fn open_inner(directory: &Path, store: Arc<Store>, shard: u16, repair: bool) -> Result<Self> {
        direct_io::verify_io_backend()?;
        let _memory = store.reserve_memory(BUFFER_CHARGE)?;
        let mut io_directory = IoFile::new(File::open(directory)?);
        store.attach_journal_io_file(&mut io_directory)?;
        let log_path = directory.join("publication");
        let mut log = open_file(&log_path, false, &io_directory)?;
        lock(&mut log)?;
        let header = page_at(&log, 0)?;
        let identity = Identity::decode(&header, LOG_MAGIC)?;
        if identity.pool != store.id()
            || identity.shard != shard
            || log.metadata()?.len() != LOG_LENGTH
        {
            return Err(corrupt("shard journal geometry or Pool mismatch"));
        }
        let marker = store
            .get(&identity.checkpoint_key())?
            .ok_or_else(|| corrupt("Pool has no durable binding for this shard"))?;
        let checkpointed = identity.read_cursor(Some(&marker))?;
        let segments = Arc::new(Segments::open(directory, identity, io_directory)?);
        let mut this = Self {
            identity,
            log,
            segments,
            writer: Mutex::new(()),
            state: Mutex::new(State {
                committed: checkpointed,
                checkpointed,
            }),
            fenced: AtomicBool::new(false),
            payload_barriers: AtomicU64::new(0),
            proof_barriers: AtomicU64::new(0),
            aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            store,
            #[cfg(test)]
            fail_proof_write: AtomicBool::new(false),
        };
        if repair {
            let committed = this.recover(checkpointed)?;
            this.state.get_mut().unwrap().committed = committed;
        } else {
            this.verify_settled(checkpointed)?;
            this.segments.publish(checkpointed.tail);
        }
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

    pub fn barrier_counts(&self) -> BarrierCounts {
        BarrierCounts {
            payload: self.payload_barriers.load(Ordering::Relaxed),
            proof: self.proof_barriers.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self) {
        self.fail_proof_write.store(true, Ordering::Release);
    }

    pub(super) fn free_slots(&self) -> Result<usize> {
        let state = self.state()?;
        let occupied = state
            .committed
            .sequence
            .checked_sub(state.checkpointed.sequence)
            .ok_or_else(|| corrupt("shard checkpoint sequence exceeds committed sequence"))?;
        Ok(SLOTS.saturating_sub(occupied) as usize)
    }

    /// Stage a leased payload. Dropping the handle before publish leaves no visible decision.
    pub fn append(&self, payload: &[u8]) -> Result<Append<'_>> {
        self.append_parts(&[], payload)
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
        self.append_parts_checked(std::iter::once(descriptor).chain(frames), bytes as u64)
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
        let padded = bytes
            .checked_next_multiple_of(HEADER)
            .ok_or_else(|| Error::ResourceExhausted("shard payload capacity exhausted".into()))?;
        if offset
            .checked_add(padded)
            .is_none_or(|end| !Identity::fits(end))
        {
            return Err(Error::ResourceExhausted(
                "shard payload capacity exhausted".into(),
            ));
        }
        let write = (|| {
            if bytes == 0 {
                return Ok(None);
            }
            let segment = self.segments.append_file(offset)?;
            let at = offset % crate::SEGMENT_BYTES;
            let pad = (padded - bytes) as usize;
            frames::write(
                &segment,
                at,
                parts.chain(std::iter::once(&ZERO_PAGE[..pad])),
            )?;
            Ok::<_, Error>(Some(segment))
        })();
        let segment = write.inspect_err(|_| self.fenced.store(true, Ordering::Release))?;
        Ok(Append {
            shard: self,
            cursor,
            _writer: writer,
            offset,
            segment,
            bytes,
            hash,
            reply_memory,
            _permit: permit,
            _memory: memory,
        })
    }

    /// Stage 1..=MAX_BATCH payloads contiguously (4 KiB-aligned), execute one payload barrier
    /// per touched segment (zero if all payloads are empty), stamp decisions, then write all
    /// proofs contiguously with exactly ONE proof durability barrier.
    pub(super) fn publish_batch(
        &self,
        items: &mut [BatchPayload<'_>],
        stamp: impl FnOnce(&mut [BatchPayload<'_>]) -> Result<()>,
    ) -> Result<Vec<PublishedRecord>> {
        let count = items.len();
        if count == 0 || count > approval::MAX_BATCH {
            return Err(Error::InvalidArgument(
                "shard publication batch outside bound",
            ));
        }

        // Validate bounds and hash payloads BEFORE acquiring the node journal permit.
        let mut sizes = [0u64; approval::MAX_BATCH];
        let mut hashes = [[0u8; 32]; approval::MAX_BATCH];
        for (idx, item) in items.iter().enumerate() {
            if item.encoded.is_empty() || item.encoded.len() > MAX_MUTATION_BYTES {
                return Err(Error::InvalidArgument(
                    "publication mutation outside page bound",
                ));
            }
            let bytes =
                self.checked_frame_bytes(item.descriptor, item.frames.iter().copied())? as u64;
            let mut hasher = blake3::Hasher::new();
            if !item.descriptor.is_empty() {
                hasher.update(item.descriptor);
            }
            for frame in item.frames {
                hasher.update(frame);
            }
            sizes[idx] = bytes;
            hashes[idx] = *hasher.finalize().as_bytes();
        }

        let _stage_memory = self
            .store
            .reserve_memory(BUFFER_CHARGE + count * PAGE_BYTES)?;
        let mut reply_memories = Vec::with_capacity(count);
        for item in items.iter() {
            reply_memories.push(
                self.store
                    .reserve_memory(item.encoded.len() + std::mem::size_of::<PublishedRecord>())?,
            );
        }

        let _permit = self.store.admit(Kind::Journal)?;
        let _writer = self.lock_writer()?;
        let cursor = {
            let state = self.state()?;
            let occupied = state.committed.sequence - state.checkpointed.sequence;
            if occupied + count as u64 > SLOTS {
                return Err(Error::ResourceExhausted(
                    "shard journal needs a checkpoint".into(),
                ));
            }
            state.committed
        };
        cursor.sequence.checked_add(count as u64).ok_or_else(|| {
            Error::ResourceExhausted("shard publication sequence exhausted".into())
        })?;

        let mut planned = [(0u64, 0u64); approval::MAX_BATCH];
        let mut running_tail = cursor.tail;
        for idx in 0..count {
            let bytes = sizes[idx];
            let offset = Segments::position(running_tail, bytes)?;
            let padded = bytes.checked_next_multiple_of(HEADER).ok_or_else(|| {
                Error::ResourceExhausted("shard payload capacity exhausted".into())
            })?;
            let end = offset.checked_add(padded).ok_or_else(|| {
                Error::ResourceExhausted("shard payload capacity exhausted".into())
            })?;
            if !Identity::fits(end) {
                return Err(Error::ResourceExhausted(
                    "shard payload capacity exhausted".into(),
                ));
            }
            planned[idx] = (offset, padded);
            running_tail = end;
        }

        // Collect indices of non-empty payloads; consecutive items on the same segment are
        // contiguous and 4 KiB-aligned on disk.
        let mut non_empty = [0usize; approval::MAX_BATCH];
        let mut non_empty_len = 0usize;
        for (idx, &bytes) in sizes[..count].iter().enumerate() {
            if bytes != 0 {
                non_empty[non_empty_len] = idx;
                non_empty_len += 1;
            }
        }

        // Fused single-syscall linked batch hot path:
        // [WRITE(payload)|LINK -> FSYNC(payload, DATASYNC)|LINK -> WRITE(proof...)|LINK -> FSYNC(proof, DATASYNC)]
        let single_segment = non_empty_len > 0 && {
            let first_seg = planned[non_empty[0]].0 / crate::SEGMENT_BYTES;
            non_empty[1..non_empty_len]
                .iter()
                .all(|&idx| planned[idx].0 / crate::SEGMENT_BYTES == first_seg)
        };
        let fail_injected = {
            #[cfg(test)]
            {
                self.fail_proof_write.load(Ordering::Acquire)
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        let mut stamp = Some(stamp);
        let mut records = Vec::with_capacity(count);
        let mut running_cut = cursor;
        let mut fused_done = false;

        if single_segment && !fail_injected {
            let first_idx = non_empty[0];
            let first_offset = planned[first_idx].0;
            let last_idx = non_empty[non_empty_len - 1];
            let group_padded = (planned[last_idx].0 + planned[last_idx].1 - first_offset) as usize;
            let proof_bytes = count * 2 * PAGE_BYTES;
            let segment = match self.segments.append_file(first_offset) {
                Ok(segment) => segment,
                Err(error) => {
                    self.fenced.store(true, Ordering::Release);
                    return Err(error);
                }
            };
            let max_transfer = segment.max_transfer().min(self.log.max_transfer());
            if let Some(total_bytes) = group_padded.checked_add(proof_bytes)
                && total_bytes <= max_transfer
                && let Ok(mut payload_buf) = self.aligned_pool.checkout(&self.store, group_padded)
            {
                match self.aligned_pool.checkout(&self.store, proof_bytes) {
                    Ok(mut proof_buf) => {
                        let mut dst = 0usize;
                        for &idx in &non_empty[..non_empty_len] {
                            let item = &items[idx];
                            if !item.descriptor.is_empty() {
                                let end = dst + item.descriptor.len();
                                payload_buf[dst..end].copy_from_slice(item.descriptor);
                                dst = end;
                            }
                            for frame in item.frames {
                                let end = dst + frame.len();
                                payload_buf[dst..end].copy_from_slice(frame);
                                dst = end;
                            }
                            let pad = (planned[idx].1 - sizes[idx]) as usize;
                            if pad != 0 {
                                payload_buf[dst..dst + pad].fill(0);
                                dst += pad;
                            }
                        }
                        debug_assert_eq!(dst, group_padded);

                        if let Err(error) = (stamp.take().expect("stamp invoked once"))(items)
                            .and_then(|()| self.healthy())
                        {
                            self.aligned_pool.checkin(payload_buf);
                            self.aligned_pool.checkin(proof_buf);
                            return Err(error);
                        }
                        let batch_start = cursor.sequence + 1;
                        let batch_len = count as u16;
                        for (idx, item) in items.iter().enumerate() {
                            let mut record = Record {
                                incarnation: self.identity.incarnation,
                                offset: planned[idx].0,
                                bytes: sizes[idx],
                                payload_hash: hashes[idx],
                                mutation: item.encoded.to_vec(),
                                batch_start,
                                batch_len,
                                cut: Cursor::EMPTY,
                            };
                            match self.advance(running_cut, record.extent()) {
                                Ok(cut) => {
                                    running_cut = cut;
                                    record.cut = cut;
                                    records.push(record);
                                }
                                Err(error) => {
                                    self.aligned_pool.checkin(payload_buf);
                                    self.aligned_pool.checkin(proof_buf);
                                    return Err(error);
                                }
                            }
                        }
                        proof::encode_batch_into(&records, proof_buf.as_mut_slice());

                        let seg_at = first_offset % crate::SEGMENT_BYTES;
                        let start_slot = proof_slot(records[0].sequence()) as usize;
                        let first_run = count.min(SLOTS as usize - start_slot);
                        let second_run = count - first_run;
                        let first_bytes = first_run * 2 * PAGE_BYTES;
                        let second_bytes = second_run * 2 * PAGE_BYTES;
                        let at0 = offsets(records[0].sequence())[0];

                        let mut batch_res = None;
                        let submit_result =
                            self.log.observe_journal_phase(JournalPhase::Proof, || {
                                self.log.queued(IoOp::DurableWrite, total_bytes, || {
                                    let res = if second_run == 0 {
                                        let mut ops = [
                                            DirectOp::Write {
                                                file: &segment,
                                                offset: seg_at,
                                                buf: payload_buf.as_slice(),
                                                link: true,
                                            },
                                            DirectOp::Fsync {
                                                file: &segment,
                                                datasync: true,
                                                link: true,
                                            },
                                            DirectOp::Write {
                                                file: &self.log,
                                                offset: at0,
                                                buf: proof_buf.as_slice(),
                                                link: true,
                                            },
                                            DirectOp::Fsync {
                                                file: &self.log,
                                                datasync: true,
                                                link: false,
                                            },
                                        ];
                                        direct_io::submit_batch(&mut ops)?
                                    } else {
                                        let at1 = offsets(records[first_run].sequence())[0];
                                        let mut ops = [
                                            DirectOp::Write {
                                                file: &segment,
                                                offset: seg_at,
                                                buf: payload_buf.as_slice(),
                                                link: true,
                                            },
                                            DirectOp::Fsync {
                                                file: &segment,
                                                datasync: true,
                                                link: true,
                                            },
                                            DirectOp::Write {
                                                file: &self.log,
                                                offset: at0,
                                                buf: &proof_buf.as_slice()[..first_bytes],
                                                link: true,
                                            },
                                            DirectOp::Write {
                                                file: &self.log,
                                                offset: at1,
                                                buf: &proof_buf.as_slice()[first_bytes..],
                                                link: true,
                                            },
                                            DirectOp::Fsync {
                                                file: &self.log,
                                                datasync: true,
                                                link: false,
                                            },
                                        ];
                                        direct_io::submit_batch(&mut ops)?
                                    };
                                    let check = (|| -> std::io::Result<()> {
                                        res.check_exact(0, group_padded)?;
                                        res.result(1)?;
                                        if second_run == 0 {
                                            res.check_exact(2, proof_bytes)?;
                                            res.result(3)?;
                                        } else {
                                            res.check_exact(2, first_bytes)?;
                                            res.check_exact(3, second_bytes)?;
                                            res.result(4)?;
                                        }
                                        Ok(())
                                    })();
                                    batch_res = Some(res);
                                    check.map(|()| total_bytes)
                                })
                            });
                        self.aligned_pool.checkin(payload_buf);
                        self.aligned_pool.checkin(proof_buf);

                        if let Err(io_err) = submit_result {
                            self.fenced.store(true, Ordering::Release);
                            let pre_proof = batch_res.as_ref().is_none_or(|res| {
                                res.check_exact(0, group_padded).is_err() || res.result(1).is_err()
                            });
                            if pre_proof {
                                return Err(Error::Io(io_err));
                            }
                            self.payload_barriers.fetch_add(1, Ordering::Relaxed);
                            return Err(Error::OutcomeUnknown(format!(
                                "shard publication may have reached storage: {io_err}"
                            )));
                        }
                        self.payload_barriers.fetch_add(1, Ordering::Relaxed);
                        self.proof_barriers.fetch_add(1, Ordering::Relaxed);
                        fused_done = true;
                    }
                    Err(_) => {
                        self.aligned_pool.checkin(payload_buf);
                    }
                }
            }
        }

        if !fused_done {
            let mut pos = 0usize;
            while pos < non_empty_len {
                let first_idx = non_empty[pos];
                let first_offset = planned[first_idx].0;
                let seg_ordinal = first_offset / crate::SEGMENT_BYTES;
                let mut end_pos = pos + 1;
                let mut group_padded = planned[first_idx].1;
                while end_pos < non_empty_len {
                    let next_idx = non_empty[end_pos];
                    let (next_offset, next_padded) = planned[next_idx];
                    if next_offset / crate::SEGMENT_BYTES != seg_ordinal {
                        break;
                    }
                    debug_assert_eq!(next_offset, first_offset + group_padded);
                    group_padded += next_padded;
                    end_pos += 1;
                }
                let group_indices = &non_empty[pos..end_pos];
                let stage_result: Result<()> = (|| {
                    let segment = self.segments.append_file(first_offset)?;
                    let at = first_offset % crate::SEGMENT_BYTES;
                    let slices = group_indices.iter().flat_map(|&idx| {
                        let pad = (planned[idx].1 - sizes[idx]) as usize;
                        let item = &items[idx];
                        std::iter::once(item.descriptor)
                            .chain(item.frames.iter().copied())
                            .chain(std::iter::once(&ZERO_PAGE[..pad]))
                    });
                    if group_padded <= segment.max_transfer() as u64 {
                        segment.observe_journal_phase(JournalPhase::Payload, || {
                            frames::write_durable(&segment, at, slices)
                        })?;
                    } else {
                        frames::write(&segment, at, slices)?;
                        segment
                            .observe_journal_phase(JournalPhase::Payload, || segment.sync_data())?;
                    }
                    self.payload_barriers.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                })();
                if let Err(error) = stage_result {
                    self.fenced.store(true, Ordering::Release);
                    return Err(error);
                }
                pos = end_pos;
            }

            // Stamp global decision orders and epochs before signing proofs.
            (stamp.take().expect("stamp invoked once"))(items)?;
            self.healthy()?;

            let batch_start = cursor.sequence + 1;
            let batch_len = count as u16;
            for (idx, item) in items.iter().enumerate() {
                let mut record = Record {
                    incarnation: self.identity.incarnation,
                    offset: planned[idx].0,
                    bytes: sizes[idx],
                    payload_hash: hashes[idx],
                    mutation: item.encoded.to_vec(),
                    batch_start,
                    batch_len,
                    cut: Cursor::EMPTY,
                };
                running_cut = self.advance(running_cut, record.extent())?;
                record.cut = running_cut;
                records.push(record);
            }

            if let Err(e) = self.write_approval_batch(&records) {
                self.fenced.store(true, Ordering::Release);
                return Err(Error::OutcomeUnknown(format!(
                    "shard publication may have reached storage: {e}"
                )));
            }
        }

        let mut state = self.state().map_err(|error| {
            self.fenced.store(true, Ordering::Release);
            Error::OutcomeUnknown(format!("shard publication reached storage: {error}"))
        })?;
        state.committed = running_cut;
        self.segments.publish(state.committed.tail);
        drop(state);

        Ok(records
            .into_iter()
            .zip(reply_memories)
            .map(|(record, memory)| PublishedRecord {
                record,
                _memory: memory,
            })
            .collect())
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
        let padded = extent
            .bytes
            .checked_next_multiple_of(HEADER)
            .ok_or_else(|| corrupt("shard payload range overflow"))?;
        before.tail = extent
            .offset
            .checked_add(padded)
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

    fn operation_id_at(&self, offset: usize, part: u8) -> Result<u128> {
        let delta = (offset as u64)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("shard sequence exhausted".into()))?;
        let sequence = self
            .state()?
            .committed
            .sequence
            .checked_add(delta)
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

    fn write_approval_batch(&self, records: &[Record]) -> std::io::Result<()> {
        #[cfg(test)]
        if self.fail_proof_write.swap(false, Ordering::AcqRel) {
            return Err(std::io::Error::other("injected proof write failure"));
        }
        let result = proof::publish_batch(&self.log, records);
        if result.is_ok() {
            self.proof_barriers.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn record(&self, sequence: u64, checkpoint: u64) -> Result<Option<Record>> {
        self.read_approval(sequence, checkpoint)
    }

    fn read_approval(&self, sequence: u64, checkpoint: u64) -> Result<Option<Record>> {
        let minimum = checkpoint.max(sequence.saturating_sub(SLOTS));
        let result = proof::read(&self.log, offsets(sequence)[0], self.identity, minimum)?;
        if result
            .as_ref()
            .is_some_and(|record| record.sequence() != sequence)
        {
            return Err(corrupt("publication sequence is outside its slot"));
        }
        Ok(result)
    }

    fn clear_torn_tail(&self, base_seq: u64, records: &[Option<Record>]) -> Result<()> {
        let mut cleared = false;
        for (idx, slot) in records.iter().enumerate() {
            if slot.is_some() {
                let seq = base_seq + idx as u64;
                proof::clear_slot(&self.log, offsets(seq)[0])?;
                cleared = true;
            }
        }
        if cleared {
            self.log.sync_data()?;
        }
        Ok(())
    }

    fn verify_settled(&self, checkpointed: Cursor) -> Result<()> {
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpointed.sequence.checked_add(delta) else {
                break;
            };
            if self
                .read_approval(sequence, checkpointed.sequence)?
                .is_some()
            {
                return Err(Error::Conflict(
                    "Pool has uncheckpointed shared approvals".into(),
                ));
            }
        }
        Ok(())
    }

    fn recover(&self, checkpointed: Cursor) -> Result<Cursor> {
        let mut slots: [Option<Record>; SLOTS as usize] = std::array::from_fn(|_| None);
        let mut valid_len = 0usize;
        for delta in 1..=SLOTS {
            let Some(sequence) = checkpointed.sequence.checked_add(delta) else {
                break;
            };
            slots[(delta - 1) as usize] = self.read_approval(sequence, checkpointed.sequence)?;
            valid_len = delta as usize;
        }

        let mut tail = checkpointed;
        let mut i = 0usize;
        while i < valid_len {
            let expected_seq = checkpointed.sequence + 1 + i as u64;
            match &slots[i] {
                Some(first) => {
                    if first.batch_start != expected_seq {
                        return Err(corrupt("shard publication batch boundary mismatch"));
                    }
                    let batch_len = usize::from(first.batch_len);
                    if i + batch_len > valid_len {
                        return Err(corrupt("shard publication batch exceeds slot window"));
                    }
                    let mut complete = true;
                    for m in 1..batch_len {
                        match &slots[i + m] {
                            Some(member)
                                if member.batch_start == expected_seq
                                    && usize::from(member.batch_len) == batch_len => {}
                            Some(_) => {
                                return Err(corrupt("conflicting shard publication batch"));
                            }
                            None => {
                                complete = false;
                            }
                        }
                    }
                    if complete {
                        for m in 0..batch_len {
                            let mut record = slots[i + m].take().expect("verified batch member");
                            tail = self.advance(tail, record.extent())?;
                            record.cut = tail;
                            self.verify(&record)?;
                        }
                        i += batch_len;
                    } else {
                        // Incomplete batch: valid ONLY if no later batch exists beyond it.
                        if slots[i + batch_len..valid_len].iter().any(Option::is_some) {
                            return Err(corrupt("shard publication has a gap"));
                        }
                        self.clear_torn_tail(expected_seq, &slots[i..i + batch_len])?;
                        break;
                    }
                }
                None => {
                    let Some(rel) = slots[i + 1..valid_len].iter().position(Option::is_some) else {
                        break;
                    };
                    let first_present = slots[i + 1 + rel].as_ref().expect("found present slot");
                    let batch_len = usize::from(first_present.batch_len);
                    let batch_end = i + batch_len;
                    let is_torn_tail = first_present.batch_start == expected_seq
                        && batch_end <= valid_len
                        && slots[i + 1..batch_end].iter().all(|slot| match slot {
                            None => true,
                            Some(r) => {
                                r.batch_start == expected_seq
                                    && usize::from(r.batch_len) == batch_len
                            }
                        })
                        && slots[batch_end..valid_len].iter().all(Option::is_none);
                    if !is_torn_tail {
                        return Err(corrupt("shard publication has a gap"));
                    }
                    self.clear_torn_tail(expected_seq, &slots[i..batch_end])?;
                    break;
                }
            }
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
        if let Some(file) = self.segment.as_ref() {
            if let Err(e) = file.observe_journal_phase(JournalPhase::Payload, || file.sync_data()) {
                self.shard.fenced.store(true, Ordering::Release);
                return Err(e.into());
            }
            self.shard.payload_barriers.fetch_add(1, Ordering::Relaxed);
        }
        self.shard.healthy()?;
        let sequence = self.cursor.sequence + 1;
        let mut record = Record {
            incarnation: self.shard.identity.incarnation,
            offset: self.offset,
            bytes: self.bytes,
            payload_hash: self.hash,
            mutation: mutation.to_vec(),
            batch_start: sequence,
            batch_len: 1,
            cut: Cursor::EMPTY,
        };
        record.cut = self.shard.advance(self.cursor, record.extent())?;
        if let Err(e) = self
            .shard
            .write_approval_batch(std::slice::from_ref(&record))
        {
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
