//! Shard-local append and durability. Namespace materialization is a separate COW transaction.
pub mod approval;
mod batch;
mod embedded;
mod format;
mod fs_ops;
mod proof;
mod recovery;
mod segments;
mod trim;

use crate::device::frame_io as frames;
use format::{Cursor, HEADER, Identity, Page};
pub use format::{Extent, MAX_MUTATION_BYTES, Record, RecordData};
use fs_ops::{
    create_directory, lock, next_owner, offsets, open_file, page_at, prepare_instance_path,
    proof_slot, sync_created_parent, sync_parent,
};
pub use segments::is_segment_address;
pub(crate) use segments::{DEVICES, Segments};

#[cfg(test)]
use crate::transaction::Kind;
use crate::{
    Error, PAGE_BYTES, Result, Store, Transaction,
    budget::MemoryLease,
    device::{AlignedPool, IoFile, JournalPhase, direct_io},
    transaction::Permit,
};
use model::lock_order::{OrderedMutex, OrderedMutexGuard};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for journal shard writer serialization.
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

const LOG_MAGIC: &[u8; 8] = &model::binary::Magic::VolumeJournalLog.as_8();
pub const SLOTS: u64 = 64;
const LOG_LENGTH: u64 = PAGE_BYTES as u64 * (1 + 2 * SLOTS);
const BUFFER_CHARGE: usize = PAGE_BYTES * 6;
const SHARD_STATE_LOCK_LEVEL: u8 = 50;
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

struct ShardIo {
    segments: Arc<Segments>,
    log: IoFile,
    aligned_pool: AlignedPool,
}

struct ShardSync {
    // One append or group-commit batch owns the unpublished tail while checkpoints advance their cut.
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for journal shard writer.
    writer: Mutex<()>,
    state: OrderedMutex<SHARD_STATE_LOCK_LEVEL, State>,
    fenced: AtomicBool,
}

struct ShardBarriers {
    payload: AtomicU64,
    proof: AtomicU64,
    #[cfg(test)]
    fail_proof_write: AtomicBool,
}

impl ShardBarriers {
    fn new() -> Self {
        Self {
            payload: AtomicU64::new(0),
            proof: AtomicU64::new(0),
            #[cfg(test)]
            fail_proof_write: AtomicBool::new(false),
        }
    }
}

pub struct Shard {
    identity: Identity,
    io: ShardIo,
    sync: ShardSync,
    barriers: ShardBarriers,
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
            return Err(Error::InvalidArgument(
                "invalid segmented journal pair".into(),
            ));
        }
        let snapshot = store.snapshot()?;
        for shard in shards {
            if store.inner.journal.segments[usize::from(shard)]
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

        let (_, directory) = prepare_instance_path(anchor)?;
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
            shard
                .store
                .bind_journal_segments(shard.io.segments.clone())?;
        }
        Ok(prepared)
    }

    fn prepare_payload(directory: &Path, store: Arc<Store>, shard: u16) -> Result<Self> {
        direct_io::verify_io_backend()?;
        if !Segments::supports_shard(shard) {
            return Err(Error::InvalidArgument(
                "journal shard has no segment address space".into(),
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
            io: ShardIo {
                segments,
                log,
                aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            },
            sync: ShardSync {
                #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for journal shard writer.
                writer: Mutex::new(()),
                state: OrderedMutex::new(State {
                    committed: zero,
                    checkpointed: zero,
                }),
                fenced: AtomicBool::new(false),
            },
            barriers: ShardBarriers::new(),
            store,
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
            return Err(Error::corruption("shard journal geometry or Pool mismatch"));
        }
        let marker = store
            .get(&identity.checkpoint_key())?
            .ok_or_else(|| Error::corruption("Pool has no durable binding for this shard"))?;
        let checkpointed = identity.read_cursor(Some(&marker))?;
        let segments = Arc::new(Segments::open(directory, identity, io_directory)?);
        let mut this = Self {
            identity,
            io: ShardIo {
                segments,
                log,
                aligned_pool: AlignedPool::new(2, 2 * 1024 * 1024),
            },
            sync: ShardSync {
                #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for journal shard writer.
                writer: Mutex::new(()),
                state: OrderedMutex::new(State {
                    committed: checkpointed,
                    checkpointed,
                }),
                fenced: AtomicBool::new(false),
            },
            barriers: ShardBarriers::new(),
            store,
        };
        if repair {
            let committed = this.recover(checkpointed)?;
            let Ok(state) = this.sync.state.get_mut() else {
                this.fence();
                return Err(Error::OutcomeUnknown(
                    "shard state lock poisoned; journal fenced".into(),
                ));
            };
            state.committed = committed;
        } else {
            this.verify_settled(checkpointed)?;
            this.io.segments.publish(checkpointed.tail);
        }
        this.store.bind_journal_segments(this.io.segments.clone())?;
        Ok(this)
    }

    fn state(&self) -> Result<OrderedMutexGuard<'_, SHARD_STATE_LOCK_LEVEL, State>> {
        self.healthy()?;
        let state = self.sync.state.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("shard state lock poisoned; journal fenced".into())
        })?;
        self.healthy()?;
        Ok(state)
    }

    /// Reject publication and new projections until an uncertain shard is reopened.
    pub fn healthy(&self) -> Result<()> {
        if self.sync.fenced.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown(
                "shard journal is fenced; reopen".into(),
            ));
        }
        Ok(())
    }

    /// Stop serving this owner after its projection worker has failed.
    pub fn fence(&self) {
        self.sync.fenced.store(true, Ordering::Release);
    }

    pub fn barrier_counts(&self) -> BarrierCounts {
        BarrierCounts {
            payload: self.barriers.payload.load(Ordering::Relaxed),
            proof: self.barriers.proof.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_proof_write_failure(&self) {
        self.barriers
            .fail_proof_write
            .store(true, Ordering::Release);
    }

    /// Read an already-issued immutable extent into the caller's existing byte budget.
    pub fn read_payload(&self, extent: Extent, out: &mut [u8]) -> Result<()> {
        if extent.bytes != out.len() as u64 {
            return Err(Error::InvalidArgument(
                "shard payload length differs".into(),
            ));
        }
        self.read_part(extent, 0, out)?;
        if *blake3::hash(out).as_bytes() != extent.hash {
            return Err(Error::corruption("published payload digest differs"));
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
                "shard extent identity or range differs".into(),
            ));
        }
        if extent
            .offset
            .checked_add(extent.bytes)
            .is_none_or(|end| !self.io.segments.published(end))
        {
            return Err(Error::corruption(
                "referenced extent has no durable publication",
            ));
        }
        if !out.is_empty() {
            self.io
                .segments
                .read(extent.offset + offset, out)
                .map_err(segments::missing_segment)?;
        }
        Ok(())
    }

    fn advance(&self, mut before: Cursor, extent: Extent) -> Result<Cursor> {
        let expected = self.io.segments.next_position(before.tail, extent.bytes)?;
        if extent.offset != expected {
            return Err(Error::corruption("shard payload sequence has a hole"));
        }
        let padded = extent
            .bytes
            .checked_next_multiple_of(HEADER)
            .ok_or_else(|| Error::corruption("shard payload range overflow"))?;
        before.tail = extent
            .offset
            .checked_add(padded)
            .ok_or_else(|| Error::corruption("shard payload range overflow"))?;
        if !Identity::fits(before.tail) {
            return Err(Error::corruption("shard payload exceeds its capacity"));
        }
        before.sequence = before
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::corruption("shard sequence exhausted"))?;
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
            return Err(Error::corruption(
                "journal locator is outside its approved record",
            ));
        }
        self.io
            .segments
            .payload_address(extent.offset + offset, bytes)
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
        let mut first16 = [0u8; 16];
        first16.copy_from_slice(&hash.finalize().as_bytes()[..16]);
        u128::from_be_bytes(first16) >> 1
    }

    fn stage_checkpoint_cursor(
        &self,
        tx: &mut Transaction<'_>,
        start: Cursor,
        cursor: Cursor,
    ) -> Result<()> {
        if !tx.belongs_to(&self.store) {
            return Err(Error::corruption(
                "checkpoint transaction belongs to another store",
            ));
        }
        let saved = tx.get(&self.identity.checkpoint_key())?;
        if self.identity.read_cursor(saved.as_deref())? != start {
            return Err(Error::corruption(
                "durable checkpoint and shard cut disagree",
            ));
        }
        self.identity.put_cursor(tx, cursor)
    }

    fn lock_writer(&self) -> Result<MutexGuard<'_, ()>> {
        use model::io::trace::{self, Stage};
        let trace = trace::enabled().then(trace::current).flatten();
        let _waiting = trace
            .as_ref()
            .map(|trace| trace.span(Stage::ShardWriterWait));
        self.healthy()?;
        self.sync.writer.lock().map_err(|_| {
            self.fence();
            Error::OutcomeUnknown("shard writer lock poisoned; journal fenced".into())
        })
    }

    pub fn has_pending(&self) -> Result<bool> {
        self.healthy()?;
        let state = self.state()?;
        Ok(state.checkpointed != state.committed)
    }
}

#[cfg(test)]
mod tests;
