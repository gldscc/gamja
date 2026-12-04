//! Single-owner local device group with immutable extents, quiescent reuse and witnessed COW roots.
//! Linux uses hard-cut `O_DIRECT` + `io_uring` via `direct_io`; non-Linux uses positional fallback.
#[forbid(unsafe_code)]
mod allocation;
#[forbid(unsafe_code)]
mod scratch;
pub(crate) use scratch::scratch_read;
#[forbid(unsafe_code)]
mod append;
#[forbid(unsafe_code)]
mod backing;
#[forbid(unsafe_code)]
mod commit;
pub(crate) mod direct_io;
#[forbid(unsafe_code)]
pub(crate) mod frame_io;
#[forbid(unsafe_code)]
mod gc;
#[forbid(unsafe_code)]
mod image;
#[forbid(unsafe_code)]
mod io;
#[forbid(unsafe_code)]
mod lifecycle;
#[forbid(unsafe_code)]
mod metadata_pair;
#[forbid(unsafe_code)]
mod probe;
#[forbid(unsafe_code)]
mod queue;
#[forbid(unsafe_code)]
mod read;
#[forbid(unsafe_code)]
mod state;
#[forbid(unsafe_code)]
mod transition;
pub(crate) use direct_io::{AlignedBuf, AlignedPage, AlignedPair, AlignedPool, DirectOp};
pub use gc::{CollectionStats, OnlineReclaimStats};
pub use probe::{DeviceProbe, inspect_device};
pub use queue::{DeviceIoCounters, DeviceIoStats, IoDomain, IoOp};
pub(crate) use queue::{IoFile, IoLimits, JournalPhase, journal_phase_probe_enabled};
use read::{Access, check_header, validate_range};
pub use transition::{COPY_BUFFER_BYTES, ReplacementStats};

use crate::{
    Address, Error, PAGE_BYTES, Result, SEGMENT_BYTES,
    format::{self, Cursor, DeviceHeader, Member, Root, Witness},
    page::{PageRead, PageWrite},
};
use io::Physical;
pub(crate) struct BlankDevice(Physical);
#[cfg(all(test, unix))]
pub(crate) use io::read_syscalls;
#[cfg(test)]
use std::fs::File;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fences for device header cache & snapshot reader.
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

// Generation zero cannot identify an allocated segment. Two fixed MRU identities avoid
// alternating data/metadata segments evicting each other; no page bytes are retained.
#[derive(Default)]
struct HeaderEntries {
    entries: [(u64, u64); 2],
}
impl HeaderEntries {
    fn touch(&mut self, identity: (u64, u64)) -> bool {
        if identity.1 == 0 {
            return false;
        }
        if self.entries[0] == identity {
            return true;
        }
        if self.entries[1] == identity {
            self.entries.swap(0, 1);
            return true;
        }
        false
    }
    fn insert(&mut self, identity: (u64, u64)) {
        if identity.1 == 0 || self.touch(identity) {
            return;
        }
        // Reuse overwrites a segment header: never retain its previous generation proof.
        // Replacing slot0 preserves the other segment; shifting evicts any old slot1 identity.
        if self.entries[0].0 != identity.0 {
            self.entries[1] = self.entries[0];
        }
        self.entries[0] = identity;
    }
}
#[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for segment header cache.
type HeaderCache = Mutex<HeaderEntries>;
struct Device {
    physical: Physical,
    header: DeviceHeader,
    capacity: u64,
    tail: u64,
    needs_flush: bool,
    cache: HeaderCache,
    bank: u8,
    bank_digest: [u8; 32],
    free_cursor: u64,
    data: Option<Cursor>,
    metadata: Option<Cursor>,
    inventory: Arc<crate::space::BankCache>,
}
impl Device {
    fn restore_committed(&mut self, member: &Member) {
        let Member {
            id: _,
            uuid: _,
            capacity,
            tail,
            bank,
            bank_digest,
            free_cursor,
            data,
            metadata,
        } = member;
        self.capacity = *capacity;
        self.tail = *tail;
        self.bank = *bank;
        self.bank_digest = *bank_digest;
        self.free_cursor = *free_cursor;
        self.data = data.clone();
        self.metadata = metadata.clone();
    }
}
struct Pending {
    device: usize,
    offset: u64,
    used: usize,
    bytes: AlignedPage,
}

/// Deterministic I/O fault API for recovery tests. Event numbers are one-based after injection.
#[derive(Debug, Clone, Copy)]
pub enum FaultAction {
    FailBefore,
    FailAfter,
    Tear { bytes: usize },
}
#[derive(Debug, Clone, Copy)]
pub struct FaultInjection {
    pub event: usize,
    pub action: FaultAction,
}

struct CommitStaging {
    commit_metrics: Option<Arc<crate::telemetry::CommitMetrics>>,
    pending: Option<Pending>,
    metadata_pair: Option<metadata_pair::MetadataPair>,
}

impl CommitStaging {
    fn new() -> Self {
        Self {
            commit_metrics: None,
            pending: None,
            metadata_pair: None,
        }
    }
}

struct HealthState {
    poisoned: bool,
    fault: Option<FaultInjection>,
    events: usize,
}

impl HealthState {
    fn new() -> Self {
        Self {
            poisoned: false,
            fault: None,
            events: 0,
        }
    }
}

struct ReaderState {
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for snapshot reader.
    reader: Mutex<Option<SnapshotReader>>,
    pins: Arc<AtomicUsize>,
    scratch_serial: Arc<AtomicU64>,
}

impl ReaderState {
    fn new() -> Self {
        Self {
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for snapshot reader.
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            scratch_serial: Arc::new(AtomicU64::new(1)),
        }
    }
}

struct GroupMode {
    maintenance: bool,
    writer_revocation: bool,
    metadata_headroom: Option<bool>,
    excluded: Option<u32>,
}

impl GroupMode {
    fn new() -> Self {
        Self {
            maintenance: false,
            writer_revocation: false,
            metadata_headroom: None,
            excluded: None,
        }
    }
}

struct BankSwapHistory {
    prev_root_slot_gen: u64,
    prev_root_slot_bank_differs: bool,
    last_bank_swap_gen: u64,
}

pub struct Group {
    devices: Vec<Device>,
    committed: Root,
    root_slot: usize,
    staging: CommitStaging,
    health: HealthState,
    readers: ReaderState,
    mode: GroupMode,
    bank_history: BankSwapHistory,
}

impl Group {
    pub(crate) fn set_commit_metrics(&mut self, metrics: Arc<crate::telemetry::CommitMetrics>) {
        self.staging.commit_metrics = Some(metrics);
    }
}

/// Identifies one immutable physical segment allocation on a member device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SegmentRef {
    pub device: u32,
    pub segment: u64,
    pub generation: u64,
}

impl SegmentRef {
    pub const fn from_address(address: Address) -> Self {
        Self {
            device: address.device,
            segment: address.segment,
            generation: address.generation,
        }
    }
}
struct ReadDevice {
    file: Arc<IoFile>,
    header: DeviceHeader,
    capacity: u64,
    tail: u64,
    cache: HeaderCache,
    bank: u8,
    free_cursor: u64,
    data: Option<Cursor>,
    metadata: Option<Cursor>,
    bank_digest: [u8; 32],
    inventory: Arc<crate::space::BankCache>,
}
struct Snapshot {
    root: Root,
    devices: Vec<ReadDevice>,
}
/// Committed immutable ranges only. Clones share at most 32 device handles and bounded headers.
pub struct SnapshotReader {
    inner: Arc<Snapshot>,
    pins: Arc<AtomicUsize>,
}
impl Clone for SnapshotReader {
    fn clone(&self) -> Self {
        self.pins.fetch_add(1, Ordering::AcqRel);
        Self {
            inner: self.inner.clone(),
            pins: self.pins.clone(),
        }
    }
}
impl Drop for SnapshotReader {
    fn drop(&mut self) {
        self.pins.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone)]
pub struct DeviceStats {
    pub path: PathBuf,
    pub probe_error: Option<String>,
    pub id: u32,
    pub uuid: [u8; 16],
    pub capacity: u64,
    pub observed_capacity: u64,
    pub committed_tail: u64,
    pub append_tail: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub image: bool,
}
#[derive(Debug, Clone)]
pub struct Stats {
    pub id: [u8; 16],
    pub generation: u64,
    pub app_root: Option<Address>,
    pub devices: Vec<DeviceStats>,
    pub append_only: bool,
    pub buffered_io: bool,
    pub fenced: bool,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpaceStats {
    pub allocated_extent_bytes: u64,
    pub reusable_extent_bytes: u64,
    pub unallocated_extent_bytes: u64,
    pub reserved_bytes: u64,
}

fn uuid() -> Result<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(Error::backend)?;
    if id == [0; 16] {
        return Err(Error::ResourceExhausted("zero random UUID".into()));
    }
    Ok(id)
}
fn align(offset: u64) -> Result<u64> {
    offset
        .checked_add(PAGE_BYTES as u64 - 1)
        .map(|n| n / PAGE_BYTES as u64 * PAGE_BYTES as u64)
        .ok_or(Error::InvalidArgument("page alignment overflow".into()))
}
fn injected() -> Error {
    std::io::Error::other("injected device I/O failure").into()
}
