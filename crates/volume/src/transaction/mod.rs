//! One authoritative COW root per Group, with explicit fully drained collection capability.
//! Writer guards are for trusted bounded metadata operations, never client streams.
mod cache;
#[forbid(unsafe_code)]
mod delta_overlay;
mod export;
mod journal_admission;
mod lifecycle;
mod maintenance;
pub use maintenance::Maintenance;
#[forbid(unsafe_code)]
mod overlay_wal;
mod pins;
mod queue;
pub use queue::{CommitClassStats, CommitQueueStats};
mod read;
mod reclaim;
#[cfg(test)]
mod tests;
mod write;

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Condvar, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use arc_swap::ArcSwapOption;
use model::{LockDomain, OrderedMutex, OrderedMutexGuard};

use crate::{
    Address, Error, Result,
    budget::{Budget, BudgetTelemetry, Class, Limits, Stats},
    device::{Group, SegmentRef, SnapshotReader},
};

pub use cache::CacheTelemetry;
pub use delta_overlay::{OverlayFlushStats, OverlayOp};
pub use export::{Export, Row};
pub use journal_admission::NodeJournalAdmission;
use pins::SnapshotPin;
pub use pins::{
    DEFAULT_HIGH_PRESSURE_PIN_TTL, DEFAULT_SNAPSHOT_PIN_TTL, HIGH_PRESSURE_DISK_USAGE_PCT,
    SnapshotPinPolicy,
};
pub use read::{Scan, Snapshot, Value};
pub use write::Transaction;

/// Verified strictly-ascending lock-order hierarchy for `Store::Inner`.
pub(crate) const LOCK_LEVEL_DELTA_OVERLAY: u8 = 5;
pub(crate) const LOCK_LEVEL_GROUP: u8 = 10;
pub(crate) const LOCK_LEVEL_ADMISSION: u8 = 20;
pub(crate) const LOCK_LEVEL_PENDING_FREE: u8 = 30;
pub(crate) const LOCK_LEVEL_PIN_POLICY: u8 = 40;

const EPOCH_SHARDS: usize = 64;

/// Cache-line-padded per-shard EBR epoch RwLock so hot physical reads never share cache lines.
pub(crate) struct PaddedEpochShard(pub(crate) model::CachePadded<parking_lot::RwLock<()>>);

impl Default for PaddedEpochShard {
    fn default() -> Self {
        Self(model::CachePadded::new(parking_lot::RwLock::new(())))
    }
}

pub(super) fn current_epoch_shard() -> usize {
    static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (EPOCH_SHARDS - 1);
    }
    SHARD.try_with(|&idx| idx).unwrap_or(0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemoryTelemetry {
    pub budget: BudgetTelemetry,
    pub cache: CacheTelemetry,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) inner: Arc<Inner>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    pub transactions: usize,
    pub journal_appends: usize,
    pub journal_waiters: usize,
    pub read_views: usize,
    pub write_waiters: usize,
    pub draining: bool,
}

pub(crate) struct PublishedView {
    pub(crate) reader: SnapshotReader,
    pub(crate) filter: Arc<crate::tree::filter::PrefixFilter>,
}

pub(crate) struct Inner {
    pub journal_segments: [OnceLock<Arc<crate::journal::Segments>>; crate::journal::DEVICES],
    pub(crate) approved_backings: OnceLock<std::collections::BTreeSet<String>>,
    node_journal_admission: OnceLock<Arc<NodeJournalAdmission>>,
    pub metrics: crate::telemetry::Metrics,
    pub(crate) delta_overlay: delta_overlay::DeltaOverlayManager,
    pub group: OrderedMutex<LOCK_LEVEL_GROUP, Group>,
    pub(crate) published: ArcSwapOption<PublishedView>,
    pub(crate) filter_state: parking_lot::Mutex<Arc<crate::tree::filter::PrefixFilter>>,
    pub budget: Budget,
    pub cache: Arc<cache::Cache>,
    pub admission: OrderedMutex<LOCK_LEVEL_ADMISSION, Admission>,
    /// Sharded EBR epoch read-guard: physical snapshot reads hold their thread's shard read lock
    /// while checking `SnapshotPin::revoked`; pin revocation acquires and releases write locks
    /// across all 64 shards so no revoked snapshot can have an in-flight physical read when
    /// segments are reclaimed.
    pub(crate) read_epoch: [PaddedEpochShard; EPOCH_SHARDS],
    pub(crate) pin_policy: OrderedMutex<LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>,
    /// Closed segments verified unreachable at `retired_at` generation, awaiting epoch advancement.
    pub(crate) pending_free: OrderedMutex<LOCK_LEVEL_PENDING_FREE, BTreeMap<SegmentRef, u64>>,
    pub(crate) pending_free_count: AtomicU64,
    pub changed: Condvar,
    pub fenced: AtomicBool,
    pub last_pending_free_segments: AtomicU64,
    pub id: [u8; 16],
    _metadata_pair_lease: Option<crate::budget::Lease>,
}

impl Inner {
    pub fn reserve(&self, bytes: usize, class: Class) -> Result<crate::budget::Lease> {
        self.budget.reserve(bytes, class)
    }

    pub(crate) fn lock_group(&self) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_GROUP, Group>> {
        self.group.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_admission(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>> {
        self.admission.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_pending_free(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PENDING_FREE, BTreeMap<SegmentRef, u64>>> {
        self.pending_free.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_pin_policy(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>> {
        self.pin_policy.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }
}

#[derive(Default)]
pub(crate) struct Admission {
    pub draining: bool,
    collecting: bool,
    last_capacity_sweep: Option<u64>,
    pub writers: usize,
    pub overlay_writers: usize,
    pub journal_appends: usize,
    journal_slots: Option<usize>,
    pub views: usize,
    next_view_id: u64,
    pub(crate) active_views: BTreeMap<u64, Arc<SnapshotPin>>,
    pub waiters: usize,
    queue: Option<Box<queue::CommitQueue>>,
    journal_waiters: usize,
}

impl Admission {
    pub(crate) fn admit_view(
        &mut self,
        generation: u64,
        created: Instant,
    ) -> (u64, Arc<SnapshotPin>) {
        self.views += 1;
        let id = self.next_view_id;
        self.next_view_id = self.next_view_id.wrapping_add(1);
        let pin = Arc::new(SnapshotPin::new(generation, created));
        self.active_views.insert(id, pin.clone());
        (id, pin)
    }

    pub(crate) fn min_active_reader_gen(&self) -> Option<u64> {
        self.active_views
            .values()
            .filter(|pin| !pin.is_revoked())
            .map(|pin| pin.generation)
            .min()
    }

    pub(crate) fn oldest_pinned_age_secs(&self, now: Instant) -> u64 {
        self.active_views
            .values()
            .filter(|pin| !pin.is_revoked())
            .map(|pin| now.saturating_duration_since(pin.created).as_secs())
            .max()
            .unwrap_or(0)
    }

    fn release_view(&mut self, view_id: Option<u64>) {
        self.views -= 1;
        if let Some(id) = view_id {
            self.active_views.remove(&id);
        }
    }

    fn is_closed(&self) -> bool {
        self.draining || self.collecting
    }

    fn is_idle(&self) -> bool {
        self.writers == 0
            && self.overlay_writers == 0
            && self.journal_appends == 0
            && self.views == 0
            && self.waiters == 0
            && self.journal_waiters == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Writer,
    Journal,
    View,
    Collection,
}

pub(crate) struct Permit {
    // Return the local slot before waking the next user of the node slot.
    _local: AdmissionLease,
    shared: Option<journal_admission::NodeJournalPermit>,
}

impl Permit {
    fn new(inner: Arc<Inner>, kind: Kind) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind,
                view_id: None,
                writer: matches!(kind, Kind::Writer)
                    .then(queue::probe::WriterProbe::admitted)
                    .flatten(),
            },
            shared: None,
        }
    }

    pub(crate) fn new_view(inner: Arc<Inner>, view_id: u64) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::View,
                view_id: Some(view_id),
                writer: None,
            },
            shared: None,
        }
    }
}

struct AdmissionLease {
    inner: Arc<Inner>,
    kind: Kind,
    view_id: Option<u64>,
    writer: Option<Box<queue::probe::WriterProbe>>,
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        let Ok(mut admission) = self.inner.lock_admission() else {
            self.inner.changed.notify_all();
            if matches!(self.kind, Kind::Collection)
                && let Some(node) = self.inner.node_journal_admission.get()
            {
                node.notify_waiters();
            }
            return;
        };
        match self.kind {
            Kind::Writer => admission.writers -= 1,
            Kind::Journal => admission.journal_appends -= 1,
            Kind::View => admission.release_view(self.view_id),
            Kind::Collection => {
                admission.collecting = false;
                admission.writers -= 1;
            }
        };
        let released = self
            .writer
            .as_ref()
            .map(|_| model::io::trace::monotonic_ns());
        // Writers do not wait for views. Drain does, and registers under this same mutex.
        if admission.draining
            || matches!(self.kind, Kind::Collection)
            || (matches!(self.kind, Kind::Writer) && admission.waiters != 0)
            || (matches!(self.kind, Kind::Journal)
                && admission.journal_waiters != 0
                && self.inner.node_journal_admission.get().is_none())
        {
            self.inner.changed.notify_all();
        }
        drop(admission);
        if matches!(self.kind, Kind::Collection)
            && let Some(node) = self.inner.node_journal_admission.get()
        {
            node.notify_waiters();
        }
        if let Some((writer, released)) = self.writer.as_ref().zip(released) {
            writer.released(self.inner.id, released);
        }
    }
}

impl Store {
    pub fn telemetry(&self) -> crate::telemetry::Counters {
        self.inner.metrics.counters()
    }

    pub fn activity(&self) -> Activity {
        let Ok(state) = self.inner.lock_admission() else {
            return Activity {
                transactions: 0,
                journal_appends: 0,
                journal_waiters: 0,
                read_views: 0,
                write_waiters: 0,
                draining: true,
            };
        };
        Activity {
            transactions: state.writers,
            journal_appends: state.journal_appends,
            journal_waiters: state.journal_waiters,
            read_views: state.views,
            write_waiters: state.waiters,
            draining: state.draining,
        }
    }

    /// Reserve caller-managed codec/batch memory. Keep the lease alive until all buffers are freed.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.memory_admission()?;
        self.inner.reserve(bytes, Class::General)
    }

    pub fn owns_memory_lease(&self, lease: &crate::budget::MemoryLease) -> bool {
        self.inner.budget.owns(lease)
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        self.memory_admission()?;
        read::retain_value(&self.inner, bytes)
    }

    fn memory_admission(&self) -> Result<()> {
        let admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        Ok(())
    }

    pub fn new(mut group: Group, limits: Limits) -> Result<Self> {
        if group.is_fenced() {
            return Err(fenced());
        }
        let id = group.id();
        let budget = Budget::new(limits)?;
        let cache = cache::Cache::new(&budget)?;
        // Optional optimization: leave the original mandatory working/result headroom intact.
        let mandatory = Limits::min_memory_bytes();
        let pair_bytes = 2 * crate::PAGE_BYTES;
        let metadata_pair_lease = if budget
            .limits()
            .memory_bytes
            .saturating_sub(budget.stats().used_bytes)
            >= mandatory + pair_bytes
        {
            let lease = budget.reserve(pair_bytes, Class::General)?;
            group.enable_metadata_pair();
            Some(lease)
        } else {
            None
        };
        let commit_metrics = Arc::new(crate::telemetry::CommitMetrics::default());
        group.commit_metrics = Some(commit_metrics.clone());
        let lock_domain = LockDomain::fresh();
        let delta_overlay = delta_overlay::DeltaOverlayManager::open(
            &mut group,
            budget.limits(),
            &budget,
            lock_domain,
        )?;
        let published = group.snapshot_reader()?;
        let max_filter_bytes = crate::tree::filter::max_filter_bytes_for_limits(budget.limits());
        let initial_filter = Arc::new(crate::tree::filter::PrefixFilter::empty(max_filter_bytes));
        let store = Self {
            inner: Arc::new(Inner {
                journal_segments: std::array::from_fn(|_| OnceLock::new()),
                node_journal_admission: OnceLock::new(),
                approved_backings: OnceLock::new(),
                metrics: crate::telemetry::Metrics::with_commit(commit_metrics),
                delta_overlay,
                group: OrderedMutex::new_in(lock_domain, group),
                published: ArcSwapOption::from_pointee(PublishedView {
                    reader: published,
                    filter: initial_filter.clone(),
                }),
                filter_state: parking_lot::Mutex::new(initial_filter),
                budget,
                cache,
                admission: OrderedMutex::new_in(lock_domain, Admission::default()),
                read_epoch: std::array::from_fn(|_| PaddedEpochShard::default()),
                pin_policy: OrderedMutex::new_in(lock_domain, SnapshotPinPolicy::default()),
                pending_free: OrderedMutex::new_in(lock_domain, BTreeMap::new()),
                pending_free_count: AtomicU64::new(0),
                changed: Condvar::new(),
                fenced: AtomicBool::new(false),
                last_pending_free_segments: AtomicU64::new(0),
                id,
                _metadata_pair_lease: metadata_pair_lease,
            }),
        };
        {
            let snapshot = store.snapshot()?;
            if snapshot.root().is_some() {
                let _working = reserve_working(&store.inner)?;
                let _result = store
                    .inner
                    .reserve(crate::tree::MAX_VALUE_BYTES + 128, Class::General)?;
                // Group validates root/witness records; Tree validates the chosen root payload.
                // Corruption is returned, never hidden by falling back to an older root slot.
                drop(snapshot.tree.get(&snapshot, &[])?);
                let built = Arc::new(crate::tree::filter::PrefixFilter::build_from_tree(
                    &snapshot,
                    &snapshot.tree,
                    max_filter_bytes,
                )?);
                *store.inner.filter_state.lock() = built.clone();
                store.inner.published.store(Some(Arc::new(PublishedView {
                    reader: snapshot.reader.clone(),
                    filter: built,
                })));
            }
        }
        Ok(store)
    }

    pub fn limits(&self) -> &Limits {
        self.inner.budget.limits()
    }

    pub fn id(&self) -> [u8; 16] {
        self.inner.id
    }

    pub fn generation(&self) -> Result<u64> {
        Ok(self.inner.lock_group()?.generation())
    }

    pub fn root(&self) -> Result<Option<Address>> {
        Ok(self.inner.lock_group()?.root())
    }

    pub fn stats(&self) -> Result<crate::device::Stats> {
        Ok(self.inner.lock_group()?.stats())
    }

    pub fn probe_stats(&self) -> Result<crate::device::Stats> {
        Ok(self.inner.lock_group()?.probe_stats())
    }

    pub fn budget_stats(&self) -> Stats {
        self.inner.budget.stats()
    }

    /// Snapshot of elastic memory budget and S3-FIFO page cache telemetry (never takes writer lock).
    pub fn memory_telemetry(&self) -> MemoryTelemetry {
        MemoryTelemetry {
            budget: self.inner.budget.telemetry(),
            cache: self.inner.cache.telemetry(),
        }
    }

    pub fn is_fenced(&self) -> bool {
        self.inner.fenced.load(Ordering::Acquire)
    }

    pub fn is_draining(&self) -> bool {
        let Ok(admission) = self.inner.lock_admission() else {
            return true;
        };
        admission.draining
    }

    pub(crate) fn admit(&self, kind: Kind) -> Result<Permit> {
        if matches!(kind, Kind::Journal) {
            return self.admit_journal();
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut admission = self.inner.lock_admission()?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".to_owned()));
        }
        match kind {
            Kind::Writer => {
                // A nonblocking writer must not take a released slot ahead of queued writers.
                let blocked = admission.writers != 0
                    || (admission.waiters != 0
                        && (admission.queue.is_some()
                            || model::io::current() == model::io::Class::Background));
                if let Some(queue) = &mut admission.queue {
                    let class = model::io::current();
                    if blocked {
                        queue.deny(class);
                    } else {
                        queue.start(class);
                    }
                }
                if blocked {
                    return Err(Error::ResourceExhausted("raw writer is busy".to_owned()));
                }
                admission.writers = 1;
            }
            Kind::Journal | Kind::Collection | Kind::View => unreachable!("separate admission"),
        }
        Ok(Permit::new(self.inner.clone(), kind))
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.snapshot()?.get(key)
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan(after, limit)
    }

    pub fn scan_prefix(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_prefix(prefix, after, limit)
    }

    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_reverse(before, limit)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.snapshot()?.read_bytes(address, output)
    }

    pub fn read_bytes_batch(&self, requests: &mut [(Address, &mut [u8])]) -> Result<()> {
        self.snapshot()?.read_bytes_batch(requests)
    }

    pub fn read_physical_ranges_batch(&self, ranges: &[(Address, u32)]) -> Result<Vec<Vec<u8>>> {
        self.snapshot()?.read_physical_ranges_batch(ranges)
    }

    pub fn export(&self, after: Option<&[u8]>) -> Result<Export> {
        self.snapshot()?.export(after)
    }
}

pub(crate) fn fenced() -> Error {
    Error::OutcomeUnknown("raw store is fenced; reopen the Group before writing".to_owned())
}

pub(crate) fn lock_error() -> Error {
    Error::ResourceExhausted("raw store lock is poisoned".to_owned())
}

pub(crate) fn reserve_working(inner: &Inner) -> Result<crate::budget::Lease> {
    inner.reserve(
        crate::tree::WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        Class::General,
    )
}
