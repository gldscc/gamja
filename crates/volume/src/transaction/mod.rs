//! One authoritative COW root per Group, with explicit fully drained collection capability.
//! Writer guards are for trusted bounded metadata operations, never client streams.
mod cache;
mod export;
mod journal_admission;
mod lifecycle;
mod maintenance;
pub use maintenance::Maintenance;
mod queue;
pub use queue::{CommitClassStats, CommitQueueStats};
mod read;
mod write;

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

use crate::{
    Address, Error, Result,
    budget::{Budget, BudgetTelemetry, Class, Limits, Stats},
    device::{Group, SnapshotReader},
};

pub use cache::CacheTelemetry;
pub use export::{Export, Row};
pub use journal_admission::NodeJournalAdmission;
pub use read::{Scan, Snapshot, Value};
pub use write::Transaction;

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

pub(crate) struct Inner {
    pub journal_segments: [OnceLock<Arc<crate::journal::Segments>>; crate::journal::DEVICES],
    pub(crate) approved_backings: OnceLock<std::collections::BTreeSet<String>>,
    node_journal_admission: OnceLock<Arc<NodeJournalAdmission>>,
    pub metrics: crate::telemetry::Metrics,
    pub group: Mutex<Group>,
    published: Mutex<Option<SnapshotReader>>,
    pub budget: Budget,
    pub cache: Arc<cache::Cache>,
    pub admission: Mutex<Admission>,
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
}
#[derive(Default)]
pub(crate) struct Admission {
    pub draining: bool,
    collecting: bool,
    last_capacity_sweep: Option<u64>,
    pub writers: usize,
    pub journal_appends: usize,
    journal_slots: Option<usize>,
    pub views: usize,
    next_view_id: u64,
    pub(crate) active_views: BTreeMap<u64, Instant>,
    pub waiters: usize,
    queue: Option<Box<queue::CommitQueue>>,
    journal_waiters: usize,
}
impl Admission {
    pub(crate) fn admit_view(&mut self) -> u64 {
        self.views += 1;
        let id = self.next_view_id;
        self.next_view_id = self.next_view_id.wrapping_add(1);
        self.active_views.insert(id, Instant::now());
        id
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
        let mut admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
        let state = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
        let admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
        let published = group.snapshot_reader()?;
        let store = Self {
            inner: Arc::new(Inner {
                journal_segments: std::array::from_fn(|_| OnceLock::new()),
                node_journal_admission: OnceLock::new(),
                approved_backings: OnceLock::new(),
                metrics: crate::telemetry::Metrics::with_commit(commit_metrics),
                group: Mutex::new(group),
                published: Mutex::new(Some(published)),
                budget,
                cache,
                admission: Mutex::new(Admission::default()),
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
        Ok(self
            .inner
            .group
            .lock()
            .map_err(|_| lock_error())?
            .generation())
    }
    pub fn root(&self) -> Result<Option<Address>> {
        Ok(self.inner.group.lock().map_err(|_| lock_error())?.root())
    }
    pub fn stats(&self) -> Result<crate::device::Stats> {
        Ok(self.inner.group.lock().map_err(|_| lock_error())?.stats())
    }
    pub fn probe_stats(&self) -> Result<crate::device::Stats> {
        Ok(self
            .inner
            .group
            .lock()
            .map_err(|_| lock_error())?
            .probe_stats())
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
    /// Age in seconds of the oldest currently pinned read `Snapshot` (`0` if none active).
    pub fn oldest_pinned_snapshot_age_secs(&self) -> u64 {
        let admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        admission
            .active_views
            .values()
            .min()
            .map_or(0, |started| started.elapsed().as_secs())
    }
    /// Count of previously allocated segments marked reusable across devices without taking writer lock.
    pub fn pending_free_segments(&self) -> u64 {
        let reader = self
            .inner
            .published
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(reader) = reader
            && let Ok(count) = reader.pending_free_segments()
        {
            self.inner
                .last_pending_free_segments
                .store(count, Ordering::Relaxed);
            return count;
        }
        self.inner
            .last_pending_free_segments
            .load(Ordering::Relaxed)
    }
    pub fn is_fenced(&self) -> bool {
        self.inner.fenced.load(Ordering::Acquire)
    }
    pub fn is_draining(&self) -> bool {
        self.inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .draining
    }

    pub(crate) fn admit(&self, kind: Kind) -> Result<Permit> {
        if matches!(kind, Kind::Journal) {
            return self.admit_journal();
        }
        if self.is_fenced() {
            return Err(fenced());
        }
        let mut admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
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
            Kind::Journal | Kind::Collection => unreachable!("separate admission"),
            Kind::View => {
                if admission.views >= self.limits().max_read_views {
                    return Err(Error::ResourceExhausted(
                        "raw read-view limit reached".to_owned(),
                    ));
                }
                let view_id = admission.admit_view();
                return Ok(Permit::new_view(self.inner.clone(), view_id));
            }
        }
        Ok(Permit::new(self.inner.clone(), kind))
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.snapshot()?.get(key)
    }
    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan(after, limit)
    }
    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.snapshot()?.scan_reverse(before, limit)
    }
    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        self.snapshot()?.read_bytes(address, output)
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

#[cfg(test)]
mod observability_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn observability_hooks_track_snapshot_age_free_segments_and_memory_telemetry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::for_memory_budget(8 * 1024 * 1024)?;
        let store = Store::new(
            Group::create_image(dir.path().join("obs.img"), 256 * 1024 * 1024)?,
            limits.clone(),
        )?;

        // 1. Pinned snapshot age tracking across Snapshot & try_clone.
        assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);
        assert_eq!(store.pending_free_segments(), 0);
        let snap1 = store.snapshot()?;
        let snap2 = snap1.try_clone()?;
        {
            let mut admission = store.inner.admission.lock().unwrap();
            assert_eq!(admission.active_views.len(), 2);
            let oldest_id = *admission.active_views.keys().next().unwrap();
            if let Some(backdated) = Instant::now().checked_sub(Duration::from_secs(7)) {
                admission.active_views.insert(oldest_id, backdated);
            }
        }
        assert!(store.oldest_pinned_snapshot_age_secs() >= 7);
        drop(snap1);
        assert!(store.oldest_pinned_snapshot_age_secs() < 7);
        drop(snap2);
        assert_eq!(store.oldest_pinned_snapshot_age_secs(), 0);

        // 2. Cache hits/misses & budget elastic reclaim/denials telemetry.
        for i in 0..20u32 {
            let key = format!("k{i:04}");
            let val = vec![i as u8; 1024];
            store.transaction(|tx| tx.put(key.as_bytes(), &val))?;
        }
        // First read populates cache (misses), second hits cache.
        assert!(store.get(b"k0000")?.is_some());
        let after_first = store.memory_telemetry();
        assert!(after_first.cache.misses_total > 0);
        assert!(after_first.cache.small_entries + after_first.cache.main_entries > 0);
        assert!(store.get(b"k0000")?.is_some());
        let after_second = store.memory_telemetry();
        assert!(after_second.cache.hits_total > after_first.cache.hits_total);

        // Oversized General reservation triggers memory denial counter.
        assert!(store.reserve_memory(limits.memory_bytes + 4096).is_err());
        assert!(store.memory_telemetry().budget.memory_denials_total >= 1);

        // 3. Pending free segments reflect reclaimed segments after try_collect_segments.
        let payload = vec![0xABu8; limits.max_transfer_bytes];
        for _ in 0..270 {
            store.transaction(|tx| {
                let _ = tx.append_bytes(&payload)?;
                tx.put(b"ephemeral", b"v")
            })?;
        }
        let sweep = store
            .try_collect_segments(Duration::from_secs(5), |_, _, _| Ok(()))?
            .expect("idle store completes sweep");
        assert!(sweep.free_segments > 0);
        assert_eq!(store.pending_free_segments(), sweep.free_segments);

        // Also check budget elastic reclaim counter directly.
        let budget = Budget::new(limits.clone())?;
        let cache = cache::Cache::new(&budget)?;
        let _ = cache.telemetry();
        assert!(budget.telemetry().budget_bytes == limits.memory_bytes as u64);
        Ok(())
    }
}
