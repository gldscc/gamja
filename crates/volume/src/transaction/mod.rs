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

use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};

use crate::{
    Address, Error, Result,
    budget::{Budget, Class, Limits, Stats},
    device::{Group, SnapshotReader},
};

pub use export::{Export, Row};
pub use journal_admission::NodeJournalAdmission;
pub use read::{Scan, Snapshot, Value};
pub use write::Transaction;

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
    pub cache: cache::Cache,
    pub admission: Mutex<Admission>,
    pub changed: Condvar,
    pub fenced: AtomicBool,
    pub id: [u8; 16],
    _metadata_pair_lease: Option<crate::budget::Lease>,
}
impl Inner {
    pub fn reserve(&self, bytes: usize, class: Class) -> Result<crate::budget::Lease> {
        match self.budget.reserve(bytes, class) {
            Ok(lease) => Ok(lease),
            Err(_) if class == Class::General => {
                self.cache.clear();
                self.budget.reserve(bytes, class)
            }
            Err(error) => Err(error),
        }
    }
}
#[derive(Default)]
pub(crate) struct Admission {
    pub draining: bool,
    collecting: bool,
    last_capacity_sweep: Option<u64>,
    pub writers: usize,
    pub journal_appends: usize,
    pub journal_intakes: usize,
    journal_slots: Option<(usize, usize)>,
    pub views: usize,
    pub waiters: usize,
    queue: Option<Box<queue::CommitQueue>>,
    journal_waiters: usize,
}
impl Admission {
    fn is_closed(&self) -> bool {
        self.draining || self.collecting
    }

    fn is_idle(&self) -> bool {
        self.writers == 0
            && self.journal_appends == 0
            && self.journal_intakes == 0
            && self.views == 0
            && self.waiters == 0
            && self.journal_waiters == 0
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Writer,
    Journal,
    Intake,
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
                writer: matches!(kind, Kind::Writer)
                    .then(queue::probe::WriterProbe::admitted)
                    .flatten(),
            },
            shared: None,
        }
    }
}

struct AdmissionLease {
    inner: Arc<Inner>,
    kind: Kind,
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
            Kind::Intake => admission.journal_intakes -= 1,
            Kind::View => admission.views -= 1,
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
        let mandatory = crate::tree::WORKING_BYTES
            + crate::budget::VIEW_BYTES
            + crate::budget::BACKEND_WORKING_BYTES
            + crate::tree::MAX_VALUE_BYTES
            + 128;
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
        if matches!(kind, Kind::Journal | Kind::Intake) {
            return self.admit_journal(kind);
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
            Kind::Journal | Kind::Intake | Kind::Collection => unreachable!("separate admission"),
            Kind::View => {
                if admission.views >= self.limits().max_read_views {
                    return Err(Error::ResourceExhausted(
                        "raw read-view limit reached".to_owned(),
                    ));
                }
                admission.views += 1;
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
