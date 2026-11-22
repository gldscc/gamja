//! Process-local submission credits shared by handles on an identified backing device.
use super::Group;
use crate::{Error, Result, Store};
use model::io::{self as owner, Class};
use std::{
    cell::Cell,
    collections::HashMap,
    fs::File,
    io,
    ops::Deref,
    sync::{Arc, Condvar, Mutex, OnceLock, Weak},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub(crate) enum JournalPhase {
    Payload,
    Proof,
    ProofAndPayload,
    FilesCheckpoint,
    NfsRead,
    Durable,
    #[cfg(any(test, feature = "journal-pipeline-experiment"))]
    BlockCheckpoint,
    #[cfg(feature = "journal-pipeline-experiment")]
    BlockRollover,
}

impl JournalPhase {
    fn name(self) -> &'static str {
        match self {
            Self::Payload => "payload",
            Self::Proof => "proof",
            Self::ProofAndPayload => "proof_and_payload",
            Self::FilesCheckpoint => "files_checkpoint",
            Self::NfsRead => "nfs_read",
            Self::Durable => "durable",
            #[cfg(any(test, feature = "journal-pipeline-experiment"))]
            Self::BlockCheckpoint => "block_checkpoint",
            #[cfg(feature = "journal-pipeline-experiment")]
            Self::BlockRollover => "block_rollover",
        }
    }

    pub(crate) fn observe_store<T>(self, io: impl FnOnce() -> T) -> T {
        if !matches!(self, Self::FilesCheckpoint) && !journal_phase_probe_enabled() {
            return io();
        }
        // A Store operation can use multiple member files.
        JournalTrace {
            phase: self,
            commit_stage: None,
        }
        .observe(io)
    }
}

#[derive(Clone, Copy)]
struct JournalTrace {
    phase: JournalPhase,
    commit_stage: Option<crate::telemetry::Stage>,
}

impl JournalTrace {
    fn observe<T>(self, io: impl FnOnce() -> T) -> T {
        struct Restore(Option<JournalTrace>);
        impl Drop for Restore {
            fn drop(&mut self) {
                JOURNAL_TRACE.set(self.0);
            }
        }
        let _restore = Restore(JOURNAL_TRACE.replace(Some(self)));
        io()
    }
}

thread_local! {
    static JOURNAL_TRACE: Cell<Option<JournalTrace>> = const { Cell::new(None) };
}

pub(crate) fn journal_phase_probe_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED
        .get_or_init(|| std::env::var_os("GAMJA_IO_JOURNAL_PHASE_PROBE").is_some_and(|v| v == "1"))
}

fn journal_phase_slow_ns() -> u64 {
    static MINIMUM: OnceLock<u64> = OnceLock::new();
    *MINIMUM.get_or_init(|| {
        std::env::var("GAMJA_IO_JOURNAL_SLOW_US")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000)
    })
}

pub(super) fn observe_commit_stage<T>(
    stage: crate::telemetry::Stage,
    work: impl FnOnce() -> T,
) -> T {
    if let Some(mut trace) = JOURNAL_TRACE.get()
        && matches!(trace.phase, JournalPhase::FilesCheckpoint)
    {
        trace.commit_stage = Some(stage);
        return trace.observe(work);
    }
    work()
}

fn journal_guest_clock_ns() -> u64 {
    #[cfg(target_os = "linux")]
    {
        use rustix::time::{ClockId, clock_gettime};
        let now = clock_gettime(ClockId::Monotonic);
        now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

#[cfg(all(target_os = "linux", feature = "journal-pipeline-experiment"))]
fn rollover_read_cpu_ns() -> u64 {
    use rustix::time::{ClockId, clock_gettime};

    let now = clock_gettime(ClockId::ThreadCPUTime);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IoDomain {
    LinuxBlock {
        major: u32,
        minor: u32,
    },
    /// The process cannot distinguish the physical backing of these handles.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum IoOp {
    Read,
    Write,
    Flush,
    DurableWrite,
}
impl IoOp {
    pub const ALL: [Self; 4] = [Self::Read, Self::Write, Self::Flush, Self::DurableWrite];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Flush => "flush",
            Self::DurableWrite => "durable_write",
        }
    }

    fn flush(self) -> bool {
        matches!(self, Self::Flush | Self::DurableWrite)
    }
}

const FILES_FLUSH: usize = Class::ALL.len() * IoOp::ALL.len();
const LANES: usize = FILES_FLUSH + 1;
#[derive(Clone, Copy, Debug, Default)]
pub struct DeviceIoCounters {
    pub operations: u64,
    pub failures: u64,
    pub requested_bytes: u64,
    pub completed_bytes: u64,
    pub waited: u64,
    pub wakeups: u64,
    pub reparks: u64,
    pub blocked_by_durable: u64,
    pub wait_ns: u64,
    pub max_wait_ns: u64,
    pub service_ns: u64,
}

impl DeviceIoCounters {
    fn merge(&mut self, sample: Self) {
        self.operations = self.operations.saturating_add(sample.operations);
        self.failures = self.failures.saturating_add(sample.failures);
        self.requested_bytes = self.requested_bytes.saturating_add(sample.requested_bytes);
        self.completed_bytes = self.completed_bytes.saturating_add(sample.completed_bytes);
        self.waited = self.waited.saturating_add(sample.waited);
        self.wakeups = self.wakeups.saturating_add(sample.wakeups);
        self.reparks = self.reparks.saturating_add(sample.reparks);
        self.blocked_by_durable = self
            .blocked_by_durable
            .saturating_add(sample.blocked_by_durable);
        self.wait_ns = self.wait_ns.saturating_add(sample.wait_ns);
        self.max_wait_ns = self.max_wait_ns.max(sample.max_wait_ns);
        self.service_ns = self.service_ns.saturating_add(sample.service_ns);
    }
}

#[derive(Clone, Debug)]
pub struct DeviceIoStats {
    pub domain: IoDomain,
    pub max_inflight: usize,
    pub max_transfer_bytes: usize,
    pub max_inflight_bytes: usize,
    pub inflight: usize,
    pub inflight_bytes: usize,
    pub waiters: usize,
    pub peak_inflight: usize,
    pub peak_inflight_bytes: usize,
    pub peak_waiters: usize,
    pub durable_busy_ns: u64,
    pub by_class: [DeviceIoCounters; Class::ALL.len()],
    pub by_op: [DeviceIoCounters; IoOp::ALL.len()],
    lanes: [[DeviceIoCounters; IoOp::ALL.len()]; Class::ALL.len()],
}

impl DeviceIoStats {
    pub fn lane(&self, class: Class, op: IoOp) -> DeviceIoCounters {
        self.lanes[class as usize][op as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IoLimits {
    depth: usize,
    transfer: usize,
    bytes: usize,
}
impl IoLimits {
    fn new(depth: usize, transfer: usize) -> Result<Self> {
        if depth == 0 || transfer == 0 {
            return Err(Error::InvalidArgument("invalid device queue limits"));
        }
        // Preserve complete positional metadata-page transfers even when the
        // application-level body limit is smaller than a metadata page.
        let transfer = transfer.max(crate::PAGE_BYTES) / crate::PAGE_BYTES * crate::PAGE_BYTES;
        let bytes = depth
            .checked_mul(transfer)
            .ok_or(Error::InvalidArgument("device queue byte budget overflow"))?;
        Ok(Self {
            depth,
            transfer,
            bytes,
        })
    }
}

#[derive(Default)]
struct State {
    inflight: usize,
    bytes: usize,
    backgrounds: usize,
    flushes: usize,
    waiting: [usize; LANES],
    waiters: usize,
    next: usize,
    foreground: [Option<Class>; 3],
    foreground_last_flush: [bool; 3],
    files_flush_yielded: bool,
    peak_inflight: usize,
    peak_bytes: usize,
    peak_waiters: usize,
    durable_busy_since: Option<Instant>,
    durable_busy_ns: u64,
    lanes: [[DeviceIoCounters; IoOp::ALL.len()]; Class::ALL.len()],
}
impl State {
    fn can_start(&self, class: Class, op: IoOp, limits: IoLimits) -> bool {
        self.inflight < limits.depth
            && (!op.flush() || self.flushes == 0)
            && (class != Class::Background
                || self.backgrounds < limits.depth.saturating_sub(1).max(1))
    }

    fn turn(&self, limits: IoLimits) -> Option<usize> {
        let files_ready =
            self.waiting[FILES_FLUSH] != 0 && self.can_start(Class::Control, IoOp::Flush, limits);
        if files_ready && self.files_flush_yielded {
            return Some(FILES_FLUSH);
        }
        let eligible = || {
            (0..LANES)
                .map(|step| (self.next + step) % LANES)
                .filter(|&lane| {
                    if lane == FILES_FLUSH {
                        return files_ready;
                    }
                    self.waiting[lane] > 0
                        && self.can_start(
                            Class::ALL[lane / IoOp::ALL.len()],
                            IoOp::ALL[lane % IoOp::ALL.len()],
                            limits,
                        )
                })
        };
        match eligible().next()? {
            FILES_FLUSH => eligible()
                .find(|&lane| foreground_durable(lane))
                .or(Some(FILES_FLUSH)),
            lane => Some(lane),
        }
    }

    fn enqueue(&mut self, lane: usize, class: Class) {
        if foreground_durable(lane) && !self.foreground_waiting(class) {
            self.push_foreground(class);
        }
        self.waiting[lane] += 1;
        self.waiters += 1;
    }

    fn recipient(&self, turn: usize) -> usize {
        if !foreground_durable(turn) || self.foreground[1].is_none() {
            return turn;
        }
        let class = self.foreground[0].expect("foreground turn has a queued class");
        let base = class as usize * IoOp::ALL.len();
        let flush = base + IoOp::Flush as usize;
        let write = base + IoOp::DurableWrite as usize;
        // The shared cursor can visit a protocol at the same phase of its
        // two operations every round. Alternate within a contended class.
        if self.waiting[write] != 0
            && (self.waiting[flush] == 0 || self.foreground_last_flush[class as usize])
        {
            write
        } else {
            flush
        }
    }

    fn dequeue(&mut self, lane: usize, class: Class) {
        self.waiting[lane] -= 1;
        self.waiters -= 1;
        if foreground_durable(lane) {
            debug_assert_eq!(self.foreground[0], Some(class));
            self.foreground.rotate_left(1);
            self.foreground[2] = None;
            if self.foreground_waiting(class) {
                self.push_foreground(class);
            }
        }
    }

    fn push_foreground(&mut self, class: Class) {
        *self
            .foreground
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("only three foreground durable classes") = Some(class);
    }

    fn foreground_waiting(&self, class: Class) -> bool {
        let base = class as usize * IoOp::ALL.len();
        self.waiting[base + IoOp::Flush as usize] != 0
            || self.waiting[base + IoOp::DurableWrite as usize] != 0
    }

    fn advance(&mut self, turn: usize, lane: usize) {
        self.next = (turn + 1) % LANES;
        if lane == FILES_FLUSH {
            self.files_flush_yielded = false;
        } else if foreground_durable(lane) {
            self.foreground_last_flush[lane / IoOp::ALL.len()] =
                lane % IoOp::ALL.len() == IoOp::Flush as usize;
            if self.waiting[FILES_FLUSH] != 0 {
                self.files_flush_yielded = true;
            }
        }
    }
}

fn foreground_durable(lane: usize) -> bool {
    lane < FILES_FLUSH
        && matches!(
            Class::ALL[lane / IoOp::ALL.len()],
            Class::Block | Class::S3 | Class::Nfs
        )
        && IoOp::ALL[lane % IoOp::ALL.len()].flush()
}

pub(crate) struct DeviceQueue {
    domain: IoDomain,
    limits: OnceLock<IoLimits>,
    state: Mutex<State>,
    changed: Condvar,
}

static DOMAINS: OnceLock<Mutex<HashMap<IoDomain, Weak<DeviceQueue>>>> = OnceLock::new();

impl DeviceQueue {
    fn for_domain(domain: IoDomain) -> Arc<Self> {
        let mut domains = DOMAINS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(queue) = domains.get(&domain).and_then(Weak::upgrade) {
            return queue;
        }
        domains.retain(|_, queue| queue.strong_count() != 0);
        let queue = Arc::new(Self {
            domain,
            limits: OnceLock::new(),
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        domains.insert(domain, Arc::downgrade(&queue));
        queue
    }

    fn enable(&self, limits: IoLimits) -> Result<()> {
        if *self.limits.get_or_init(|| limits) != limits {
            return Err(Error::Conflict(
                "incompatible limits on a shared device queue".into(),
            ));
        }
        Ok(())
    }

    fn run(
        &self,
        op: IoOp,
        bytes: usize,
        file: Option<&File>,
        io: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        let Some(&limits) = self.limits.get() else {
            return io();
        };
        // A caller must split a transfer before admission, including vectored writes.
        if bytes > limits.transfer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "device transfer exceeds queue cap",
            ));
        }
        let class = owner::current();
        let lane = if class == Class::Control
            && op == IoOp::Flush
            && JOURNAL_TRACE.get().is_some_and(|trace| {
                matches!(trace.phase, JournalPhase::FilesCheckpoint)
                    && matches!(
                        trace.commit_stage,
                        Some(crate::telemetry::Stage::PayloadFlush)
                    )
            }) {
            FILES_FLUSH
        } else {
            class as usize * IoOp::ALL.len() + op as usize
        };
        let since = Instant::now();
        let journal_trace = journal_phase_probe_enabled()
            .then(|| {
                JOURNAL_TRACE.get().or_else(|| {
                    let phase = if op.flush() {
                        JournalPhase::Durable
                    } else if class == Class::Nfs && op == IoOp::Read {
                        JournalPhase::NfsRead
                    } else {
                        return None;
                    };
                    Some(JournalTrace {
                        phase,
                        commit_stage: None,
                    })
                })
            })
            .flatten()
            .map(|trace| (trace, owner::trace::monotonic_ns()));
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let blocked_by_durable = op.flush() && state.flushes != 0;
        let mut wakeups: u64 = 0;
        let turn = if state.waiters != 0 || !state.can_start(class, op, limits) {
            state.enqueue(lane, class);
            let turn = loop {
                if let Some(turn) = state.turn(limits)
                    && state.recipient(turn) == lane
                {
                    break turn;
                }
                state.peak_waiters = state.peak_waiters.max(state.waiters);
                state = self.changed.wait(state).unwrap_or_else(|e| e.into_inner());
                wakeups = wakeups.saturating_add(1);
            };
            state.dequeue(lane, class);
            turn
        } else {
            lane
        };
        state.advance(turn, lane);
        state.inflight += 1;
        state.bytes += bytes;
        state.backgrounds += usize::from(class == Class::Background);
        state.flushes += usize::from(op.flush());
        state.peak_inflight = state.peak_inflight.max(state.inflight);
        state.peak_bytes = state.peak_bytes.max(state.bytes);
        debug_assert!(state.bytes <= limits.bytes);
        if state.waiters != 0 && state.inflight < limits.depth {
            self.changed.notify_all();
        }
        let started = Instant::now();
        if op.flush() && state.flushes == 1 {
            state.durable_busy_since = Some(started);
        }
        let granted_ns = journal_trace.map(|_| owner::trace::monotonic_ns());
        drop(state);
        let mut permit = Submit {
            queue: self,
            class,
            op,
            bytes,
            wakeups,
            blocked_by_durable,
            wait: started.duration_since(since),
            started,
            completed: None,
        };
        let guest_start_ns = journal_trace.map(|_| journal_guest_clock_ns()).unwrap_or(0);
        #[cfg(all(target_os = "linux", feature = "journal-pipeline-experiment"))]
        let cpu_start = journal_trace
            .filter(|(trace, _)| matches!(trace.phase, JournalPhase::BlockRollover))
            .filter(|_| matches!(op, IoOp::Read) && owner::trace::joint_cow_probe_enabled())
            .map(|_| rollover_read_cpu_ns());
        let result = io();
        #[cfg(all(target_os = "linux", feature = "journal-pipeline-experiment"))]
        let cpu_end = cpu_start.map(|start| rollover_read_cpu_ns().saturating_sub(start));
        permit.completed = result.as_ref().ok().copied();
        if let Some(((trace, ready_ns), granted_ns)) = journal_trace.zip(granted_ns) {
            let guest_end_ns = journal_guest_clock_ns();
            let done_ns = owner::trace::monotonic_ns();
            drop(permit);
            if done_ns - ready_ns < journal_phase_slow_ns() {
                return result;
            }
            let request = owner::trace::current().map_or(0, |trace| trace.id());
            let domain = match self.domain {
                IoDomain::LinuxBlock { major, minor } => {
                    (u64::from(major) << 32) | u64::from(minor)
                }
                IoDomain::Unknown => u64::MAX,
            };
            let completed_bytes = result.as_ref().copied().unwrap_or(0);
            let commit_stage = trace.commit_stage;
            use std::os::unix::fs::MetadataExt;
            let (dev, inode) = file
                .and_then(|file| file.metadata().ok())
                .map_or((0, 0), |metadata| (metadata.dev(), metadata.ino()));
            #[cfg(target_os = "linux")]
            let tid = rustix::thread::gettid().as_raw_pid();
            #[cfg(not(target_os = "linux"))]
            let tid = 0;
            #[cfg(all(target_os = "linux", feature = "journal-pipeline-experiment"))]
            let thread_cpu_ns = cpu_end.unwrap_or(0);
            #[cfg(not(all(target_os = "linux", feature = "journal-pipeline-experiment")))]
            let thread_cpu_ns = 0;
            eprintln!(
                "journal_durable_phase pid={} class={} phase={} op={} domain={domain} dev={dev} inode={inode} ready_ns={ready_ns} granted_ns={granted_ns} done_ns={done_ns} guest_start_ns={guest_start_ns} guest_end_ns={guest_end_ns} tid={tid} thread_cpu_ns={thread_cpu_ns} request={request} bytes={bytes} completed_bytes={completed_bytes} commit_stage={commit_stage:?} ok={}",
                std::process::id(),
                class.name(),
                trace.phase.name(),
                op.name(),
                u8::from(result.is_ok()),
            );
        }
        result
    }

    fn stats(&self) -> Option<DeviceIoStats> {
        let limits = self.limits.get()?;
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut snapshot = DeviceIoStats {
            domain: self.domain,
            max_inflight: limits.depth,
            max_transfer_bytes: limits.transfer,
            max_inflight_bytes: limits.bytes,
            inflight: state.inflight,
            inflight_bytes: state.bytes,
            waiters: state.waiters,
            peak_inflight: state.peak_inflight,
            peak_inflight_bytes: state.peak_bytes,
            peak_waiters: state.peak_waiters,
            durable_busy_ns: state.durable_busy_ns.saturating_add(
                state
                    .durable_busy_since
                    .map_or(0, |start| nanos(start.elapsed())),
            ),
            by_class: Default::default(),
            by_op: Default::default(),
            lanes: state.lanes,
        };
        drop(state);
        for (class, lanes) in snapshot.lanes.iter().enumerate() {
            for (op, &sample) in lanes.iter().enumerate() {
                snapshot.by_class[class].merge(sample);
                snapshot.by_op[op].merge(sample);
            }
        }
        Some(snapshot)
    }
}

struct Submit<'a> {
    queue: &'a DeviceQueue,
    class: Class,
    op: IoOp,
    bytes: usize,
    wakeups: u64,
    blocked_by_durable: bool,
    wait: Duration,
    started: Instant,
    completed: Option<usize>,
}
impl Drop for Submit<'_> {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        let service = nanos(elapsed);
        let wait = nanos(self.wait);
        if owner::trace::enabled()
            && let Some(trace) = owner::trace::current()
        {
            trace.elapsed(owner::trace::Stage::DeviceQueue, self.wait);
            trace.elapsed(owner::trace::Stage::Device, elapsed);
        }
        let mut state = self.queue.state.lock().unwrap_or_else(|e| e.into_inner());
        state.inflight -= 1;
        state.bytes -= self.bytes;
        state.backgrounds -= usize::from(self.class == Class::Background);
        state.flushes -= usize::from(self.op.flush());
        if state.flushes == 0
            && let Some(start) = state.durable_busy_since.take()
        {
            state.durable_busy_ns = state.durable_busy_ns.saturating_add(nanos(start.elapsed()));
        }
        state.lanes[self.class as usize][self.op as usize].merge(DeviceIoCounters {
            operations: 1,
            failures: u64::from(self.completed.is_none()),
            requested_bytes: self.bytes as u64,
            completed_bytes: self.completed.unwrap_or(0) as u64,
            waited: u64::from(self.wakeups != 0),
            wakeups: self.wakeups,
            reparks: self.wakeups.saturating_sub(1),
            blocked_by_durable: u64::from(self.blocked_by_durable),
            wait_ns: wait,
            max_wait_ns: wait,
            service_ns: service,
        });
        if state.waiters != 0 {
            self.queue.changed.notify_all();
        }
    }
}

fn nanos(time: Duration) -> u64 {
    time.as_nanos().min(u64::MAX as u128) as u64
}

#[cfg(target_os = "linux")]
fn backing_id(file: &File) -> Option<u64> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = file.metadata().ok()?;
    Some(if metadata.file_type().is_block_device() {
        metadata.rdev()
    } else {
        metadata.dev()
    })
}

#[cfg(target_os = "linux")]
fn domain(dev: Option<u64>) -> IoDomain {
    fn linux_backing(dev: u64) -> Option<IoDomain> {
        let major = rustix::fs::major(dev);
        let minor = rustix::fs::minor(dev);
        let mut path = std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok()?;
        if path.join("partition").is_file() {
            path.pop();
        }
        // Loop, DM/MD and filesystems without a block identity may share other backing.
        if path.starts_with("/sys/devices/virtual") {
            return None;
        }
        let dev = std::fs::read_to_string(path.join("dev")).ok()?;
        let (major, minor) = dev.trim().split_once(':')?;
        Some(IoDomain::LinuxBlock {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        })
    }
    dev.and_then(linux_backing).unwrap_or(IoDomain::Unknown)
}

/// Persistent handle with optional shared queue admission. Activation is visible to cached clones.
pub(crate) struct IoFile {
    file: File,
    queue: Arc<DeviceQueue>,
    #[cfg(target_os = "linux")]
    backing_id: Option<u64>,
}

impl IoFile {
    /// Classify only the enclosed durable I/O.
    pub(crate) fn observe_journal_phase<T>(
        &self,
        phase: JournalPhase,
        io: impl FnOnce() -> T,
    ) -> T {
        if !journal_phase_probe_enabled() {
            return io();
        }
        JournalTrace {
            phase,
            commit_stage: None,
        }
        .observe(io)
    }

    pub fn new(file: File) -> Self {
        #[cfg(target_os = "linux")]
        let backing_id = backing_id(&file);
        #[cfg(target_os = "linux")]
        let queue = DeviceQueue::for_domain(domain(backing_id));
        #[cfg(not(target_os = "linux"))]
        let queue = DeviceQueue::for_domain(IoDomain::Unknown);
        Self {
            file,
            queue,
            #[cfg(target_os = "linux")]
            backing_id,
        }
    }

    pub fn from_directory(file: File, directory: &Self) -> Result<Self> {
        #[cfg(target_os = "linux")]
        let backing_id = backing_id(&file);
        #[cfg(target_os = "linux")]
        let queue = if backing_id.is_some() && backing_id == directory.backing_id {
            directory.queue.clone()
        } else {
            let queue = DeviceQueue::for_domain(domain(backing_id));
            if let Some(&limits) = directory.queue.limits.get() {
                queue.enable(limits)?;
            }
            queue
        };
        #[cfg(not(target_os = "linux"))]
        let queue = directory.queue.clone();
        Ok(Self {
            file,
            queue,
            #[cfg(target_os = "linux")]
            backing_id,
        })
    }

    pub fn enable_queue(&self, limits: IoLimits) -> Result<()> {
        self.queue.enable(limits)
    }

    pub(crate) fn queue_stats(&self) -> Option<DeviceIoStats> {
        self.queue.stats()
    }

    #[cfg(test)]
    pub(crate) fn isolate_queue_for_test(&mut self, transfer: usize) -> Result<()> {
        let queue = Arc::new(DeviceQueue {
            domain: self.queue.domain,
            limits: OnceLock::new(),
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        queue.enable(IoLimits::new(1, transfer)?)?;
        self.queue = queue;
        Ok(())
    }

    pub fn max_transfer(&self) -> usize {
        self.queue
            .limits
            .get()
            .map_or(usize::MAX, |limits| limits.transfer)
    }

    pub fn queued(
        &self,
        op: IoOp,
        bytes: usize,
        io: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.queue.run(op, bytes, Some(&self.file), io)
    }

    #[cfg(unix)]
    pub fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let len = bytes.len().min(self.max_transfer());
        self.queued(IoOp::Read, len, || {
            self.file.read_at(&mut bytes[..len], offset)
        })
    }

    #[cfg(unix)]
    pub fn write_at(&self, bytes: &[u8], offset: u64) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let len = bytes.len().min(self.max_transfer());
        self.queued(IoOp::Write, len, || {
            self.file.write_at(&bytes[..len], offset)
        })
    }

    #[cfg(unix)]
    pub fn read_exact_at(&self, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
        while !bytes.is_empty() {
            match self.read_at(bytes, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => {
                    bytes = &mut bytes[count..];
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(io::ErrorKind::InvalidInput)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    pub fn write_all_at(&self, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
        while !bytes.is_empty() {
            match self.write_at(bytes, offset) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => {
                    bytes = &bytes[count..];
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(io::ErrorKind::InvalidInput)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn sync_all(&self) -> io::Result<()> {
        self.queued(IoOp::Flush, 0, || self.file.sync_all().map(|()| 0))
            .map(|_| ())
    }

    pub fn sync_data(&self) -> io::Result<()> {
        self.queued(IoOp::Flush, 0, || self.file.sync_data().map(|()| 0))
            .map(|_| ())
    }

    pub fn set_len(&self, len: u64) -> io::Result<()> {
        self.queued(IoOp::Write, 0, || self.file.set_len(len).map(|()| 0))
            .map(|_| ())
    }
}

impl Deref for IoFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

impl Group {
    /// Configure before serving; all handles on shared backing must agree on limits.
    fn configure_io_queue(&self, limits: IoLimits) -> Result<()> {
        for device in &self.devices {
            device.physical.file.enable_queue(limits)?;
        }
        Ok(())
    }

    fn io_limits(&self) -> Option<IoLimits> {
        self.devices
            .first()?
            .physical
            .file
            .queue
            .limits
            .get()
            .copied()
    }

    pub(super) fn configure_new_io_file(&self, file: &IoFile) -> Result<()> {
        if let Some(limits) = self.io_limits() {
            file.enable_queue(limits)?;
        }
        Ok(())
    }

    pub fn device_io_stats(&self) -> Vec<DeviceIoStats> {
        let mut out = Vec::new();
        for device in &self.devices {
            if let Some(stats) = device.physical.file.queue_stats()
                && !out
                    .iter()
                    .any(|seen: &DeviceIoStats| seen.domain == stats.domain)
            {
                out.push(stats);
            }
        }
        out
    }
}

impl Store {
    /// Identify Files checkpoint I/O for queue ordering and optional phase diagnostics.
    pub fn observe_files_checkpoint_io<T>(&self, work: impl FnOnce() -> T) -> T {
        JournalPhase::FilesCheckpoint.observe_store(work)
    }

    /// Sample only the raw Pool members. The observations are not I/O permits.
    #[cfg(feature = "journal-pipeline-experiment")]
    pub(crate) fn try_member_durable_pressure(
        &self,
    ) -> std::result::Result<(bool, bool), &'static str> {
        let group = self
            .inner
            .group
            .try_lock()
            .map_err(|_| "group_unavailable")?;
        let mut active = false;
        let mut waiting = false;
        for device in &group.devices {
            let queue = &device.physical.file.queue;
            if queue.limits.get().is_none() {
                return Err("queue_disabled");
            }
            let state = queue.state.try_lock().map_err(|_| "queue_unavailable")?;
            active |= state.flushes != 0;
            waiting |= state.waiting[FILES_FLUSH] != 0
                || Class::ALL.iter().any(|&class| {
                    let lane = class as usize * IoOp::ALL.len();
                    state.waiting[lane + IoOp::Flush as usize] != 0
                        || state.waiting[lane + IoOp::DurableWrite as usize] != 0
                });
        }
        Ok((active, waiting))
    }

    /// Opt in before serving or configuring a different group on the same backing.
    pub fn enable_device_queue(&self) -> Result<()> {
        self.enable_device_queue_with_limits(self.limits())
    }

    /// Stores on the same device may partition views while sharing the original node I/O queue.
    pub fn enable_device_queue_with_limits(&self, limits: &crate::Limits) -> Result<()> {
        let limits = IoLimits::new(limits.max_read_views, limits.max_transfer_bytes)?;
        {
            let group = self
                .inner
                .group
                .lock()
                .map_err(|_| Error::Corruption("device group lock poisoned".into()))?;
            group.configure_io_queue(limits)?;
        }
        for segments in self.inner.journal_segments.iter().filter_map(OnceLock::get) {
            segments.enable_io_queue(limits)?;
        }
        Ok(())
    }

    pub(crate) fn attach_journal_io_file(&self, file: &IoFile) -> Result<()> {
        let limits = self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .io_limits();
        if let Some(limits) = limits {
            file.enable_queue(limits)?;
        }
        Ok(())
    }

    pub fn device_io_stats(&self) -> Result<Vec<DeviceIoStats>> {
        let mut stats = self
            .inner
            .group
            .lock()
            .map_err(|_| Error::Corruption("device group lock poisoned".into()))?
            .device_io_stats();
        for segments in self.inner.journal_segments.iter().filter_map(OnceLock::get) {
            if let Some(other) = segments.device_io_stats()
                && !stats.iter().any(|seen| seen.domain == other.domain)
            {
                stats.push(other);
            }
        }
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[test]
    fn files_payload_flush_yields_to_one_queued_foreground_barrier() {
        let limits = IoLimits::new(2, 4096).unwrap();
        let block = Class::Block as usize * IoOp::ALL.len() + IoOp::DurableWrite as usize;
        let nfs = Class::Nfs as usize * IoOp::ALL.len() + IoOp::Flush as usize;
        let mut state = State {
            next: FILES_FLUSH,
            ..State::default()
        };
        state.enqueue(FILES_FLUSH, Class::Control);
        assert_eq!(state.turn(limits), Some(FILES_FLUSH));
        state.enqueue(nfs, Class::Nfs);
        state.enqueue(block, Class::Block);
        assert_eq!(state.turn(limits), Some(block));
        assert_eq!(state.recipient(block), nfs);
        state.dequeue(nfs, Class::Nfs);
        state.advance(block, nfs);
        assert_eq!(state.turn(limits), Some(FILES_FLUSH));
        state.dequeue(FILES_FLUSH, Class::Control);
        state.advance(FILES_FLUSH, FILES_FLUSH);
        assert_eq!(state.turn(limits), Some(block));
        assert!(!state.files_flush_yielded);
    }

    #[test]
    fn foreground_turns_rotate_classes_and_both_barriers_under_sustained_contention() {
        let limits = IoLimits::new(2, 4096).unwrap();
        let mut state = State::default();
        let classes = [Class::Block, Class::S3, Class::Nfs];
        for class in classes {
            let base = class as usize * IoOp::ALL.len();
            state.enqueue(base + IoOp::Flush as usize, class);
            state.enqueue(base + IoOp::DurableWrite as usize, class);
        }
        // The local round-robin cursor initially points to a younger class.
        state.next = Class::S3 as usize * IoOp::ALL.len() + IoOp::Flush as usize;
        let mut served = [[0; IoOp::ALL.len()]; 3];
        for expected in classes.into_iter().cycle().take(60) {
            let turn = state.turn(limits).unwrap();
            let lane = state.recipient(turn);
            let class = Class::ALL[lane / IoOp::ALL.len()];
            assert_eq!(class, expected);
            state.dequeue(lane, class);
            state.advance(turn, lane);
            served[class as usize][lane % IoOp::ALL.len()] += 1;
            state.enqueue(lane, class);
        }
        assert_eq!(served, [[0, 0, 10, 10]; 3]);
    }

    #[test]
    fn a_single_foreground_class_keeps_its_existing_lane_order() {
        let limits = IoLimits::new(2, 4096).unwrap();
        let base = Class::Nfs as usize * IoOp::ALL.len();
        let flush = base + IoOp::Flush as usize;
        let write = base + IoOp::DurableWrite as usize;
        let mut state = State {
            next: write,
            ..State::default()
        };
        state.enqueue(flush, Class::Nfs);
        state.enqueue(write, Class::Nfs);
        assert_eq!(state.turn(limits), Some(write));
        assert_eq!(state.recipient(write), write);
    }

    #[cfg(feature = "journal-pipeline-experiment")]
    #[test]
    fn pressure_samples_member_durable_work_without_waiting_or_counting_sidecars() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("member");
        let mut group = Group::create_image(&path, 64 << 20)?;
        let mut member = IoFile::new(File::open(&path)?);
        member.isolate_queue_for_test(crate::PAGE_BYTES)?;
        let member = Arc::new(member);
        group.devices[0].physical.file = member.clone();
        let store = Store::new(group, crate::Limits::default())?;
        let mut sidecar = IoFile::new(File::create(temp.path().join("journal"))?);
        sidecar.isolate_queue_for_test(crate::PAGE_BYTES)?;
        sidecar.queued(IoOp::Flush, 0, || {
            assert_eq!(store.try_member_durable_pressure(), Ok((false, false)));
            Ok(0)
        })?;

        {
            let _group = store.inner.group.lock().unwrap();
            assert_eq!(
                store.try_member_durable_pressure(),
                Err("group_unavailable")
            );
        }
        {
            let _state = member.queue.state.lock().unwrap();
            assert_eq!(
                store.try_member_durable_pressure(),
                Err("queue_unavailable")
            );
        }
        let timeout = Duration::from_secs(5);
        thread::scope(|scope| {
            let (entered_tx, entered) = mpsc::channel();
            let (release, release_rx) = mpsc::channel();
            let file = &member;
            let active = scope.spawn(move || {
                file.queued(IoOp::Flush, 0, || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(timeout).unwrap();
                    Ok(0)
                })
            });
            entered.recv_timeout(timeout).unwrap();
            assert_eq!(store.try_member_durable_pressure(), Ok((true, false)));
            let waiter = scope.spawn(|| member.queued(IoOp::DurableWrite, 1, || Ok(1)));
            let started = Instant::now();
            while member.queue.stats().unwrap().waiters == 0 {
                assert!(started.elapsed() < timeout);
                thread::yield_now();
            }
            assert_eq!(store.try_member_durable_pressure(), Ok((true, true)));
            release.send(()).unwrap();
            active.join().unwrap()?;
            waiter.join().unwrap()?;
            Ok::<(), Error>(())
        })?;
        assert_eq!(store.try_member_durable_pressure(), Ok((false, false)));
        Ok(())
    }

    #[test]
    fn durable_submission_leaves_room_for_foreground_reads_and_records_wait() {
        let queue = DeviceQueue {
            domain: IoDomain::Unknown,
            limits: OnceLock::new(),
            state: Mutex::default(),
            changed: Condvar::new(),
        };
        queue.enable(IoLimits::new(2, 4096).unwrap()).unwrap();
        let timeout = Duration::from_secs(5);
        thread::scope(|scope| {
            let (first_tx, first_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let queue = &queue;
            let first = scope.spawn(move || {
                owner::with_class(Class::Background, || {
                    queue.run(IoOp::DurableWrite, 4096, None, || {
                        first_tx.send(()).unwrap();
                        release_rx.recv_timeout(timeout).unwrap();
                        Ok(4096)
                    })
                })
            });
            first_rx.recv_timeout(timeout).unwrap();
            let second = scope.spawn(move || {
                owner::with_class(Class::Block, || queue.run(IoOp::Flush, 0, None, || Ok(0)))
            });
            let since = Instant::now();
            while queue.stats().unwrap().waiters == 0 {
                assert!(since.elapsed() < timeout, "flush did not queue");
                thread::yield_now();
            }
            owner::with_class(Class::Nfs, || {
                queue.run(IoOp::Read, 4096, None, || Ok(4096))
            })
            .unwrap();
            assert_eq!(queue.stats().unwrap().waiters, 1);
            release_tx.send(()).unwrap();
            first.join().unwrap().unwrap();
            second.join().unwrap().unwrap();
        });
        let stats = queue.stats().unwrap();
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.inflight_bytes, 0);
        assert_eq!(stats.waiters, 0);
        assert_eq!(stats.peak_inflight, 2);
        assert_eq!(stats.peak_inflight_bytes, 8192);
        assert_eq!(stats.peak_waiters, 1);
        assert_eq!(stats.by_class[Class::Nfs as usize].completed_bytes, 4096);
        assert_eq!(stats.by_op[IoOp::Flush as usize].waited, 1);
        assert!(stats.by_op[IoOp::Flush as usize].wait_ns > 0);
        assert_eq!(stats.lane(Class::Block, IoOp::Flush).waited, 1);
        assert_eq!(stats.lane(Class::Nfs, IoOp::Flush).operations, 0);
        assert_eq!(
            stats
                .lane(Class::Background, IoOp::DurableWrite)
                .completed_bytes,
            4096
        );
    }

    #[test]
    fn durable_queue_drains_contending_lanes_and_multiple_waiters_on_one_lane() {
        let queue = Arc::new(DeviceQueue {
            domain: IoDomain::Unknown,
            limits: OnceLock::new(),
            state: Mutex::default(),
            changed: Condvar::new(),
        });
        queue.enable(IoLimits::new(2, 4096).unwrap()).unwrap();
        let timeout = Duration::from_secs(5);
        let (release_tx, release_rx) = mpsc::channel();
        let (active_tx, active_rx) = mpsc::channel();
        let active = Arc::clone(&queue);
        let first = thread::spawn(move || {
            active.run(IoOp::Flush, 0, None, || {
                active_tx.send(()).unwrap();
                release_rx.recv_timeout(timeout).unwrap();
                Ok(0)
            })
        });
        active_rx.recv_timeout(timeout).unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        for class in [
            Class::Block,
            Class::Block,
            Class::Block,
            Class::S3,
            Class::Nfs,
        ] {
            let queue = Arc::clone(&queue);
            let done = done_tx.clone();
            thread::spawn(move || {
                owner::with_class(class, || {
                    queue.run(IoOp::DurableWrite, 4096, None, || Ok(4096))
                })
                .unwrap();
                done.send(()).unwrap();
            });
        }
        let start = Instant::now();
        while queue.stats().unwrap().waiters != 5 {
            assert!(start.elapsed() < timeout, "durable writes did not queue");
            thread::yield_now();
        }
        release_tx.send(()).unwrap();
        first.join().unwrap().unwrap();
        for _ in 0..5 {
            done_rx.recv_timeout(timeout).unwrap();
        }
        let stats = queue.stats().unwrap();
        let writes = stats.by_op[IoOp::DurableWrite as usize];
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.waiters, 0);
        assert_eq!(writes.waited, 5);
        assert_eq!(writes.blocked_by_durable, 5);
        assert_eq!(writes.wakeups - writes.reparks, 5);
    }

    #[test]
    fn sibling_files_reuse_the_directory_queue() {
        let dir = tempfile::tempdir().unwrap();
        let directory = IoFile::new(File::open(dir.path()).unwrap());
        let file = File::create(dir.path().join("segment")).unwrap();
        let file = IoFile::from_directory(file, &directory).unwrap();
        assert!(Arc::ptr_eq(&directory.queue, &file.queue));
    }
}
