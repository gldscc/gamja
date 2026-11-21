//! Opt-in request timelines. Each request emits a single record at the end of its last lease.
use super::Class;
use std::{
    cell::RefCell,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Operation {
    Other,
    Put,
    Get,
    Read,
    Write,
    Flush,
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Stage {
    Admitted,
    BytesAdmitted,
    BodyReady,
    WorkerStart,
    WorkerDone,
    ReplyReady,
    ReplySent,
    SlotReleased,
    BytesReleased,
    StorageQueue,
    Storage,
    Receive,
    Send,
    SlotWait,
    SlotHeld,
    CommitQueue,
    DeviceQueue,
    Device,
    NfsStateWait,
    NfsStateHeld,
    NfsReadBody,
}

const PHASES: usize = Stage::NfsReadBody as usize + 1;
static NEXT: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
struct BlockApproval {
    ready_ns: AtomicU64,
    claimed_ns: AtomicU64,
    proof_submit_ns: AtomicU64,
    proof_flags: AtomicU8,
}

#[derive(Default)]
struct NfsWrite {
    received_ns: AtomicU64,
    replay_claim_ns: AtomicU64,
    authorized_ns: AtomicU64,
}

/// Process-local monotonic clock shared by diagnostics. Zero denotes an absent mark.
pub fn monotonic_ns() -> u64 {
    monotonic_at(Instant::now())
}

fn monotonic_at(at: Instant) -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    at.saturating_duration_since(*ORIGIN.get_or_init(|| at))
        .as_nanos()
        .min(u128::from(u64::MAX - 1)) as u64
        + 1
}

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("GAMJA_IO_REQUEST_TRACE").is_some_and(|v| v == "1"))
}

pub fn joint_cow_probe_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("GAMJA_IO_JOINT_COW_PROBE").is_some_and(|v| v == "1"))
}

/// Report only failed reads, without keys, endpoints, or raw backend messages.
pub fn read_failure(stage: &str, expected: u64, accounted: u64, error: &crate::Error) {
    use crate::Error;
    let (category, io_kind) = match error {
        Error::Unauthorized => ("unauthorized", None),
        Error::InvalidArgument(_) => ("invalid_argument", None),
        Error::NotFound => ("not_found", None),
        Error::Conflict(_) => ("conflict", None),
        Error::Corruption(_) => ("corruption", None),
        Error::ResourceExhausted(_) => ("resource_exhausted", None),
        Error::OutcomeUnknown(_) => ("outcome_unknown", None),
        Error::Io(error) => ("io", Some(error.kind())),
        Error::Backend(_) => ("backend", None),
    };
    read_failure_event(stage, expected, accounted, category, io_kind);
}

pub fn read_io_failure(stage: &str, expected: u64, accounted: u64, error: &std::io::Error) {
    read_failure_event(stage, expected, accounted, "io", Some(error.kind()));
}

fn read_failure_event(
    stage: &str,
    expected: u64,
    accounted: u64,
    category: &str,
    io_kind: Option<std::io::ErrorKind>,
) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if *ENABLED
        .get_or_init(|| std::env::var_os("GAMJA_IO_READ_FAILURE_PROBE").is_some_and(|v| v == "1"))
    {
        eprintln!(
            "io_read_failure pid={} stage={stage} expected_bytes={expected} accounted_bytes={accounted} category={category} io_kind={io_kind:?}",
            std::process::id()
        );
    }
}

pub struct Trace {
    class: Class,
    id: u64,
    operation: AtomicU8,
    xid: AtomicU32,
    status: AtomicU32,
    start: Instant,
    wall_ns: u64,
    monotonic_start_ns: u64,
    memory_denial: AtomicU64,
    marks: [AtomicU64; PHASES],
    times: [AtomicU64; PHASES],
    block_approval: BlockApproval,
    nfs_write: NfsWrite,
}

impl Trace {
    pub fn begin(class: Class, operation: Operation) -> Option<Arc<Self>> {
        enabled().then(|| {
            let start = Instant::now();
            Arc::new(Self {
                class,
                id: NEXT.fetch_add(1, Relaxed),
                operation: AtomicU8::new(operation as u8),
                xid: 0.into(),
                status: 0.into(),
                start,
                wall_ns: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
                monotonic_start_ns: if class == Class::Nfs {
                    monotonic_at(start)
                } else {
                    0
                },
                marks: Default::default(),
                times: Default::default(),
                block_approval: BlockApproval::default(),
                nfs_write: NfsWrite::default(),
                memory_denial: 0.into(),
            })
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn xid(&self) -> u32 {
        self.xid.load(Relaxed)
    }
    pub fn set_xid(&self, xid: u32) {
        self.xid.store(xid, Relaxed);
    }
    pub fn set_status(&self, status: u32) {
        self.status.store(status, Relaxed);
    }
    pub fn set_operation(&self, operation: Operation) {
        self.operation.store(operation as u8, Relaxed);
    }
    pub fn mark(&self, stage: Stage) {
        self.marks[stage as usize].store(micros(self.start).saturating_add(1), Relaxed);
    }

    pub fn mark_nfs_received(&self) {
        self.nfs_write.received_ns.store(monotonic_ns(), Relaxed);
    }

    pub fn mark_nfs_replay_claim(&self) {
        self.nfs_write
            .replay_claim_ns
            .store(monotonic_ns(), Relaxed);
    }

    pub fn mark_nfs_write_authorized(&self) {
        self.nfs_write.authorized_ns.store(monotonic_ns(), Relaxed);
    }

    pub fn mark_block_ready(&self, dispatched: bool) {
        let ready = monotonic_ns();
        self.block_approval.ready_ns.store(ready, Relaxed);
        if dispatched {
            self.block_approval.claimed_ns.store(ready, Relaxed);
        }
    }

    pub fn mark_block_claimed(&self) {
        if self.block_approval.ready_ns.load(Relaxed) != 0 {
            self.block_approval
                .claimed_ns
                .store(monotonic_ns(), Relaxed);
        }
    }

    pub fn mark_block_singleton_proof(&self, room: bool, same_cycle: bool, fits_transfer: bool) {
        // Preserve each eligibility reason independently in the diagnostic row.
        let flags = u8::from(room) | (u8::from(same_cycle) << 1) | (u8::from(fits_transfer) << 2);
        self.block_approval.proof_flags.store(flags, Relaxed);
        self.block_approval
            .proof_submit_ns
            .store(monotonic_ns(), Relaxed);
    }
    pub fn span(self: &Arc<Self>, stage: Stage) -> Span {
        Span {
            trace: self.clone(),
            stage,
            start: Instant::now(),
        }
    }
    pub fn elapsed(&self, stage: Stage, duration: std::time::Duration) {
        let nanos = duration.as_nanos().min(u64::MAX as u128) as u64;
        self.times[stage as usize].fetch_add(nanos, Relaxed);
    }

    pub fn record_memory_denial(&self, requested: usize, available: usize) {
        let requested = requested.min(u32::MAX as usize) as u64;
        let available = available.min(u32::MAX as usize) as u64;
        self.memory_denial
            .store((requested << 32) | available, Relaxed);
    }
}

impl Drop for Trace {
    fn drop(&mut self) {
        let at = |stage: Stage| self.marks[stage as usize].load(Relaxed).saturating_sub(1);
        let time = |stage: Stage| self.times[stage as usize].load(Relaxed) / 1000;
        let op = ["other", "put", "get", "read", "write", "flush"]
            [self.operation.load(Relaxed) as usize];
        let denial = self.memory_denial.load(Relaxed);
        eprintln!(
            "io_request pid={} id={} class={} op={op} xid={} status={} wall_ns={} total_us={} admitted_us={} bytes_admitted_us={} body_ready_us={} worker_start_us={} worker_done_us={} reply_ready_us={} reply_sent_us={} slot_released_us={} bytes_released_us={} storage_queue_us={} storage_us={} receive_us={} send_us={} slot_wait_us={} slot_held_us={} commit_queue_us={} device_queue_us={} device_us={} denied_memory_bytes={} available_memory_bytes={} block_ready_ns={} block_claimed_ns={} block_proof_submit_ns={} block_proof_flags={} nfs_state_wait_us={} nfs_state_held_us={} nfs_read_body_us={} mono_start_ns={} nfs_body_ready_ns={} nfs_replay_claim_ns={} nfs_write_auth_ns={}",
            std::process::id(),
            self.id,
            self.class.name(),
            self.xid(),
            self.status.load(Relaxed),
            self.wall_ns,
            micros(self.start),
            at(Stage::Admitted),
            at(Stage::BytesAdmitted),
            at(Stage::BodyReady),
            at(Stage::WorkerStart),
            at(Stage::WorkerDone),
            at(Stage::ReplyReady),
            at(Stage::ReplySent),
            at(Stage::SlotReleased),
            at(Stage::BytesReleased),
            time(Stage::StorageQueue),
            time(Stage::Storage),
            time(Stage::Receive),
            time(Stage::Send),
            time(Stage::SlotWait),
            time(Stage::SlotHeld),
            time(Stage::CommitQueue),
            time(Stage::DeviceQueue),
            time(Stage::Device),
            denial >> 32,
            denial as u32,
            self.block_approval.ready_ns.load(Relaxed),
            self.block_approval.claimed_ns.load(Relaxed),
            self.block_approval.proof_submit_ns.load(Relaxed),
            self.block_approval.proof_flags.load(Relaxed),
            time(Stage::NfsStateWait),
            time(Stage::NfsStateHeld),
            time(Stage::NfsReadBody),
            self.monotonic_start_ns,
            self.nfs_write.received_ns.load(Relaxed),
            self.nfs_write.replay_claim_ns.load(Relaxed),
            self.nfs_write.authorized_ns.load(Relaxed),
        );
    }
}

fn micros(since: Instant) -> u64 {
    (since.elapsed().as_micros()).min(u64::MAX as u128) as u64
}

pub struct Span {
    trace: Arc<Trace>,
    stage: Stage,
    start: Instant,
}
impl Drop for Span {
    fn drop(&mut self) {
        self.trace.elapsed(self.stage, self.start.elapsed());
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Trace>>> = const { RefCell::new(None) };
}
pub fn current() -> Option<Arc<Trace>> {
    CURRENT.with(|trace| trace.borrow().clone())
}
pub fn with_trace<T>(trace: Option<Arc<Trace>>, work: impl FnOnce() -> T) -> T {
    if trace.is_none() {
        return work();
    }
    struct Restore(Option<Arc<Trace>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.replace(self.0.take());
        }
    }
    let _restore = Restore(CURRENT.replace(trace));
    work()
}
