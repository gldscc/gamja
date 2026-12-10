//! Thread-local journal phase tracing and request-level device latency accounting.

use super::scheduler::IoOp;
use model::io as owner;
use std::{cell::Cell, sync::OnceLock, time::Duration};

#[derive(Clone, Copy)]
pub(crate) enum JournalPhase {
    Payload,
    Proof,
    FilesCheckpoint,
    NfsRead,
    Durable,
}

impl JournalPhase {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Payload => "payload",
            Self::Proof => "proof",
            Self::FilesCheckpoint => "files_checkpoint",
            Self::NfsRead => "nfs_read",
            Self::Durable => "durable",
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
pub(super) struct JournalTrace {
    pub(super) phase: JournalPhase,
    pub(super) commit_stage: Option<crate::telemetry::Stage>,
}

impl JournalTrace {
    pub(super) fn observe<T>(self, io: impl FnOnce() -> T) -> T {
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

pub(super) fn current_journal_trace() -> Option<JournalTrace> {
    JOURNAL_TRACE.get()
}

pub(crate) fn journal_phase_probe_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os(model::env::IO_JOURNAL_PHASE_PROBE).is_some_and(|v| v == "1")
    })
}

pub(super) fn journal_phase_slow_ns() -> u64 {
    static MINIMUM: OnceLock<u64> = OnceLock::new();
    *MINIMUM.get_or_init(|| {
        std::env::var(model::env::IO_JOURNAL_SLOW_US)
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0)
            .saturating_mul(1000)
    })
}

pub(in crate::device) fn observe_commit_stage<T>(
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

pub(super) fn journal_guest_clock_ns() -> u64 {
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

#[cfg(target_os = "linux")]
pub(super) fn journal_thread_cpu_ns() -> u64 {
    use rustix::time::{ClockId, clock_gettime};

    let now = clock_gettime(ClockId::ThreadCPUTime);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

pub(super) fn record_request_device(
    trace: &owner::trace::Trace,
    op: IoOp,
    wait: Duration,
    service: Duration,
) {
    use owner::trace::Stage;
    trace.elapsed(Stage::DeviceQueue, wait);
    trace.elapsed(Stage::Device, service);
    if op.flush() {
        trace.elapsed(Stage::DurableDeviceQueue, wait);
        trace.elapsed(Stage::DurableDevice, service);
    }
}
