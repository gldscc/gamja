//! Portable `io_uring` batch wait, reap, cancellation, and non-unwinding fail-stop state machine.
//!
//! Guarantees that no error or panic path can return or unwind to drop caller-borrowed
//! `DirectOp` buffers or file descriptors while accepted SQEs remain unreaped.
#![forbid(unsafe_code)]

use super::{MAX_BATCH_OPS, ops::BatchResults};
use std::io;

/// Single completion queue entry reaped from the ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReapedCqe {
    pub(super) user_data: u64,
    pub(super) result: i32,
}

/// Abstract ring interface for the batch wait/reap/cancel state machine.
///
/// Monomorphized at compile time in production (`linux.rs`) for zero overhead,
/// and mocked deterministically in unit tests on both macOS and Linux.
pub(super) trait RingWaitDriver {
    /// Submit any pending SQEs and wait until at least `want` completions are ready.
    fn submit_and_wait(&mut self, want: usize) -> io::Result<usize>;

    /// Drain all currently available CQEs into `on_cqe`.
    fn drain_cqes(&mut self, on_cqe: impl FnMut(ReapedCqe));

    /// Attempt to synchronously cancel all in-flight requests on the ring.
    fn cancel_inflight(&mut self) -> io::Result<()>;
}

/// Reason why the non-unwinding fail-stop handler was invoked while SQEs remained unreaped.
#[derive(Debug)]
pub(super) enum FailStopReason<'a> {
    /// `submit_and_wait` failed with a permanent error and draining/cancellation could
    /// not reap all in-flight SQEs.
    PermanentWaitError(&'a io::Error),
    /// The wait loop exited via unwind (e.g. an unexpected panic) while SQEs were still
    /// in flight.
    UnexpectedUnwind,
}

/// Non-unwinding fail-stop policy invoked if caller-borrowed buffers would otherwise be
/// released while accepted SQEs may still be referenced by the kernel.
pub(super) trait FailStopPolicy {
    /// Called when `unreaped` SQEs (out of `count`) remain in flight and cannot be safely
    /// drained. Production implementations MUST terminate the process without unwinding
    /// (e.g., `std::process::abort()` after logging to stderr).
    fn fail_stop(&self, count: usize, unreaped: usize, reason: FailStopReason<'_>);
}

/// Production fail-stop policy: logs a diagnostic to stderr and aborts the process
/// without unwinding so borrowed buffers and file descriptors are never dropped while
/// the kernel may still DMA/read/write them.
#[cfg(target_os = "linux")]
pub(super) struct AbortFailStop;

#[cfg(target_os = "linux")]
impl FailStopPolicy for AbortFailStop {
    fn fail_stop(&self, count: usize, unreaped: usize, reason: FailStopReason<'_>) {
        use std::io::Write;
        let _ = match reason {
            FailStopReason::PermanentWaitError(error) => writeln!(
                std::io::stderr(),
                "fatal: io_uring_enter failed with {unreaped}/{count} direct SQEs still in-flight ({error}); aborting to prevent buffer use-after-free"
            ),
            FailStopReason::UnexpectedUnwind => writeln!(
                std::io::stderr(),
                "fatal: unexpected unwind with {unreaped}/{count} direct SQEs still in-flight; aborting to prevent buffer use-after-free"
            ),
        };
        std::process::abort();
    }
}

/// Returns `true` for transient `io_uring_enter` errors that must be retried after
/// draining any ready CQEs (`EINTR`, `EAGAIN`/`EWOULDBLOCK`, `EBUSY`).
pub(super) fn is_transient_wait_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    ) {
        return true;
    }
    matches!(
        error.raw_os_error(),
        Some(code)
            if code == rustix::io::Errno::INTR.raw_os_error()
                || code == rustix::io::Errno::AGAIN.raw_os_error()
                || code == rustix::io::Errno::BUSY.raw_os_error()
    )
}

/// RAII guard active while `remaining > 0` SQEs are in flight.
///
/// If dropped while armed (for example due to an unexpected panic inside the wait loop),
/// invokes `FailStopPolicy::fail_stop` before unwinding can reach the caller's stack frame
/// and drop borrowed `DirectOp` buffers or file descriptors.
struct InFlightGuard<'a, P: FailStopPolicy> {
    count: usize,
    remaining: usize,
    armed: bool,
    fail_stop: &'a P,
}

impl<'a, P: FailStopPolicy> InFlightGuard<'a, P> {
    fn new(count: usize, fail_stop: &'a P) -> Self {
        Self {
            count,
            remaining: count,
            armed: count > 0,
            fail_stop,
        }
    }

    fn set_remaining(&mut self, remaining: usize) {
        self.remaining = remaining;
        if remaining == 0 {
            self.armed = false;
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<P: FailStopPolicy> Drop for InFlightGuard<'_, P> {
    fn drop(&mut self) {
        if self.armed && self.remaining > 0 {
            self.armed = false;
            self.fail_stop
                .fail_stop(self.count, self.remaining, FailStopReason::UnexpectedUnwind);
        }
    }
}

struct ReapState {
    count: usize,
    codes: [i32; MAX_BATCH_OPS],
    reaped_mask: u64,
    reaped: usize,
}

impl ReapState {
    fn new(count: usize) -> Self {
        Self {
            count,
            codes: [0i32; MAX_BATCH_OPS],
            reaped_mask: 0,
            reaped: 0,
        }
    }

    fn remaining(&self) -> usize {
        self.count - self.reaped
    }

    fn drain<D: RingWaitDriver, P: FailStopPolicy>(
        &mut self,
        driver: &mut D,
        guard: &mut InFlightGuard<'_, P>,
    ) {
        driver.drain_cqes(|cqe| {
            if let Ok(idx) = usize::try_from(cqe.user_data)
                && idx < self.count
            {
                let bit = 1u64 << idx;
                if self.reaped_mask & bit == 0 {
                    self.reaped_mask |= bit;
                    self.codes[idx] = cqe.result;
                    self.reaped += 1;
                    guard.set_remaining(self.count - self.reaped);
                }
            }
        });
    }

    fn into_results(self) -> BatchResults {
        BatchResults::new(self.codes, self.count)
    }
}

/// Wait for and reap all `count` submitted SQEs (`user_data` in `0..count`).
///
/// - Retries on transient errors (`EINTR`, `EBUSY`, `EAGAIN`/`EWOULDBLOCK`) after draining CQEs.
/// - On permanent errors, drains any ready CQEs and attempts synchronous cancellation + drain.
/// - If any SQEs still remain unreaped, invokes `fail_stop` (which aborts without unwinding
///   in production) rather than returning or panicking while borrowed buffers are in flight.
/// - Guards against unexpected panics inside the wait loop via `InFlightGuard`.
pub(super) fn wait_and_reap<D: RingWaitDriver, P: FailStopPolicy>(
    driver: &mut D,
    count: usize,
    fail_stop: &P,
) -> io::Result<BatchResults> {
    debug_assert!(count <= MAX_BATCH_OPS);
    if count == 0 {
        return Ok(BatchResults::new([0; MAX_BATCH_OPS], 0));
    }

    let mut state = ReapState::new(count);
    let mut guard = InFlightGuard::new(count, fail_stop);

    while state.remaining() > 0 {
        match driver.submit_and_wait(state.remaining()) {
            Ok(_) => {
                state.drain(driver, &mut guard);
            }
            Err(error) if is_transient_wait_error(&error) => {
                // Drain ready CQEs before retrying (required for EBUSY / CQ overflow).
                state.drain(driver, &mut guard);
            }
            Err(error) => {
                // First drain any already-completed CQEs; all SQEs may already be done.
                state.drain(driver, &mut guard);
                if state.remaining() == 0 {
                    break;
                }

                // Attempt synchronous cancellation of remaining in-flight SQEs, then drain.
                let _ = driver.cancel_inflight();
                state.drain(driver, &mut guard);
                if state.remaining() == 0 {
                    break;
                }

                // Unreaped SQEs may still reference caller-borrowed buffers or FDs.
                // Never unwind or return while in-flight requests remain: invoke fail-stop.
                let unreaped = state.remaining();
                guard.disarm();
                fail_stop.fail_stop(count, unreaped, FailStopReason::PermanentWaitError(&error));
                return Err(error);
            }
        }
    }

    guard.disarm();
    Ok(state.into_results())
}
