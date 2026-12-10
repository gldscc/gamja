use super::capture;
use model::{Error, ExponentialBackoff, Result, io};
use parking_lot::{Condvar, Mutex};
use pool::{
    StoreTelemetryView,
    approval::{Owner, Runtime},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use volume::budget::MemoryLease;
use volume::fault::{RetryClass, retry_class};
use volume::journal::approval::ApprovalJournal;

const DISPATCH_WAIT: Duration = Duration::from_millis(50);
const CHECKPOINT_WAIT: Duration = Duration::from_millis(250);
const CHECKPOINT_STOPPING_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(1, 2);
const CHECKPOINT_CONTENTION_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(2, 20);
const CHECKPOINT_RESOURCE_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(5, 50);
const WORKER_STATE_BYTES: usize = 4096;
const MAX_STOPPING_CONTENTION_RETRIES: usize = 200;

#[derive(Default)]
struct CheckpointSignalState {
    stopped: bool,
    failed: bool,
}

#[derive(Default)]
struct CheckpointSignal {
    state: Mutex<CheckpointSignalState>,
    wakeup: Condvar,
}

impl CheckpointSignal {
    fn new() -> Self {
        Self::default()
    }

    fn is_stopped(&self) -> bool {
        self.state.lock().stopped
    }

    fn signal_stop(&self) {
        let mut state = self.state.lock();
        state.stopped = true;
        self.wakeup.notify_all();
    }

    fn signal_failed(&self) {
        let mut state = self.state.lock();
        state.failed = true;
        self.wakeup.notify_all();
    }

    fn wait_backoff(&self, duration: Duration, already_stopping: bool) {
        let deadline = Instant::now() + duration;
        let mut state = self.state.lock();
        loop {
            if state.failed || (!already_stopping && state.stopped) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            let wait = self.wakeup.wait_for(&mut state, remaining);
            if wait.timed_out() {
                return;
            }
        }
    }
}

pub struct ApprovalWorkers {
    workers: Mutex<Vec<RuntimeWorkers>>,
    failed: Arc<AtomicBool>,
}

struct RuntimeWorkers {
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    dispatch: Vec<JoinHandle<()>>,
    checkpoint: Option<JoinHandle<()>>,
    _memory: MemoryLease,
}

struct PanicGuard<'a> {
    failed: &'a AtomicBool,
    runtime: &'a Runtime,
    checkpoint_signal: &'a CheckpointSignal,
    armed: bool,
}

impl<'a> PanicGuard<'a> {
    fn new(
        failed: &'a AtomicBool,
        runtime: &'a Runtime,
        checkpoint_signal: &'a CheckpointSignal,
    ) -> Self {
        Self {
            failed,
            runtime,
            checkpoint_signal,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.failed.store(true, Ordering::Release);
            self.checkpoint_signal.signal_failed();
            self.runtime.notify_checkpoint();
        }
    }
}

impl ApprovalWorkers {
    pub fn start(owners: &[(&Owner, usize)]) -> Result<Self> {
        let failed = Arc::new(AtomicBool::new(false));
        let set = Self {
            workers: Mutex::new(Vec::new()),
            failed,
        };
        for &(owner, requested_dispatch) in owners {
            set.attach_owner(owner, requested_dispatch)?;
        }
        Ok(set)
    }

    pub fn attach_owner(&self, owner: &Owner, requested_dispatch: usize) -> Result<()> {
        let index = self.workers.lock().len();
        let runtime = owner.runtime();
        let dispatch_count = requested_dispatch.clamp(1, 2);
        let memory = runtime.reserve_memory(WORKER_STATE_BYTES * (dispatch_count + 1))?;
        let checkpoint_signal = Arc::new(CheckpointSignal::new());
        let mut entry = RuntimeWorkers {
            runtime: runtime.clone(),
            checkpoint_signal: checkpoint_signal.clone(),
            dispatch: Vec::with_capacity(dispatch_count),
            checkpoint: None,
            _memory: memory,
        };
        for slot in 0..dispatch_count {
            let worker_runtime = runtime.clone();
            let worker_signal = checkpoint_signal.clone();
            let worker_failed = self.failed.clone();
            let handle = match thread::Builder::new()
                .name(format!("gamja-apv-d-{index}-{slot}"))
                .spawn(move || dispatch_loop(worker_runtime, worker_signal, worker_failed))
            {
                Ok(handle) => handle,
                Err(error) => {
                    self.workers.lock().push(entry);
                    return Err(error.into());
                }
            };
            entry.dispatch.push(handle);
        }
        let worker_runtime = runtime.clone();
        let worker_failed = self.failed.clone();
        let handle = match thread::Builder::new()
            .name(format!("gamja-apv-c-{index}"))
            .spawn(move || checkpoint_loop(worker_runtime, checkpoint_signal, worker_failed))
        {
            Ok(handle) => handle,
            Err(error) => {
                self.workers.lock().push(entry);
                return Err(error.into());
            }
        };
        entry.checkpoint = Some(handle);
        self.workers.lock().push(entry);
        Ok(())
    }

    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub fn shutdown(&mut self) -> Result<()> {
        let workers = std::mem::take(&mut *self.workers.lock());
        if workers.is_empty() {
            return if self.has_failed() {
                Err(Error::OutcomeUnknown(
                    "shared approval worker stopped; reopen the Store".into(),
                ))
            } else {
                Ok(())
            };
        }
        let mut failure = None;
        for worker in &workers {
            capture(&mut failure, worker.runtime.close_admission());
        }
        for mut worker in workers {
            for handle in worker.dispatch.drain(..) {
                if handle.join().is_err() {
                    self.failed.store(true, Ordering::Release);
                    capture(
                        &mut failure,
                        Err(Error::ResourceExhausted(
                            "shared approval dispatch worker panicked".into(),
                        )),
                    );
                }
            }
            worker.checkpoint_signal.signal_stop();
            worker.runtime.notify_checkpoint();
            if let Some(handle) = worker.checkpoint.take()
                && handle.join().is_err()
            {
                self.failed.store(true, Ordering::Release);
                capture(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        "shared approval checkpoint worker panicked".into(),
                    )),
                );
            }
        }
        if self.has_failed() {
            capture(
                &mut failure,
                Err(Error::OutcomeUnknown(
                    "shared approval worker stopped; reopen the Store".into(),
                )),
            );
        }
        failure.map_or(Ok(()), Err)
    }
}

impl Drop for ApprovalWorkers {
    fn drop(&mut self) {
        if !self.workers.get_mut().is_empty() {
            let _ = self.shutdown();
        }
    }
}

fn dispatch_loop(
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    failed: Arc<AtomicBool>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime, &checkpoint_signal);
    loop {
        match runtime.dispatch_batch(DISPATCH_WAIT) {
            Ok(count) if count > 0 => continue,
            Ok(_) => match runtime.is_closed_and_idle() {
                Ok(true) => break,
                Ok(false) => {
                    if runtime
                        .pending_status()
                        .is_ok_and(|status| status.max_occupied() >= status.max_lane / 2)
                    {
                        runtime.notify_checkpoint();
                    }
                }
                Err(_) => {
                    failed.store(true, Ordering::Release);
                    checkpoint_signal.signal_failed();
                    runtime.notify_checkpoint();
                    break;
                }
            },
            Err(_) => {
                failed.store(true, Ordering::Release);
                checkpoint_signal.signal_failed();
                runtime.notify_checkpoint();
                break;
            }
        }
    }
    guard.disarm();
}

/// Whether a failed checkpoint is retried after the resource backoff.
///
/// Only transient storage backpressure is retried. This site's policy, on top
/// of the Store's retry authority: an indeterminate or device failure means the
/// journal may have fenced itself, so the worker fails closed instead of
/// retrying, and permanent exhaustions (an approval that never fits one
/// checkpoint, or a permanent filesystem resource/counter exhaustion) would
/// otherwise spin forever.
fn is_checkpoint_backpressure(error: &Error) -> bool {
    retry_class(error) == RetryClass::Backpressure
        && !matches!(
            error,
            Error::ResourceExhausted(m)
                if m.as_ref() == filesystem::model::Error::RESOURCE_MESSAGE
        )
}

fn checkpoint_loop(
    runtime: Arc<Runtime>,
    checkpoint_signal: Arc<CheckpointSignal>,
    failed: Arc<AtomicBool>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime, &checkpoint_signal);
    let batch = runtime.checkpoint_batch_limit();
    let mut stopping_retries = 0usize;
    let mut stopping_backoff = CHECKPOINT_STOPPING_BACKOFF;
    let mut contention_backoff = CHECKPOINT_CONTENTION_BACKOFF;
    let mut resource_backoff = CHECKPOINT_RESOURCE_BACKOFF;
    loop {
        let stopping = checkpoint_signal.is_stopped();
        let pending = match runtime.pending_status() {
            Ok(status) => status.total,
            Err(_) => {
                failed.store(true, Ordering::Release);
                break;
            }
        };
        if pending > 0 {
            match io::with_class(io::Class::Background, || runtime.checkpoint(batch)) {
                Ok(0) => {
                    if stopping {
                        break;
                    }
                }
                Ok(_) => {
                    stopping_retries = 0;
                    stopping_backoff.reset();
                    contention_backoff.reset();
                    resource_backoff.reset();
                    continue;
                }
                Err(error)
                    if ApprovalJournal::is_checkpoint_contention(&error)
                        && runtime.require_healthy().is_ok() =>
                {
                    if stopping {
                        stopping_retries += 1;
                        if stopping_retries > MAX_STOPPING_CONTENTION_RETRIES {
                            break;
                        }
                        checkpoint_signal.wait_backoff(stopping_backoff.next_delay(), true);
                    } else {
                        checkpoint_signal.wait_backoff(contention_backoff.next_delay(), false);
                    }
                    continue;
                }
                Err(error)
                    if is_checkpoint_backpressure(&error)
                        && !stopping
                        && runtime.require_healthy().is_ok() =>
                {
                    checkpoint_signal.wait_backoff(resource_backoff.next_delay(), false);
                    continue;
                }
                Err(_) => {
                    if !(stopping && runtime.require_healthy().is_ok()) {
                        failed.store(true, Ordering::Release);
                    }
                    break;
                }
            }
        }
        stopping_backoff.reset();
        contention_backoff.reset();
        resource_backoff.reset();
        if stopping {
            break;
        }
        if runtime.require_healthy().is_err() {
            failed.store(true, Ordering::Release);
            break;
        }
        retry_deferred_publications(&runtime);
        runtime.wait_checkpoint(CHECKPOINT_WAIT);
    }
    guard.disarm();
}

/// Drive the owner's bounded live outbox retry so deferred publication notifications and
/// acknowledgements clear without an owner restart; failures back off inside the Pool.
fn retry_deferred_publications(runtime: &Runtime) {
    let pool = runtime.pool();
    let Some(attempt) = io::with_class(io::Class::Background, || {
        pool.retry_deferred_publications(Instant::now())
    }) else {
        return;
    };
    let progress = pool.publication_retry_progress();
    let applied = model::log::Field::usize("applied", attempt.applied);
    let total = model::log::Field::u64("total_applied", progress.applied);
    let failures = model::log::Field::u64("failures", progress.failures);
    let pending = model::log::Field::bool("pending", attempt.pending);
    match &attempt.error {
        Some(error) => model::log::warn(
            "gamja-agent",
            "deferred publication retry failed",
            &[
                applied,
                total,
                failures,
                pending,
                model::log::Field::display("error", error),
            ],
        ),
        None if attempt.applied > 0 => model::log::info(
            "gamja-agent",
            "deferred publications reconciled",
            &[applied, total, failures, pending],
        ),
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn checkpoint_retries_only_backpressure() {
        assert!(is_checkpoint_backpressure(&Error::ResourceExhausted(
            "memory budget".into()
        )));
        assert!(is_checkpoint_backpressure(
            &Error::segment_reserve_exhausted()
        ));
        for error in [
            Error::ResourceExhausted(ApprovalJournal::CHECKPOINT_UNFIT.into()),
            Error::from(filesystem::model::Error::Resource),
            Error::OutcomeUnknown("journal fenced".into()),
            Error::Io(std::io::Error::other("disk")),
            Error::Conflict("conflict".into()),
            Error::Corruption("corrupt".into()),
        ] {
            assert!(!is_checkpoint_backpressure(&error), "{error}");
        }
    }

    #[test]
    fn checkpoint_signal_wait_backoff_wakes_immediately_on_stop() {
        let signal = Arc::new(CheckpointSignal::new());
        let entered = Arc::new(Barrier::new(2));
        let start = Instant::now();
        let waiter = {
            let signal = signal.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                entered.wait();
                signal.wait_backoff(Duration::from_secs(2), false);
            })
        };
        entered.wait();
        signal.signal_stop();
        waiter.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
    }

    #[test]
    fn checkpoint_signal_wait_backoff_wakes_immediately_on_failure() {
        let signal = Arc::new(CheckpointSignal::new());
        let entered = Arc::new(Barrier::new(2));
        let start = Instant::now();
        let waiter = {
            let signal = signal.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                entered.wait();
                signal.wait_backoff(Duration::from_secs(2), true);
            })
        };
        entered.wait();
        signal.signal_failed();
        waiter.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
    }
}
