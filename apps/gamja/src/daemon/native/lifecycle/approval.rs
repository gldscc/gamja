//! Dedicated OS dispatch and checkpoint workers for shared-approval Pools.
use model::{Error, Result, io};
use pool::approval::{Owner, Runtime};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use volume::budget::MemoryLease;

const DISPATCH_WAIT: Duration = Duration::from_millis(50);
const CHECKPOINT_WAIT: Duration = Duration::from_millis(250);
const WORKER_STATE_BYTES: usize = 4096;
const MAX_STOPPING_CONTENTION_RETRIES: usize = 200;

pub(crate) struct ApprovalWorkers {
    workers: Vec<RuntimeWorkers>,
    failed: Arc<AtomicBool>,
}

struct RuntimeWorkers {
    runtime: Arc<Runtime>,
    stop_checkpoint: Arc<AtomicBool>,
    dispatch: Vec<JoinHandle<()>>,
    checkpoint: Option<JoinHandle<()>>,
    _memory: MemoryLease,
}

struct PanicGuard<'a> {
    failed: &'a AtomicBool,
    runtime: &'a Runtime,
    armed: bool,
}

impl<'a> PanicGuard<'a> {
    fn new(failed: &'a AtomicBool, runtime: &'a Runtime) -> Self {
        Self {
            failed,
            runtime,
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
            self.runtime.notify_checkpoint();
        }
    }
}

impl ApprovalWorkers {
    /// Start dedicated OS dispatch (`1..=2`) and checkpoint (`1`) threads for every
    /// `Owner::Shared` in `owners`. Never uses Tokio `spawn_blocking`.
    pub(crate) fn start(owners: &[(&Owner, usize)]) -> Result<Self> {
        let failed = Arc::new(AtomicBool::new(false));
        let mut set = Self {
            workers: Vec::new(),
            failed: failed.clone(),
        };
        for (index, (owner, requested_dispatch)) in owners.iter().enumerate() {
            let Some(runtime) = owner.runtime() else {
                continue;
            };
            let dispatch_count = (*requested_dispatch).clamp(1, 2);
            let memory = runtime
                .pool()
                .raw_store()
                .reserve_memory(WORKER_STATE_BYTES * (dispatch_count + 1))?;
            let stop_checkpoint = Arc::new(AtomicBool::new(false));
            let mut entry = RuntimeWorkers {
                runtime: runtime.clone(),
                stop_checkpoint: stop_checkpoint.clone(),
                dispatch: Vec::with_capacity(dispatch_count),
                checkpoint: None,
                _memory: memory,
            };
            for slot in 0..dispatch_count {
                let worker_runtime = runtime.clone();
                let worker_failed = failed.clone();
                let handle = match thread::Builder::new()
                    .name(format!("gamja-apv-d-{index}-{slot}"))
                    .spawn(move || dispatch_loop(worker_runtime, worker_failed))
                {
                    Ok(handle) => handle,
                    Err(error) => {
                        set.workers.push(entry);
                        return Err(error.into());
                    }
                };
                entry.dispatch.push(handle);
            }
            let worker_runtime = runtime.clone();
            let worker_failed = failed.clone();
            let handle = match thread::Builder::new()
                .name(format!("gamja-apv-c-{index}"))
                .spawn(move || checkpoint_loop(worker_runtime, stop_checkpoint, worker_failed))
            {
                Ok(handle) => handle,
                Err(error) => {
                    set.workers.push(entry);
                    return Err(error.into());
                }
            };
            entry.checkpoint = Some(handle);
            set.workers.push(entry);
        }
        Ok(set)
    }

    pub(crate) fn is_active(&self) -> bool {
        !self.workers.is_empty()
    }

    pub(crate) fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    /// Close admission, join all dispatch threads, then signal and join checkpoint threads.
    /// Drops all `Arc<Runtime>` and `MemoryLease` references held by workers before returning.
    pub(crate) fn shutdown(&mut self) -> Result<()> {
        let workers = std::mem::take(&mut self.workers);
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
            worker.stop_checkpoint.store(true, Ordering::Release);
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
        if !self.workers.is_empty() {
            let _ = self.shutdown();
        }
    }
}

fn dispatch_loop(runtime: Arc<Runtime>, failed: Arc<AtomicBool>) {
    let mut guard = PanicGuard::new(&failed, &runtime);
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
                    runtime.notify_checkpoint();
                    break;
                }
            },
            Err(_) => {
                failed.store(true, Ordering::Release);
                runtime.notify_checkpoint();
                break;
            }
        }
    }
    guard.disarm();
}

fn checkpoint_loop(
    runtime: Arc<Runtime>,
    stop_checkpoint: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
) {
    let mut guard = PanicGuard::new(&failed, &runtime);
    let batch = runtime.checkpoint_batch_limit();
    let mut stopping_retries = 0usize;
    loop {
        let stopping = stop_checkpoint.load(Ordering::Acquire);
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
                    continue;
                }
                Err(Error::ResourceExhausted(message))
                    if is_retryable_checkpoint(&message) && runtime.require_healthy().is_ok() =>
                {
                    if stopping {
                        stopping_retries += 1;
                        if stopping_retries > MAX_STOPPING_CONTENTION_RETRIES {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    } else {
                        thread::sleep(Duration::from_millis(2));
                    }
                    continue;
                }
                Err(Error::ResourceExhausted(_))
                    if !stopping && runtime.require_healthy().is_ok() =>
                {
                    thread::sleep(Duration::from_millis(5));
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
        if stopping {
            break;
        }
        if runtime.require_healthy().is_err() {
            failed.store(true, Ordering::Release);
            break;
        }
        runtime.wait_checkpoint(CHECKPOINT_WAIT);
    }
    guard.disarm();
}

fn is_retryable_checkpoint(message: &str) -> bool {
    matches!(
        message,
        "approval checkpoint is busy"
            | "approval checkpoint cut changed"
            | "raw writer is busy"
            | "raw writer wait timed out"
            | "raw writer waiter limit reached"
            | "writer admission ticket exhausted"
    )
}

fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{DatasetId, ObjectCondition};

    #[test]
    fn approval_workers_dispatch_checkpoint_and_release_runtime_for_drain() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("shared.img");
        drop(pool::Pool::create_image(
            &image,
            128 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(Owner::open_for_serving(
            std::slice::from_ref(&image),
            volume::Limits::default(),
            true,
        )?);
        assert!(owner.is_shared());
        let mut workers = ApprovalWorkers::start(&[(&owner, 8)])?;
        assert!(workers.is_active());
        assert!(!workers.has_failed());
        assert_eq!(workers.workers[0].dispatch.len(), 2);

        let objects = owner.user_objects();
        let saved = objects.put_object_bytes(
            DatasetId(7),
            "hello",
            b"world",
            ObjectCondition::Missing,
            &[],
        )?;
        drop(objects);

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while owner.runtime().unwrap().pending_status()?.total > 0 {
            assert!(std::time::Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        workers.shutdown()?;
        assert!(!workers.is_active());
        let drained = Owner::drain_arc_for_maintenance(owner, Duration::from_secs(5))?;
        assert!(drained.generation() > 0);
        drop(drained);
        let offline =
            pool::OfflinePool::open(std::slice::from_ref(&image), volume::Limits::default())?;
        assert_eq!(
            offline
                .user_objects()
                .head_object(DatasetId(7), "hello")?
                .version,
            saved.version
        );
        Ok(())
    }
}
