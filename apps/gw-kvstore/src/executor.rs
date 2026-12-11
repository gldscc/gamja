//! Dedicated per-plane bounded blocking executors for `gamja-gw-kvstore`.
//!
//! Isolates Control-Plane blocking work (HTTP control store mutations/queries,
//! Bearer IAM authorization, and RESP Control commands) from Data-Plane blocking
//! work (RESP Data engine commands) on completely independent OS worker pools so
//! neither plane can saturate the other's execution threads or Tokio's shared
//! blocking pool.

use gateway_kit::plane::PlaneClass;
use model::Result;
use std::{fmt, sync::Arc};
use tokio::{
    runtime::{Builder, Runtime},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};

/// Failure returned when a plane blocking worker panics or the pool is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutorError {
    Closed,
    Panicked,
}

impl fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("plane blocking executor closed"),
            Self::Panicked => f.write_str("plane blocking worker panicked"),
        }
    }
}

impl std::error::Error for ExecutorError {}

struct BlockingPool {
    workers: usize,
    runtime: Option<Runtime>,
}

impl BlockingPool {
    fn new(label: &'static str, workers: usize) -> Result<Arc<Self>> {
        let runtime = Builder::new_current_thread()
            .max_blocking_threads(workers)
            .thread_name(format!("kv-{label}"))
            .build()?;
        Ok(Arc::new(Self {
            workers,
            runtime: Some(runtime),
        }))
    }

    fn spawn<T, F>(self: &Arc<Self>, f: F) -> std::result::Result<JoinHandle<T>, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let runtime = self.runtime.as_ref().ok_or(ExecutorError::Closed)?;
        // Keep the runtime alive for queued and running jobs, even if the
        // caller drops both the join handle and the plane executors.
        let pool = Arc::clone(self);
        Ok(runtime.spawn_blocking(move || {
            let result = f();
            drop(pool);
            result
        }))
    }

    async fn run<T, F>(self: &Arc<Self>, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.spawn(f)?.await.map_err(|error| {
            if error.is_panic() {
                ExecutorError::Panicked
            } else {
                ExecutorError::Closed
            }
        })
    }
}

impl Drop for BlockingPool {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// Separate bounded blocking worker pools for `Control` and `Data` planes.
pub struct PlaneExecutors {
    control: Arc<BlockingPool>,
    data: Arc<BlockingPool>,
    data_slots: Arc<Semaphore>,
}

/// Capacity for one blocking Data job, held through completion of the job.
pub(crate) struct DataWorkerReservation<'a> {
    pool: &'a Arc<BlockingPool>,
    slot: OwnedSemaphorePermit,
}

impl DataWorkerReservation<'_> {
    pub(crate) async fn run<T, F>(self, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let Self { pool, slot } = self;
        pool.run(move || {
            let _slot = slot;
            f()
        })
        .await
    }
}

impl PlaneExecutors {
    /// Partition `max_blocking_workers` across dedicated Control and Data worker pools.
    ///
    /// Guarantees at least one dedicated worker thread for each plane even when
    /// `max_blocking_workers` is minimal.
    pub fn new(max_blocking_workers: usize) -> Result<Arc<Self>> {
        let control_workers = (max_blocking_workers / 4).max(1);
        let data_workers = max_blocking_workers.saturating_sub(control_workers).max(1);
        let control = BlockingPool::new("cp", control_workers)?;
        let data = BlockingPool::new("dp", data_workers)?;
        Ok(Arc::new(Self {
            control,
            data,
            data_slots: Arc::new(Semaphore::new(data_workers)),
        }))
    }

    #[must_use]
    pub fn control_workers(&self) -> usize {
        self.control.workers
    }

    #[must_use]
    pub fn data_workers(&self) -> usize {
        self.data.workers
    }

    /// Reserve immediate Data worker capacity before starting time-sensitive work.
    pub(crate) fn try_reserve_data_worker(&self) -> Option<DataWorkerReservation<'_>> {
        let slot = Arc::clone(&self.data_slots).try_acquire_owned().ok()?;
        Some(DataWorkerReservation {
            pool: &self.data,
            slot,
        })
    }

    /// Execute a blocking closure on the dedicated worker pool for `class`.
    pub async fn run<T, F>(&self, class: PlaneClass, f: F) -> std::result::Result<T, ExecutorError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        match class {
            PlaneClass::Control => self.control.run(f).await,
            PlaneClass::Data => {
                // Queue before submission so engine work cannot occupy a reserved slot.
                let slot = Arc::clone(&self.data_slots)
                    .acquire_owned()
                    .await
                    .map_err(|_| ExecutorError::Closed)?;
                DataWorkerReservation {
                    pool: &self.data,
                    slot,
                }
                .run(f)
                .await
            }
        }
    }

    /// Execute a blocking closure on the dedicated worker pool for `class` while owning
    /// `permit` inside the worker closure until `f` actually completes.
    ///
    /// Once submitted, the worker holds `permit` until `f` finishes (or unwinds) even
    /// if the awaiting async future is dropped or cancelled, preventing premature
    /// release during graceful drain.
    pub async fn run_with_permit<P, T, F>(
        &self,
        class: PlaneClass,
        permit: P,
        f: F,
    ) -> std::result::Result<(T, P), ExecutorError>
    where
        P: Send + 'static,
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        self.run(class, move || (f(), permit)).await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::{
        sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    #[tokio::test]
    async fn saturated_plane_workers_never_block_opposite_plane() {
        let exec = PlaneExecutors::new(4).unwrap();
        assert_eq!(exec.control_workers(), 1);
        assert_eq!(exec.data_workers(), 3);

        // Occupy every Data worker with real blocking work plus an extra queued Data job.
        let dp_entered = Arc::new(Barrier::new(exec.data_workers() + 1));
        let dp_release = Arc::new(Barrier::new(exec.data_workers() + 1));
        let mut dp_handles = Vec::new();
        for _ in 0..exec.data_workers() {
            let ex = Arc::clone(&exec);
            let entered = Arc::clone(&dp_entered);
            let release = Arc::clone(&dp_release);
            dp_handles.push(tokio::spawn(async move {
                ex.run(PlaneClass::Data, move || {
                    entered.wait();
                    release.wait();
                })
                .await
                .unwrap();
            }));
        }
        // Wait until all Data workers are actively blocked inside the closure.
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&dp_entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        assert!(exec.try_reserve_data_worker().is_none());
        let dp_queued = tokio::spawn({
            let ex = Arc::clone(&exec);
            async move { ex.run(PlaneClass::Data, || 42usize).await.unwrap() }
        });

        // Control work completes immediately while every Data worker is occupied.
        let cp_val = tokio::time::timeout(
            Duration::from_secs(2),
            exec.run(PlaneClass::Control, || "cp-ok"),
        )
        .await
        .expect("Control must not queue behind saturated Data workers")
        .unwrap();
        assert_eq!(cp_val, "cp-ok");

        // Release Data workers and verify queued Data job completes.
        tokio::task::spawn_blocking({
            let release = Arc::clone(&dp_release);
            move || release.wait()
        })
        .await
        .unwrap();
        for h in dp_handles {
            h.await.unwrap();
        }
        assert_eq!(dp_queued.await.unwrap(), 42);
        let reserved = exec.try_reserve_data_worker().unwrap();
        assert_eq!(reserved.run(|| "reserved-dp").await.unwrap(), "reserved-dp");

        // Now occupy every Control worker with real blocking work plus an extra queued Control job.
        let cp_entered = Arc::new(Barrier::new(exec.control_workers() + 1));
        let cp_release = Arc::new(Barrier::new(exec.control_workers() + 1));
        let mut cp_handles = Vec::new();
        for _ in 0..exec.control_workers() {
            let ex = Arc::clone(&exec);
            let entered = Arc::clone(&cp_entered);
            let release = Arc::clone(&cp_release);
            cp_handles.push(tokio::spawn(async move {
                ex.run(PlaneClass::Control, move || {
                    entered.wait();
                    release.wait();
                })
                .await
                .unwrap();
            }));
        }
        tokio::task::spawn_blocking({
            let entered = Arc::clone(&cp_entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        let cp_queued = tokio::spawn({
            let ex = Arc::clone(&exec);
            async move { ex.run(PlaneClass::Control, || 99usize).await.unwrap() }
        });

        // Data work completes immediately while every Control worker is occupied.
        let dp_val = tokio::time::timeout(
            Duration::from_secs(2),
            exec.run(PlaneClass::Data, || "dp-ok"),
        )
        .await
        .expect("Data must not queue behind saturated Control workers")
        .unwrap();
        assert_eq!(dp_val, "dp-ok");

        tokio::task::spawn_blocking({
            let release = Arc::clone(&cp_release);
            move || release.wait()
        })
        .await
        .unwrap();
        for h in cp_handles {
            h.await.unwrap();
        }
        assert_eq!(cp_queued.await.unwrap(), 99);
    }

    #[tokio::test]
    async fn queued_work_completes_after_last_executor_owner_is_dropped() {
        let exec = PlaneExecutors::new(1).unwrap();
        let pool = &exec.control;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let running = pool
            .spawn(move || {
                started_tx.send(()).unwrap();
                release_rx.blocking_recv().unwrap();
            })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .unwrap()
            .unwrap();

        let queued = pool.spawn(|| 42).unwrap();
        drop(exec);
        drop(running);
        release_tx.send(()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), queued)
                .await
                .unwrap()
                .unwrap(),
            42
        );
    }

    #[tokio::test]
    async fn run_with_permit_retains_permit_after_future_drop_until_completion() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let exec = PlaneExecutors::new(4).unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));

        let fut_handle = tokio::spawn({
            let ex = Arc::clone(&exec);
            let flag = DropFlag(Arc::clone(&dropped));
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            async move {
                let _ = ex
                    .run_with_permit(PlaneClass::Control, flag, move || {
                        entered.wait();
                        release.wait();
                    })
                    .await;
            }
        });

        tokio::task::spawn_blocking({
            let entered = Arc::clone(&entered);
            move || entered.wait()
        })
        .await
        .unwrap();

        // Abort the awaiting async task while the blocking closure is still running.
        fut_handle.abort();
        let _ = fut_handle.await;
        assert!(
            !dropped.load(Ordering::Acquire),
            "permit must stay held while blocking closure is still running"
        );

        // Release the blocking closure and confirm the permit is dropped after completion.
        tokio::task::spawn_blocking({
            let release = Arc::clone(&release);
            move || release.wait()
        })
        .await
        .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !dropped.load(Ordering::Acquire) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "permit was not released after blocking closure completed"
            );
            tokio::task::yield_now().await;
        }
    }
}
