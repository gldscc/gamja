//! Tokio runtime construction, OS shutdown signal handling, and async/sync gateway runners.

use model::{Error, Result};
use std::{future::Future, time::Duration};

const IO_WORKER_THREADS_ENV: &str = "GAMJA_IO_WORKER_THREADS";
pub(crate) const DEFAULT_IO_WORKER_MIN: usize = 2;
pub(crate) const DEFAULT_IO_WORKER_MAX: usize = 16;
pub(crate) const ENV_IO_WORKER_MAX: usize = 64;

/// Compute the CPU-aware default Tokio multi-thread I/O worker count.
///
/// Defaults to `std::thread::available_parallelism().clamp(2, 16)` (falling back to `2` when
/// unavailable) and honors a valid `GAMJA_IO_WORKER_THREADS` override (`>= 1`, clamped to `1..=64`).
pub fn default_io_worker_threads() -> usize {
    resolve_io_worker_threads(std::env::var(IO_WORKER_THREADS_ENV).ok().as_deref())
}

pub(crate) fn resolve_io_worker_threads(env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = raw.parse::<usize>()
        && parsed >= 1
    {
        return parsed.clamp(1, ENV_IO_WORKER_MAX);
    }
    std::thread::available_parallelism()
        .map_or(DEFAULT_IO_WORKER_MIN, |n| n.get())
        .clamp(DEFAULT_IO_WORKER_MIN, DEFAULT_IO_WORKER_MAX)
}

/// Multi-thread Tokio runtime configuration for async stateless gateways.
#[derive(Clone, Copy, Debug)]
pub enum GatewayRuntime {
    MultiThread {
        worker_threads: usize,
        max_blocking_workers: Option<usize>,
        shutdown_timeout: Duration,
    },
}

impl GatewayRuntime {
    /// Multi-thread Tokio runtime matching `gamja-console`.
    pub const fn multi_thread(worker_threads: usize) -> Self {
        Self::MultiThread {
            worker_threads,
            max_blocking_workers: None,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

    /// Multi-thread Tokio runtime with explicit I/O worker and blocking-pool limits.
    pub const fn multi_thread_with_blocking(
        worker_threads: usize,
        max_blocking_workers: Option<usize>,
    ) -> Self {
        Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

    /// CPU-aware multi-thread Tokio runtime using [`default_io_worker_threads`].
    pub fn auto_multi_thread(max_blocking_workers: Option<usize>) -> Self {
        Self::multi_thread_with_blocking(default_io_worker_threads(), max_blocking_workers)
    }

    /// Build a multi-thread runtime from optional explicit I/O worker count and blocking pool cap.
    pub fn from_io_limits(io_worker_threads: Option<usize>, max_blocking_workers: usize) -> Self {
        match io_worker_threads {
            Some(workers) => Self::multi_thread_with_blocking(workers, Some(max_blocking_workers)),
            None => Self::auto_multi_thread(Some(max_blocking_workers)),
        }
    }

    /// Override runtime shutdown drain timeout.
    pub const fn with_shutdown_timeout(mut self, timeout: Duration) -> Self {
        let Self::MultiThread {
            shutdown_timeout, ..
        } = &mut self;
        *shutdown_timeout = timeout;
        self
    }

    /// Configured Tokio I/O worker thread count.
    pub const fn worker_threads(&self) -> usize {
        let Self::MultiThread { worker_threads, .. } = *self;
        worker_threads
    }

    /// Optional Tokio blocking worker cap.
    pub const fn max_blocking_workers(&self) -> Option<usize> {
        let Self::MultiThread {
            max_blocking_workers,
            ..
        } = *self;
        max_blocking_workers
    }

    pub(crate) fn shutdown_timeout(self) -> Duration {
        let Self::MultiThread {
            shutdown_timeout, ..
        } = self;
        shutdown_timeout
    }

    pub(crate) fn build(self) -> Result<tokio::runtime::Runtime> {
        let Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            ..
        } = self;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(worker_threads.max(1));
        if let Some(workers) = max_blocking_workers {
            builder.max_blocking_threads(workers.max(1));
        }
        builder.enable_all();
        builder.build().map_err(Error::Io)
    }
}

/// Wait asynchronously for `SIGINT` (Ctrl-C) or `SIGTERM` (on Unix).
pub async fn wait_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            res = tokio::signal::ctrl_c() => res.map_err(Error::Io),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.map_err(Error::Io)
    }
}

/// Run an async gateway lifecycle: build runtime, start node, await shutdown signal, drain node.
pub fn run_async_gateway<N, Start, StartFut, Shutdown, ShutFut>(
    runtime_spec: GatewayRuntime,
    start: Start,
    shutdown: Shutdown,
) -> Result<()>
where
    Start: FnOnce() -> StartFut,
    StartFut: Future<Output = Result<N>>,
    Shutdown: FnOnce(N) -> ShutFut,
    ShutFut: Future<Output = Result<()>>,
{
    let runtime = runtime_spec.build()?;
    let result = runtime.block_on(async move {
        let node = start().await?;
        let signal_result = wait_shutdown_signal().await;
        let drain_result = shutdown(node).await;
        signal_result.and(drain_result)
    });
    runtime.shutdown_timeout(runtime_spec.shutdown_timeout());
    result
}

/// Run an async gateway lifecycle that also monitors an unexpected listener/node exit future.
pub fn run_async_gateway_with_exit<N, Start, StartFut, WaitExit, ExitFut, Shutdown, ShutFut>(
    runtime_spec: GatewayRuntime,
    start: Start,
    wait_exit: WaitExit,
    shutdown: Shutdown,
) -> Result<()>
where
    Start: FnOnce() -> StartFut,
    StartFut: Future<Output = Result<N>>,
    WaitExit: FnOnce(&mut N) -> ExitFut,
    ExitFut: Future<Output = Result<()>>,
    Shutdown: FnOnce(N) -> ShutFut,
    ShutFut: Future<Output = Result<()>>,
{
    let runtime = runtime_spec.build()?;
    let result = runtime.block_on(async move {
        let mut node = start().await?;
        let signal_result = tokio::select! {
            biased;
            res = wait_shutdown_signal() => res,
            res = wait_exit(&mut node) => res,
        };
        let drain_result = shutdown(node).await;
        signal_result.and(drain_result)
    });
    runtime.shutdown_timeout(runtime_spec.shutdown_timeout());
    result
}

/// Run a synchronous/blocking-node gateway lifecycle (e.g. `gamja-gw-nfs`), awaiting
/// OS shutdown signals on a lightweight single-threaded runtime before draining the node.
pub fn run_sync_gateway<N, Start, Shutdown>(start: Start, shutdown: Shutdown) -> Result<()>
where
    Start: FnOnce() -> Result<N>,
    Shutdown: FnOnce(N) -> Result<()>,
{
    let node = start()?;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = shutdown(node);
            return Err(err.into());
        }
    };
    let signal_result = runtime.block_on(wait_shutdown_signal());
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = shutdown(node);
    signal_result.and(shutdown_result)
}
