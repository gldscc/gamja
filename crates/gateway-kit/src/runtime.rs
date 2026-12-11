//! Tokio runtime construction, OS shutdown signal handling, and async/sync gateway runners.

use crate::config::GatewayConfig;
use model::{Error, JitterSchedule, Result, env};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

pub(crate) const DEFAULT_IO_WORKER_MIN: usize = 2;
pub(crate) const DEFAULT_IO_WORKER_MAX: usize = 16;
pub(crate) const ENV_IO_WORKER_MAX: usize = 64;

/// Compute the CPU-aware default Tokio multi-thread I/O worker count.
///
/// Defaults to `std::thread::available_parallelism().clamp(2, 16)` (falling back to `2` when
/// unavailable) and honors a valid `GAMJA_IO_WORKER_THREADS` override (`>= 1`, clamped to `1..=64`).
pub fn default_io_worker_threads() -> usize {
    resolve_io_worker_threads(std::env::var(env::IO_WORKER_THREADS).ok().as_deref())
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
        thread_keep_alive: Option<Duration>,
        shutdown_timeout: Duration,
    },
}

impl GatewayRuntime {
    /// Multi-thread Tokio runtime matching `gamja-console`.
    pub const fn multi_thread(worker_threads: usize) -> Self {
        Self::MultiThread {
            worker_threads,
            max_blocking_workers: None,
            thread_keep_alive: None,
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
            thread_keep_alive: None,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

    /// Configure the idle keep-alive duration for blocking pool threads.
    pub const fn with_thread_keep_alive(self, keep_alive: Duration) -> Self {
        let Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            shutdown_timeout,
            ..
        } = self;
        Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            thread_keep_alive: Some(keep_alive),
            shutdown_timeout,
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

    /// Optional idle keep-alive duration for Tokio blocking pool threads.
    pub const fn thread_keep_alive(&self) -> Option<Duration> {
        let Self::MultiThread {
            thread_keep_alive, ..
        } = *self;
        thread_keep_alive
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
            thread_keep_alive,
            ..
        } = self;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(worker_threads.max(1));
        if let Some(workers) = max_blocking_workers {
            builder.max_blocking_threads(workers.max(1));
        }
        if let Some(keep_alive) = thread_keep_alive {
            builder.thread_keep_alive(keep_alive);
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
pub fn run_async<N, Start, StartFut, WaitExit, ExitFut, Shutdown, ShutFut>(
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
        let signal = wait_shutdown_signal();
        tokio::pin!(signal);
        let mut node = tokio::select! {
            biased;
            res = &mut signal => return res,
            res = start() => res?,
        };
        let signal_result = tokio::select! {
            biased;
            res = &mut signal => res,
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

/// Emit the canonical structured `"ready"` startup log line for a gateway daemon.
pub fn log_gateway_ready(
    service: &str,
    endpoint_label: &str,
    endpoint_addr: &SocketAddr,
    metrics_addr: Option<SocketAddr>,
) {
    model::log::info(
        service,
        "ready",
        &[
            model::log::Field::display(endpoint_label, endpoint_addr),
            model::log::Field::debug("metrics", &metrics_addr),
        ],
    );
}

/// Future resolving with [`Error::ResourceExhausted`] if a gateway's listener stops unexpectedly.
pub fn listener_exit_future(
    exited: Option<oneshot::Receiver<()>>,
    msg: &'static str,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
    Box::pin(async move {
        match exited {
            Some(rx) => {
                let _ = rx.await;
            }
            None => std::future::pending::<()>().await,
        }
        Err(Error::ResourceExhausted(msg.into()))
    })
}

/// Lifecycle contract for an async stateless gateway node driven by [`serve_async_gateway`].
pub trait AsyncGateway: Sized {
    type Config: GatewayConfig;
    const SERVICE_NAME: &'static str;
    const ENDPOINT_LABEL: &'static str;

    /// Construct the Tokio runtime settings for `config`.
    fn runtime(config: &Self::Config) -> GatewayRuntime;

    /// Start the gateway node and bind its listeners.
    fn start(config: Self::Config) -> impl Future<Output = Result<Self>> + Send;

    /// Primary protocol listener address reported in the startup log.
    fn endpoint_addr(&self) -> SocketAddr;

    /// Optional Prometheus/probe HTTP listener address reported in the startup log.
    fn metrics_addr(&self) -> Option<SocketAddr>;

    /// Optional future resolving if the primary listener exits before shutdown.
    fn exit_future(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(std::future::pending())
    }

    /// Gracefully drain and shut down the gateway node.
    fn shutdown(self) -> impl Future<Output = Result<()>> + Send;
}

/// Blocking CLI entrypoint for any [`AsyncGateway`]: build runtime, start, log ready, await exit/signal, drain.
pub fn serve_async_gateway<G: AsyncGateway>(config: G::Config) -> Result<()> {
    let runtime = G::runtime(&config);
    run_async(
        runtime,
        || async move {
            let node = G::start(config).await?;
            let endpoint = node.endpoint_addr();
            let metrics = node.metrics_addr();
            log_gateway_ready(G::SERVICE_NAME, G::ENDPOINT_LABEL, &endpoint, metrics);
            Ok(node)
        },
        G::exit_future,
        G::shutdown,
    )
}

/// Lifecycle contract for a synchronous/blocking-node gateway driven by [`serve_sync_gateway`].
pub trait SyncGateway: Sized {
    type Config: GatewayConfig;
    const SERVICE_NAME: &'static str;
    const ENDPOINT_LABEL: &'static str;

    /// Start the gateway node and bind its listeners.
    fn start(config: Self::Config) -> Result<Self>;

    /// Primary protocol listener address reported in the startup log.
    fn endpoint_addr(&self) -> SocketAddr;

    /// Optional Prometheus/probe HTTP listener address reported in the startup log.
    fn metrics_addr(&self) -> Option<SocketAddr>;

    /// Gracefully drain and shut down the gateway node.
    fn shutdown(self) -> Result<()>;
}

/// Blocking CLI entrypoint for any [`SyncGateway`]: start, log ready, await OS signal, drain.
pub fn serve_sync_gateway<G: SyncGateway>(config: G::Config) -> Result<()> {
    run_sync_gateway(
        || {
            let node = G::start(config)?;
            let endpoint = node.endpoint_addr();
            let metrics = node.metrics_addr();
            log_gateway_ready(G::SERVICE_NAME, G::ENDPOINT_LABEL, &endpoint, metrics);
            Ok(node)
        },
        G::shutdown,
    )
}

async fn spawn_blocking_policy<T, F>(context: &'static str, is_mutation: bool, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(op).await {
        Ok(res) => res,
        Err(join_err) => {
            let kind = if join_err.is_cancelled() {
                "cancelled"
            } else {
                "panicked"
            };
            let msg = format!("{context}: worker {kind}");
            if is_mutation {
                Err(Error::outcome_unknown(msg))
            } else {
                Err(Error::ResourceExhausted(msg.into()))
            }
        }
    }
}

/// Execute a read-only blocking operation on Tokio's blocking thread pool.
///
/// Maps worker `JoinError` (panic or cancellation) to retryable [`Error::ResourceExhausted`].
pub async fn spawn_blocking_read<T, F>(context: &'static str, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    spawn_blocking_policy(context, false, op).await
}

/// Execute a mutating blocking operation on Tokio's blocking thread pool.
///
/// Maps worker `JoinError` (panic or cancellation) fail-closed to [`Error::OutcomeUnknown`]
/// (never retryable [`Error::ResourceExhausted`]).
pub async fn spawn_blocking_mutation<T, F>(context: &'static str, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    spawn_blocking_policy(context, true, op).await
}

/// Spawn a periodic background task that runs `tick` on Tokio's blocking thread pool,
/// logs transient errors via structured [`model::log::warn`] while preserving last-known state,
/// and exits cooperatively as soon as `stopping` becomes `true` (or its sender is dropped).
pub fn spawn_periodic_blocking_task<F>(
    component: &'static str,
    task_name: &'static str,
    interval: Duration,
    stopping: watch::Receiver<bool>,
    tick: F,
) -> JoinHandle<()>
where
    F: Fn() -> Result<()> + Send + Sync + 'static,
{
    spawn_periodic_blocking_task_with_schedule(
        component,
        task_name,
        JitterSchedule::new_default(interval),
        stopping,
        tick,
    )
}

fn spawn_periodic_blocking_task_with_schedule<F>(
    component: &'static str,
    task_name: &'static str,
    mut schedule: JitterSchedule,
    mut stopping: watch::Receiver<bool>,
    tick: F,
) -> JoinHandle<()>
where
    F: Fn() -> Result<()> + Send + Sync + 'static,
{
    let tick = Arc::new(tick);
    tokio::spawn(async move {
        let mut first_wait = true;
        loop {
            if *stopping.borrow() {
                break;
            }
            let tick_fn = Arc::clone(&tick);
            if let Err(err) =
                spawn_blocking_read("periodic background sync worker", move || tick_fn()).await
            {
                model::log::warn(
                    component,
                    "periodic background sync failed; preserving last-known state",
                    &[
                        model::log::Field::display("task", &task_name),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
            if *stopping.borrow() {
                break;
            }
            let wait_dur = next_periodic_wait(&mut schedule, &mut first_wait);
            tokio::select! {
                biased;
                changed = stopping.changed() => {
                    if changed.is_err() || *stopping.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(wait_dur) => {}
            }
        }
    })
}

fn next_periodic_wait(schedule: &mut JitterSchedule, first_wait: &mut bool) -> Duration {
    if *first_wait {
        *first_wait = false;
        schedule.initial_phase()
    } else {
        schedule.next_bounded_interval()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    #[tokio::test]
    async fn spawn_periodic_blocking_task_runs_recovers_from_errors_and_stops_immediately() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let (stop_tx, stop_rx) = watch::channel(false);

        let ticks_bg = Arc::clone(&ticks);
        let handle = spawn_periodic_blocking_task(
            "test-gw",
            "security-sync",
            Duration::from_millis(15),
            stop_rx,
            move || {
                let n = ticks_bg.fetch_add(1, Ordering::AcqRel) + 1;
                let _ = done_tx.send(n);
                if n == 2 {
                    return Err(Error::backend_message("transient sync failure"));
                }
                Ok(())
            },
        );

        // Wait for at least 3 ticks: tick #2 errors, tick #3 proves loop continued resiliently.
        for expected in 1..=3 {
            let observed = tokio::time::timeout(Duration::from_secs(2), done_rx.recv())
                .await
                .expect("periodic task should tick promptly")
                .expect("channel open");
            assert_eq!(observed, expected);
        }

        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("periodic task must exit promptly on shutdown")
            .expect("task join");
        assert!(ticks.load(Ordering::Acquire) >= 3);

        // Long sleep interval still wakes immediately on cooperative shutdown.
        let (long_stop_tx, long_stop_rx) = watch::channel(false);
        let (first_tx, first_rx) = tokio::sync::oneshot::channel::<()>();
        let first_tx = parking_lot::Mutex::new(Some(first_tx));
        let long_handle = spawn_periodic_blocking_task(
            "test-gw",
            "long-interval-sync",
            Duration::from_secs(60),
            long_stop_rx,
            move || {
                if let Some(tx) = first_tx.lock().take() {
                    let _ = tx.send(());
                }
                Ok(())
            },
        );
        tokio::time::timeout(Duration::from_secs(1), first_rx)
            .await
            .expect("initial tick should execute")
            .expect("oneshot");

        let started = Instant::now();
        let _ = long_stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), long_handle)
            .await
            .expect("long-interval task must stop immediately")
            .expect("task join");
        assert!(started.elapsed() < Duration::from_secs(1));

        // Already-stopped receiver exits immediately with zero ticks.
        let zero_ticks = Arc::new(AtomicUsize::new(0));
        let zero_ticks_bg = Arc::clone(&zero_ticks);
        let (_pre_tx, pre_rx) = watch::channel(true);
        let pre_handle = spawn_periodic_blocking_task(
            "test-gw",
            "pre-stopped",
            Duration::from_secs(60),
            pre_rx,
            move || {
                zero_ticks_bg.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        tokio::time::timeout(Duration::from_secs(1), pre_handle)
            .await
            .expect("pre-stopped task must exit immediately")
            .expect("task join");
        assert_eq!(zero_ticks.load(Ordering::Acquire), 0);

        // Dropping the sender cleanly terminates the loop.
        let (drop_tx, drop_rx) = watch::channel(false);
        let (ticked_tx, ticked_rx) = tokio::sync::oneshot::channel::<()>();
        let ticked_tx = parking_lot::Mutex::new(Some(ticked_tx));
        let drop_handle = spawn_periodic_blocking_task(
            "test-gw",
            "sender-dropped",
            Duration::from_secs(60),
            drop_rx,
            move || {
                if let Some(tx) = ticked_tx.lock().take() {
                    let _ = tx.send(());
                }
                Ok(())
            },
        );
        tokio::time::timeout(Duration::from_secs(1), ticked_rx)
            .await
            .expect("initial tick")
            .expect("oneshot");
        drop(drop_tx);
        tokio::time::timeout(Duration::from_secs(1), drop_handle)
            .await
            .expect("task must exit when watch sender drops")
            .expect("task join");
    }

    #[tokio::test]
    async fn spawn_blocking_mutation_maps_panic_to_outcome_unknown_and_read_to_resource_exhausted()
    {
        let mut_err = spawn_blocking_mutation::<(), _>("write op", || -> Result<()> {
            panic!("simulated mutation panic");
        })
        .await
        .expect_err("panicking mutation worker must fail closed");
        assert!(
            matches!(mut_err, Error::OutcomeUnknown(_)),
            "expected Error::OutcomeUnknown for panicking mutation, got {mut_err:?}"
        );

        let read_err = spawn_blocking_read::<(), _>("read op", || -> Result<()> {
            panic!("simulated read panic");
        })
        .await
        .expect_err("panicking read worker must return ResourceExhausted");
        assert!(
            matches!(read_err, Error::ResourceExhausted(_)),
            "expected Error::ResourceExhausted for panicking read, got {read_err:?}"
        );

        let ok_mut = spawn_blocking_mutation("write ok", || Ok(42usize))
            .await
            .expect("ok mutation");
        assert_eq!(ok_mut, 42);

        let ok_read = spawn_blocking_read("read ok", || Ok(7usize))
            .await
            .expect("ok read");
        assert_eq!(ok_read, 7);
    }

    #[tokio::test]
    async fn spawn_periodic_blocking_task_uses_deterministic_jitter_schedule() {
        let (stop_tx, stop_rx) = watch::channel(false);
        let ticks = Arc::new(AtomicUsize::new(0));
        let (first_tx, first_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let first_slot = Arc::new(parking_lot::Mutex::new(Some(first_tx)));
        let done_slot = Arc::new(parking_lot::Mutex::new(Some(done_tx)));
        let ticks_ref = Arc::clone(&ticks);

        let schedule =
            JitterSchedule::from_seed(Duration::from_millis(20), model::DEFAULT_JITTER_BPS, 7);
        let handle = spawn_periodic_blocking_task_with_schedule(
            "test-gw",
            "jitter-sync",
            schedule,
            stop_rx,
            move || {
                let n = ticks_ref.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1
                    && let Some(tx) = first_slot.lock().take()
                {
                    let _ = tx.send(());
                }
                if n == 3
                    && let Some(tx) = done_slot.lock().take()
                {
                    let _ = tx.send(());
                }
                Ok(())
            },
        );

        tokio::time::timeout(Duration::from_secs(1), first_rx)
            .await
            .expect("initial boot tick must execute immediately")
            .expect("first tick signal");
        tokio::time::timeout(Duration::from_secs(2), done_rx)
            .await
            .expect("deterministic jittered ticks should reach 3")
            .expect("third tick signal");
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("jittered task must exit promptly on stop")
            .expect("task join");
        assert!(ticks.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn periodic_security_sync_preserves_immediate_startup_and_one_second_freshness_budget() {
        let interval = Duration::from_secs(1);
        let tracker = crate::security::SecuritySyncTracker::new(10_000, 1_000);
        let mut now_ms = 10_000u64;
        let mut schedule = JitterSchedule::from_seed(interval, model::DEFAULT_JITTER_BPS, 13);
        let mut first_wait = true;

        // Immediate startup tick records sync at t = 0 before any sleep.
        tracker.record_success(now_ms);
        assert!(!tracker.is_stale_configured(now_ms));

        let mut distinct = std::collections::BTreeSet::new();
        for i in 0..128 {
            let wait = next_periodic_wait(&mut schedule, &mut first_wait);
            if i == 0 {
                assert!(
                    wait < interval,
                    "initial phase {wait:?} must be < {interval:?}"
                );
            } else {
                assert!(
                    (Duration::from_millis(800)..=interval).contains(&wait),
                    "steady-state wait {wait:?} must stay within [800ms, 1s]"
                );
                distinct.insert(wait);
            }
            let wait_ms = u64::try_from(wait.as_millis()).expect("ms fits u64");
            now_ms += wait_ms;
            assert!(
                !tracker.is_stale_configured(now_ms),
                "wait {wait:?} breached 1s freshness budget at tick {i}"
            );
            tracker.record_success(now_ms);
        }
        assert!(distinct.len() > 32);

        // Verify the live task executes tick 1 immediately before sleeping a 1s interval.
        let (stop_tx, stop_rx) = watch::channel(false);
        let (first_tx, first_rx) = oneshot::channel::<()>();
        let first_slot = Arc::new(parking_lot::Mutex::new(Some(first_tx)));
        let live_schedule = JitterSchedule::from_seed(interval, model::DEFAULT_JITTER_BPS, 13);
        let t0 = Instant::now();
        let handle = spawn_periodic_blocking_task_with_schedule(
            "test-gw",
            "security-freshness",
            live_schedule,
            stop_rx,
            move || {
                if let Some(tx) = first_slot.lock().take() {
                    let _ = tx.send(());
                }
                Ok(())
            },
        );
        tokio::time::timeout(Duration::from_millis(250), first_rx)
            .await
            .expect("startup tick must fire immediately without waiting for 1s interval")
            .expect("startup tick signal");
        assert!(t0.elapsed() < Duration::from_millis(250));
        let _ = stop_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("periodic task must exit promptly on stop")
            .expect("task join");
    }
}
