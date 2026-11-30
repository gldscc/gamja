//! Shared MSA stateless gateway execution harness: configuration contract, CLI dispatch,
//! signal handling, Tokio runtime lifecycle, and bootstrap/metrics shutdown helpers.

use crate::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, MetricsServerHandle,
    MetricsSnapshot, bootstrap, probe_loopback, start_metrics_server,
};
use contracts::agent::NodeState;
use model::{Error, Result};
use std::{
    ffi::OsString,
    future::Future,
    net::SocketAddr,
    path::Path,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

/// Configuration contract implemented by stateless gateway and console configs.
pub trait GatewayConfig: Sized {
    /// Load configuration from a TOML file path.
    fn read(path: &Path) -> Result<Self>;

    /// Load configuration from process environment variables.
    fn from_env() -> Result<Self>;

    /// Validate configuration invariants before starting listeners or pools.
    fn validate(&self) -> Result<()>;
}

/// Static CLI metadata describing one MSA gateway or daemon binary.
#[derive(Clone, Copy, Debug)]
pub struct GatewayCliSpec {
    pub bin_name: &'static str,
    pub usage: &'static str,
    pub serve_usage: &'static str,
    pub check_config_usage: &'static str,
    pub probe_usage: &'static str,
    pub check_config_ok_message: Option<&'static str>,
    pub help_on_empty: bool,
}

impl GatewayCliSpec {
    /// Construct a CLI spec with uniform usage text across subcommands.
    pub const fn new(bin_name: &'static str, usage: &'static str) -> Self {
        Self {
            bin_name,
            usage,
            serve_usage: usage,
            check_config_usage: usage,
            probe_usage: usage,
            check_config_ok_message: None,
            help_on_empty: false,
        }
    }

    /// Override subcommand-specific usage error strings.
    pub const fn with_subcommand_usages(
        mut self,
        serve_usage: &'static str,
        check_config_usage: &'static str,
        probe_usage: &'static str,
    ) -> Self {
        self.serve_usage = serve_usage;
        self.check_config_usage = check_config_usage;
        self.probe_usage = probe_usage;
        self
    }

    /// Override the stdout confirmation printed by `check-config` on success.
    pub const fn with_check_config_ok_message(mut self, message: &'static str) -> Self {
        self.check_config_ok_message = Some(message);
        self
    }

    /// Print `usage` and exit `Ok(())` when invoked with no arguments (instead of returning `InvalidArgument`).
    pub const fn with_help_on_empty(mut self, help_on_empty: bool) -> Self {
        self.help_on_empty = help_on_empty;
        self
    }
}

/// Standard binary entrypoint wrapper: skips `argv[0]`, dispatches `args`, logs errors to stderr,
/// and returns [`ExitCode::SUCCESS`] or [`ExitCode::FAILURE`].
pub fn run_daemon_main<F>(bin_name: &str, dispatch: F) -> ExitCode
where
    F: FnOnce(&[OsString]) -> Result<()>,
{
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match dispatch(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{bin_name}: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Execute the standard stateless gateway CLI:
/// `serve [config.toml]` | `check-config [config.toml]` | `probe <url>` | `help`.
pub fn run_gateway_cli<C, F>(spec: &GatewayCliSpec, args: &[OsString], serve: F) -> Result<()>
where
    C: GatewayConfig,
    F: FnOnce(C) -> Result<()>,
{
    if args.is_empty() {
        return if spec.help_on_empty {
            println!("{}", spec.usage);
            Ok(())
        } else {
            Err(Error::InvalidArgument(spec.usage))
        };
    }

    match args.first().and_then(|arg| arg.to_str()) {
        Some("help" | "--help" | "-h") if args.len() == 1 => {
            println!("{}", spec.usage);
            Ok(())
        }
        Some("serve") => {
            let config = load_config_arg::<C>(args, spec.serve_usage)?;
            serve(config)
        }
        Some("check-config") => {
            let config = load_config_arg::<C>(args, spec.check_config_usage)?;
            config.validate()?;
            if let Some(message) = spec.check_config_ok_message {
                println!("{message}");
            } else {
                println!("{} configuration is valid.", spec.bin_name);
            }
            Ok(())
        }
        Some("probe") => {
            let [_, url] = args else {
                return Err(Error::InvalidArgument(spec.probe_usage));
            };
            let url = url
                .to_str()
                .ok_or(Error::InvalidArgument("probe URL must be UTF-8"))?;
            probe_loopback(url)
        }
        _ => Err(Error::InvalidArgument(spec.usage)),
    }
}

fn load_config_arg<C: GatewayConfig>(args: &[OsString], usage: &'static str) -> Result<C> {
    match args.get(1) {
        Some(path) if args.len() == 2 => C::read(Path::new(path)),
        None => C::from_env(),
        _ => Err(Error::InvalidArgument(usage)),
    }
}

const IO_WORKER_THREADS_ENV: &str = "GAMJA_IO_WORKER_THREADS";
const DEFAULT_IO_WORKER_MIN: usize = 2;
const DEFAULT_IO_WORKER_MAX: usize = 16;
const ENV_IO_WORKER_MAX: usize = 64;

/// Compute the CPU-aware default Tokio multi-thread I/O worker count.
///
/// Defaults to `std::thread::available_parallelism().clamp(2, 16)` (falling back to `2` when
/// unavailable) and honors a valid `GAMJA_IO_WORKER_THREADS` override (`>= 1`, clamped to `1..=64`).
pub fn default_io_worker_threads() -> usize {
    resolve_io_worker_threads(std::env::var(IO_WORKER_THREADS_ENV).ok().as_deref())
}

fn resolve_io_worker_threads(env_override: Option<&str>) -> usize {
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

/// Tokio runtime configuration for async stateless gateways.
#[derive(Clone, Copy, Debug)]
pub enum GatewayRuntime {
    CurrentThread {
        max_blocking_workers: Option<usize>,
        shutdown_timeout: Duration,
    },
    MultiThread {
        worker_threads: usize,
        max_blocking_workers: Option<usize>,
        shutdown_timeout: Duration,
    },
}

impl GatewayRuntime {
    /// Current-thread Tokio runtime matching single-threaded legacy gateways.
    pub const fn current_thread(max_blocking_workers: Option<usize>) -> Self {
        Self::CurrentThread {
            max_blocking_workers,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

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
        match &mut self {
            Self::CurrentThread {
                shutdown_timeout, ..
            }
            | Self::MultiThread {
                shutdown_timeout, ..
            } => *shutdown_timeout = timeout,
        }
        self
    }

    fn shutdown_timeout(self) -> Duration {
        match self {
            Self::CurrentThread {
                shutdown_timeout, ..
            }
            | Self::MultiThread {
                shutdown_timeout, ..
            } => shutdown_timeout,
        }
    }

    fn build(self) -> Result<tokio::runtime::Runtime> {
        let mut builder = match self {
            Self::CurrentThread {
                max_blocking_workers,
                ..
            } => {
                let mut b = tokio::runtime::Builder::new_current_thread();
                if let Some(workers) = max_blocking_workers {
                    b.max_blocking_threads(workers.max(1));
                }
                b
            }
            Self::MultiThread {
                worker_threads,
                max_blocking_workers,
                ..
            } => {
                let mut b = tokio::runtime::Builder::new_multi_thread();
                b.worker_threads(worker_threads.max(1));
                if let Some(workers) = max_blocking_workers {
                    b.max_blocking_threads(workers.max(1));
                }
                b
            }
        };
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
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let signal_result = runtime.block_on(wait_shutdown_signal());
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = shutdown(node);
    signal_result.and(shutdown_result)
}

/// Synchronously bootstrap `transport` in Cluster or Direct mode and wait for initial cluster readiness.
pub fn bootstrap_gateway_sync(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    let handle = bootstrap(boot_cfg, None)?;
    if handle.mode() == ActiveBootstrapMode::Cluster {
        handle.agent_pool().wait_ready(wait_timeout)?;
    }
    Ok(handle)
}

/// Asynchronously bootstrap `transport` on a blocking thread and wait for initial cluster readiness.
pub async fn bootstrap_gateway_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    tokio::task::spawn_blocking(move || bootstrap_gateway_sync(boot_cfg, wait_timeout))
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?
}

/// Start the optional `:9090` probes/metrics server backed by `ready` and `pool.endpoints()`.
pub fn start_gateway_metrics(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: AgentPool,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    let metrics = if let Some(bind) = metrics_bind {
        Some(start_metrics_server(
            bind,
            Arc::new(move || {
                let flag = ready.load(Ordering::Acquire);
                let is_ready = flag && !pool.endpoints().is_empty();
                MetricsSnapshot {
                    ready: is_ready,
                    fenced: false,
                    node_state: if flag {
                        NodeState::Active
                    } else {
                        NodeState::Draining
                    },
                    telemetry: None,
                    rpc: None,
                    table: None,
                }
            }),
        )?)
    } else {
        None
    };
    let addr = metrics.as_ref().map(MetricsServerHandle::address);
    Ok((metrics, addr))
}

/// Compute remaining drain budget clamped to at least 100ms.
pub fn remaining_drain(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100))
}

/// Record the first `Err` encountered during multi-step shutdown without overwriting earlier errors.
pub fn capture_error(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(err) = result
        && failure.is_none()
    {
        *failure = Some(err);
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` synchronously, capturing errors.
pub fn shutdown_bootstrap_and_metrics(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        boot.shutdown();
    }
    if let Some(metrics) = metrics {
        capture_error(failure, metrics.shutdown());
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` from an async context.
pub async fn shutdown_bootstrap_and_metrics_async(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        let _ = tokio::task::spawn_blocking(move || boot.shutdown()).await;
    }
    if let Some(metrics) = metrics {
        let res = tokio::task::spawn_blocking(move || metrics.shutdown())
            .await
            .map_err(|_| Error::ResourceExhausted("metrics shutdown worker failed".into()))
            .and_then(|r| r);
        capture_error(failure, res);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct DummyCfg(bool);

    impl GatewayConfig for DummyCfg {
        fn read(_path: &Path) -> Result<Self> {
            Ok(Self(true))
        }

        fn from_env() -> Result<Self> {
            Ok(Self(false))
        }

        fn validate(&self) -> Result<()> {
            if self.0 {
                Ok(())
            } else {
                Err(Error::InvalidArgument("invalid dummy config"))
            }
        }
    }

    const SPEC: GatewayCliSpec =
        GatewayCliSpec::new("dummy-gw", "usage: dummy-gw <serve|check-config|probe>");

    #[test]
    fn cli_dispatches_help_check_config_and_errors() {
        let empty_err = run_gateway_cli::<DummyCfg, _>(&SPEC, &[], |_| Ok(()))
            .expect_err("empty without help_on_empty errors");
        assert!(matches!(empty_err, Error::InvalidArgument(_)));

        let help_spec = SPEC
            .with_help_on_empty(true)
            .with_check_config_ok_message("custom ok");
        assert_eq!(help_spec.check_config_ok_message, Some("custom ok"));
        run_gateway_cli::<DummyCfg, _>(&help_spec, &[], |_| Ok(())).expect("empty help ok");
        run_gateway_cli::<DummyCfg, _>(
            &help_spec,
            &[OsString::from("check-config"), OsString::from("test.toml")],
            |_| Ok(()),
        )
        .expect("check-config custom message ok");
        run_gateway_cli::<DummyCfg, _>(&SPEC, &[OsString::from("--help")], |_| Ok(()))
            .expect("help ok");

        run_gateway_cli::<DummyCfg, _>(
            &SPEC,
            &[OsString::from("check-config"), OsString::from("test.toml")],
            |_| Ok(()),
        )
        .expect("check-config with path ok");

        let invalid =
            run_gateway_cli::<DummyCfg, _>(&SPEC, &[OsString::from("check-config")], |_| Ok(()))
                .expect_err("validate failure");
        assert!(matches!(invalid, Error::InvalidArgument(_)));

        let ran = Cell::new(false);
        run_gateway_cli::<DummyCfg, _>(
            &SPEC,
            &[OsString::from("serve"), OsString::from("test.toml")],
            |cfg| {
                assert!(cfg.0);
                ran.set(true);
                Ok(())
            },
        )
        .expect("serve ok");
        assert!(ran.get());
    }

    #[test]
    fn default_io_worker_threads_parses_env_and_clamps() {
        let cpu_default = std::thread::available_parallelism()
            .map_or(DEFAULT_IO_WORKER_MIN, |n| n.get())
            .clamp(DEFAULT_IO_WORKER_MIN, DEFAULT_IO_WORKER_MAX);
        assert_eq!(resolve_io_worker_threads(None), cpu_default);
        assert!((DEFAULT_IO_WORKER_MIN..=DEFAULT_IO_WORKER_MAX).contains(&cpu_default));

        assert_eq!(resolve_io_worker_threads(Some("1")), 1);
        assert_eq!(resolve_io_worker_threads(Some(" 6 ")), 6);
        assert_eq!(resolve_io_worker_threads(Some("16")), 16);
        assert_eq!(resolve_io_worker_threads(Some("64")), 64);
        assert_eq!(resolve_io_worker_threads(Some("256")), ENV_IO_WORKER_MAX);

        assert_eq!(resolve_io_worker_threads(Some("0")), cpu_default);
        assert_eq!(resolve_io_worker_threads(Some("-4")), cpu_default);
        assert_eq!(resolve_io_worker_threads(Some("not-a-number")), cpu_default);
        assert_eq!(resolve_io_worker_threads(Some("")), cpu_default);
        assert_eq!(resolve_io_worker_threads(Some("   ")), cpu_default);

        let effective = default_io_worker_threads();
        assert!((1..=ENV_IO_WORKER_MAX).contains(&effective));
    }

    #[test]
    fn gateway_runtime_builds_cpu_aware_multithread_and_executes_concurrently() {
        let auto_rt = GatewayRuntime::auto_multi_thread(Some(4))
            .build()
            .expect("auto multi_thread runtime");
        assert_eq!(
            auto_rt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        );
        assert!(auto_rt.metrics().num_workers() >= 1);
        let sum: usize = auto_rt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for idx in 1..=8usize {
                set.spawn(async move { idx });
            }
            let mut total = 0usize;
            while let Some(res) = set.join_next().await {
                total += res.expect("task joined");
            }
            total
        });
        assert_eq!(sum, 36);

        let custom_rt = GatewayRuntime::multi_thread_with_blocking(3, Some(6))
            .build()
            .expect("custom multi_thread_with_blocking runtime");
        assert_eq!(
            custom_rt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        );
        assert_eq!(custom_rt.metrics().num_workers(), 3);

        let legacy_rt = GatewayRuntime::multi_thread(2)
            .build()
            .expect("multi_thread runtime");
        assert_eq!(
            legacy_rt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        );
        assert_eq!(legacy_rt.metrics().num_workers(), 2);

        let current_rt = GatewayRuntime::current_thread(Some(2))
            .build()
            .expect("current_thread runtime");
        assert_eq!(
            current_rt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::CurrentThread
        );

        let limited_rt = GatewayRuntime::from_io_limits(Some(2), 4)
            .build()
            .expect("from_io_limits explicit runtime");
        assert_eq!(limited_rt.metrics().num_workers(), 2);
        let auto_limited_rt = GatewayRuntime::from_io_limits(None, 4)
            .build()
            .expect("from_io_limits auto runtime");
        assert!(auto_limited_rt.metrics().num_workers() >= 1);
    }
}
