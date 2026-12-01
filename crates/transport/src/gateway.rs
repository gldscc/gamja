//! Shared MSA stateless gateway execution harness: configuration contract, CLI dispatch,
//! signal handling, Tokio runtime lifecycle, and bootstrap/metrics shutdown helpers.

use crate::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, BootstrapSettings,
    DEFAULT_CONFIG_BYTES, EnvReader, MetricsServerHandle, MetricsSnapshot, bootstrap,
    default_agent_wait_secs, default_drain_secs, default_metrics_bind, default_workers,
    probe_loopback, read_bounded_utf8_config, start_metrics_server, validate_distinct_metrics_port,
};
use contracts::agent::NodeState;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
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

/// Minimum graceful drain timeout (seconds) shared by stateless gateways.
pub const MIN_DRAIN_TIMEOUT_SECS: u64 = 5;
/// Maximum graceful drain timeout (seconds) shared by stateless gateways.
pub const MAX_DRAIN_TIMEOUT_SECS: u64 = 600;
/// Maximum explicit Tokio I/O worker threads allowed by gateway configuration.
pub const MAX_IO_WORKER_THREADS: usize = 64;

/// Static descriptor capturing a gateway's shared config metadata, env keys, and error strings.
#[derive(Clone, Copy, Debug)]
pub struct GatewayBaseSpec {
    pub service_name: &'static str,
    pub bind_env_key: &'static str,
    pub invalid_bind_err: &'static str,
    pub config_too_large_err: &'static str,
    pub config_utf8_err: &'static str,
    pub invalid_toml_err: &'static str,
    pub invalid_limits_err: &'static str,
    pub port_collision_err: &'static str,
}

/// Shared base configuration fields common to all stateless Gamja gateways:
/// listener bind, optional Prometheus metrics bind, graceful drain timeout,
/// initial agent readiness wait, and optional cluster/direct bootstrap settings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayBaseConfig {
    pub bind: SocketAddr,
    #[serde(default = "default_metrics_bind")]
    pub metrics_bind: Option<SocketAddr>,
    #[serde(default = "default_drain_secs")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_agent_wait_secs")]
    pub agent_wait_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<BootstrapSettings>,
}

impl GatewayBaseConfig {
    /// Construct default gateway base settings bound to `bind`.
    pub const fn with_bind(bind: SocketAddr) -> Self {
        Self {
            bind,
            metrics_bind: default_metrics_bind(),
            drain_timeout_seconds: default_drain_secs(),
            agent_wait_seconds: default_agent_wait_secs(),
            bootstrap: None,
        }
    }

    /// Borrow these base fields as a read-only [`GatewayBaseView`].
    pub fn as_view(&self) -> GatewayBaseView<'_> {
        GatewayBaseView {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.as_ref(),
        }
    }

    /// Borrow these base fields mutably as a [`GatewayBaseViewMut`].
    pub fn as_view_mut(&mut self) -> GatewayBaseViewMut<'_> {
        GatewayBaseViewMut {
            bind: &mut self.bind,
            metrics_bind: &mut self.metrics_bind,
            drain_timeout_seconds: &mut self.drain_timeout_seconds,
            agent_wait_seconds: &mut self.agent_wait_seconds,
            bootstrap: &mut self.bootstrap,
        }
    }

    /// Resolve cluster or direct bootstrap settings for `service_name`.
    pub fn build_bootstrap_config(&self, service_name: &str) -> Result<BootstrapConfig> {
        self.as_view().build_bootstrap_config(service_name)
    }

    /// Apply shared gateway environment overrides (`bind`, metrics, drain/agent wait, bootstrap).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, spec: &GatewayBaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.as_view_mut().apply_env(env, spec)
    }

    /// Validate shared drain timeout, distinct metrics port, and optional bootstrap config.
    pub fn validate(&self, spec: &GatewayBaseSpec) -> Result<()> {
        self.as_view().validate(spec)
    }
}

/// Zero-copy borrowed view of a gateway's shared [`GatewayBaseConfig`] fields.
#[derive(Clone, Copy, Debug)]
pub struct GatewayBaseView<'a> {
    pub bind: SocketAddr,
    pub metrics_bind: Option<SocketAddr>,
    pub drain_timeout_seconds: u64,
    pub agent_wait_seconds: u64,
    pub bootstrap: Option<&'a BootstrapSettings>,
}

impl GatewayBaseView<'_> {
    /// Materialize an owned [`GatewayBaseConfig`] snapshot.
    pub fn to_owned_config(&self) -> GatewayBaseConfig {
        GatewayBaseConfig {
            bind: self.bind,
            metrics_bind: self.metrics_bind,
            drain_timeout_seconds: self.drain_timeout_seconds,
            agent_wait_seconds: self.agent_wait_seconds,
            bootstrap: self.bootstrap.cloned(),
        }
    }

    /// Resolve cluster or direct bootstrap settings for `service_name`.
    pub fn build_bootstrap_config(&self, service_name: &str) -> Result<BootstrapConfig> {
        BootstrapSettings::resolve(self.bootstrap, service_name)
    }

    /// Validate shared drain timeout bounds (`5..=600` seconds).
    pub fn validate_drain_timeout(&self, err_msg: &'static str) -> Result<()> {
        if !(MIN_DRAIN_TIMEOUT_SECS..=MAX_DRAIN_TIMEOUT_SECS).contains(&self.drain_timeout_seconds)
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
    }

    /// Validate shared drain timeout, distinct listener/metrics ports, and optional bootstrap config.
    pub fn validate(&self, spec: &GatewayBaseSpec) -> Result<()> {
        self.validate_drain_timeout(spec.invalid_limits_err)?;
        validate_distinct_metrics_port(self.bind, self.metrics_bind, spec.port_collision_err)?;
        if self.bootstrap.is_some() {
            let _ = self.build_bootstrap_config(spec.service_name)?;
        }
        Ok(())
    }
}

/// Mutable borrowed view of a gateway's shared [`GatewayBaseConfig`] fields for env overrides.
pub struct GatewayBaseViewMut<'a> {
    pub bind: &'a mut SocketAddr,
    pub metrics_bind: &'a mut Option<SocketAddr>,
    pub drain_timeout_seconds: &'a mut u64,
    pub agent_wait_seconds: &'a mut u64,
    pub bootstrap: &'a mut Option<BootstrapSettings>,
}

impl GatewayBaseViewMut<'_> {
    /// Apply shared gateway environment overrides (`bind`, metrics, drain/agent wait, bootstrap).
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, spec: &GatewayBaseSpec) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.set_parsed(spec.bind_env_key, self.bind, spec.invalid_bind_err)?;
        env.set_metrics_bind(self.metrics_bind)?;
        env.apply_drain_and_agent_wait(self.drain_timeout_seconds, self.agent_wait_seconds)?;
        env.apply_bootstrap_settings(self.bootstrap)
    }
}

/// Shared async runtime concurrency limits (`max_blocking_workers` and optional `io_worker_threads`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayRuntimeLimits {
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
}

impl Default for GatewayRuntimeLimits {
    fn default() -> Self {
        Self::with_blocking_workers(default_workers())
    }
}

impl GatewayRuntimeLimits {
    /// Construct runtime limits with an explicit blocking-worker default and auto I/O workers.
    pub const fn with_blocking_workers(max_blocking_workers: usize) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads: None,
        }
    }

    /// Construct runtime limits from explicit blocking-worker and optional I/O worker counts.
    pub const fn new(max_blocking_workers: usize, io_worker_threads: Option<usize>) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads,
        }
    }

    /// Validate `max_blocking_workers` in `1..=max_blocking_upper` and `io_worker_threads` in `1..=64`.
    pub const fn validate(&self, max_blocking_upper: usize, err_msg: &'static str) -> Result<()> {
        if self.max_blocking_workers == 0 || self.max_blocking_workers > max_blocking_upper {
            return Err(Error::InvalidArgument(err_msg));
        }
        if let Some(workers) = self.io_worker_threads
            && (workers == 0 || workers > MAX_IO_WORKER_THREADS)
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
    }

    /// Build a multi-thread [`GatewayRuntime`] matching these limits.
    pub fn into_runtime(self) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(self.io_worker_threads, self.max_blocking_workers)
    }
}

/// Read a bounded UTF-8 gateway config file, parse it, run post-parse path normalization,
/// apply environment overrides, and validate the resulting config.
pub fn read_gateway_config_file<C>(
    path: &Path,
    spec: &GatewayBaseSpec,
    parse: impl FnOnce(&str) -> Result<C>,
    after_parse: impl FnOnce(&Path, &mut C),
    apply_env: impl FnOnce(&mut C) -> Result<()>,
    validate: impl FnOnce(&C) -> Result<()>,
) -> Result<C> {
    let text = read_bounded_utf8_config(
        path,
        DEFAULT_CONFIG_BYTES,
        spec.config_too_large_err,
        spec.config_utf8_err,
    )?;
    let mut cfg = parse(&text)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    after_parse(base, &mut cfg);
    apply_env(&mut cfg)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Build a gateway config from `Default`, apply environment overrides via `get`, and validate it.
pub fn load_gateway_config_from_env<C, F>(
    get: F,
    apply_env: impl FnOnce(&mut C, F) -> Result<()>,
    validate: impl FnOnce(&C) -> Result<()>,
) -> Result<C>
where
    C: Default,
    F: Fn(&str) -> Option<String>,
{
    let mut cfg = C::default();
    apply_env(&mut cfg, get)?;
    validate(&cfg)?;
    Ok(cfg)
}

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

    fn shutdown_timeout(self) -> Duration {
        let Self::MultiThread {
            shutdown_timeout, ..
        } = self;
        shutdown_timeout
    }

    fn build(self) -> Result<tokio::runtime::Runtime> {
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
        fn read(_: &Path) -> Result<Self> {
            Ok(Self(true))
        }
        fn from_env() -> Result<Self> {
            Ok(Self(false))
        }
        fn validate(&self) -> Result<()> {
            if self.0 {
                Ok(())
            } else {
                Err(Error::InvalidArgument("invalid"))
            }
        }
    }

    const SPEC: GatewayCliSpec =
        GatewayCliSpec::new("dummy-gw", "usage: dummy-gw <serve|check-config|probe>");
    fn args(xs: &[&str]) -> Vec<OsString> {
        xs.iter().map(OsString::from).collect()
    }

    #[test]
    fn cli_io_worker_threads_and_gateway_runtime() {
        assert!(matches!(
            run_gateway_cli::<DummyCfg, _>(&SPEC, &[], |_| Ok(())),
            Err(Error::InvalidArgument(_))
        ));
        let hs = SPEC
            .with_help_on_empty(true)
            .with_check_config_ok_message("custom ok");
        assert_eq!(hs.check_config_ok_message, Some("custom ok"));
        for (sp, a) in [
            (&hs, &[][..]),
            (&hs, &["check-config", "t.toml"]),
            (&SPEC, &["--help"]),
            (&SPEC, &["check-config", "t.toml"]),
        ] {
            run_gateway_cli::<DummyCfg, _>(sp, &args(a), |_| Ok(())).unwrap();
        }
        assert!(matches!(
            run_gateway_cli::<DummyCfg, _>(&SPEC, &args(&["check-config"]), |_| Ok(())),
            Err(Error::InvalidArgument(_))
        ));
        let ran = Cell::new(false);
        run_gateway_cli::<DummyCfg, _>(&SPEC, &args(&["serve", "t.toml"]), |c| {
            assert!(c.0);
            ran.set(true);
            Ok(())
        })
        .unwrap();
        assert!(ran.get());

        let def = std::thread::available_parallelism()
            .map_or(DEFAULT_IO_WORKER_MIN, |n| n.get())
            .clamp(DEFAULT_IO_WORKER_MIN, DEFAULT_IO_WORKER_MAX);
        for (inp, exp) in [
            (None, def),
            (Some("1"), 1),
            (Some(" 6 "), 6),
            (Some("64"), 64),
            (Some("256"), ENV_IO_WORKER_MAX),
            (Some("0"), def),
            (Some("-4"), def),
            (Some("bad"), def),
            (Some(" "), def),
        ] {
            assert_eq!(resolve_io_worker_threads(inp), exp);
        }
        assert!((1..=ENV_IO_WORKER_MAX).contains(&default_io_worker_threads()));

        let auto_rt = GatewayRuntime::auto_multi_thread(Some(4)).build().unwrap();
        assert_eq!(
            auto_rt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        );
        let sum: usize = auto_rt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 1..=8usize {
                set.spawn(async move { i });
            }
            let mut tot = 0;
            while let Some(r) = set.join_next().await {
                tot += r.unwrap();
            }
            tot
        });
        assert_eq!(sum, 36);
        assert_eq!(
            GatewayRuntime::multi_thread_with_blocking(3, Some(6))
                .build()
                .unwrap()
                .metrics()
                .num_workers(),
            3
        );
        let mt = GatewayRuntime::multi_thread(2).with_shutdown_timeout(Duration::from_secs(7));
        assert_eq!(mt.worker_threads(), 2);
        assert_eq!(mt.max_blocking_workers(), None);
        assert_eq!(mt.shutdown_timeout(), Duration::from_secs(7));
        let built_mt = mt.build().unwrap();
        assert_eq!(
            built_mt.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        );
        assert_eq!(built_mt.metrics().num_workers(), 2);
        assert_eq!(
            GatewayRuntime::from_io_limits(Some(2), 4)
                .build()
                .unwrap()
                .metrics()
                .num_workers(),
            2
        );
        assert!(
            GatewayRuntime::from_io_limits(None, 4)
                .build()
                .unwrap()
                .metrics()
                .num_workers()
                >= 1
        );
    }

    #[test]
    fn base_config_and_runtime_limits_env_and_validation() {
        let base_spec = GatewayBaseSpec {
            service_name: "dummy-gw",
            bind_env_key: "GAMJA_DUMMY_BIND",
            invalid_bind_err: "bad bind",
            config_too_large_err: "too large",
            config_utf8_err: "bad utf8",
            invalid_toml_err: "bad toml",
            invalid_limits_err: "bad limits",
            port_collision_err: "port clash",
        };
        let mut base = GatewayBaseConfig::with_bind(crate::loopback_addr(8123));
        base.validate(&base_spec).unwrap();
        let env = EnvReader::new(|k| match k {
            "GAMJA_DUMMY_BIND" => Some("127.0.0.1:8124".into()),
            "GAMJA_METRICS_BIND" => Some("off".into()),
            "GAMJA_DRAIN_TIMEOUT_SECS" => Some("45".into()),
            "GAMJA_AGENT_WAIT_SECS" => Some("12".into()),
            _ => None,
        });
        base.apply_env(&env, &base_spec).unwrap();
        assert_eq!(base.bind, crate::loopback_addr(8124));
        assert_eq!(base.metrics_bind, None);
        assert_eq!(base.drain_timeout_seconds, 45);
        assert_eq!(base.agent_wait_seconds, 12);
        base.validate(&base_spec).unwrap();

        base.drain_timeout_seconds = 4;
        assert!(matches!(
            base.validate(&base_spec),
            Err(Error::InvalidArgument("bad limits"))
        ));
        base.drain_timeout_seconds = 30;
        base.metrics_bind = Some(crate::loopback_addr(8124));
        assert!(matches!(
            base.validate(&base_spec),
            Err(Error::InvalidArgument("port clash"))
        ));

        let mut limits = GatewayRuntimeLimits::default();
        limits.validate(64, "bad limits").unwrap();
        assert_eq!(limits.into_runtime().max_blocking_workers(), Some(4));
        limits.max_blocking_workers = 0;
        assert!(limits.validate(64, "bad limits").is_err());
        limits.max_blocking_workers = 4;
        limits.io_worker_threads = Some(65);
        assert!(limits.validate(64, "bad limits").is_err());
    }
}
