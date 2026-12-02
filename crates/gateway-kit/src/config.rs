//! Shared gateway configuration contracts, base settings, views, runtime limits, and loaders.

use crate::{
    EnvReader, default_agent_wait_secs, default_connections, default_drain_secs,
    default_metrics_bind, default_public_origin, default_spool_bytes, default_stream_bytes,
    default_stream_count, default_timeout_secs, default_workers, read_bounded_utf8_config,
    runtime::GatewayRuntime, validate_distinct_metrics_port,
};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
};
use transport::{BootstrapConfig, BootstrapSettings};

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

/// Minimum streaming body chunk buffer size in bytes (`4 KiB`).
pub const MIN_STREAM_BUFFER_BYTES: usize = 4096;
/// Maximum streaming body chunk buffer size in bytes (`256 KiB`).
pub const MAX_STREAM_BUFFER_BYTES: usize = 256 * 1024;
/// Minimum streaming body buffer count (`1`).
pub const MIN_STREAM_BUFFER_COUNT: usize = 1;
/// Maximum streaming body buffer count (`8`).
pub const MAX_STREAM_BUFFER_COUNT: usize = 8;

const fn default_active_requests() -> usize {
    8
}

/// Shared public-origin, loopback-override, and reverse-proxy trust settings
/// composed by HTTP-facing gateways and the management console.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OriginSecurityConfig {
    #[serde(default = "default_public_origin")]
    pub public_origin: String,
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    #[serde(default)]
    pub trusted_proxy_ips: Vec<IpAddr>,
    #[serde(default)]
    pub trusted_proxy_cidrs: Vec<String>,
}

impl Default for OriginSecurityConfig {
    fn default() -> Self {
        Self {
            public_origin: default_public_origin(),
            allow_insecure_loopback: false,
            trusted_proxy_ips: Vec::new(),
            trusted_proxy_cidrs: Vec::new(),
        }
    }
}

impl OriginSecurityConfig {
    /// Borrow these origin/proxy fields as a read-only [`OriginSecurityView`].
    pub fn as_view(&self) -> OriginSecurityView<'_> {
        OriginSecurityView {
            public_origin: &self.public_origin,
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: &self.trusted_proxy_ips,
            trusted_proxy_cidrs: &self.trusted_proxy_cidrs,
        }
    }

    /// Borrow these origin/proxy fields mutably as an [`OriginSecurityViewMut`].
    pub fn as_view_mut(&mut self) -> OriginSecurityViewMut<'_> {
        OriginSecurityViewMut {
            public_origin: &mut self.public_origin,
            allow_insecure_loopback: &mut self.allow_insecure_loopback,
            trusted_proxy_ips: &mut self.trusted_proxy_ips,
            trusted_proxy_cidrs: &mut self.trusted_proxy_cidrs,
        }
    }

    /// Apply `origin_keys`, `GAMJA_ALLOW_INSECURE_LOOPBACK`, and trusted proxy env overrides.
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        self.as_view_mut().apply_env(env, origin_keys)
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        self.as_view().parse_origin(bind)
    }

    /// Reject non-loopback listener bindings that lack trusted reverse-proxy IPs or CIDRs.
    pub fn validate_proxy_exposure(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        self.as_view().validate_proxy_exposure(bind, err_msg)
    }

    /// Reject non-loopback listener bindings without both HTTPS `public_origin` and trusted proxies.
    pub fn validate_non_loopback_https_proxy(
        &self,
        bind: SocketAddr,
        err_msg: &'static str,
    ) -> Result<()> {
        self.as_view()
            .validate_non_loopback_https_proxy(bind, err_msg)
    }
}

/// Zero-copy borrowed view of [`OriginSecurityConfig`] fields.
#[derive(Clone, Copy, Debug)]
pub struct OriginSecurityView<'a> {
    pub public_origin: &'a str,
    pub allow_insecure_loopback: bool,
    pub trusted_proxy_ips: &'a [IpAddr],
    pub trusted_proxy_cidrs: &'a [String],
}

impl OriginSecurityView<'_> {
    /// Materialize an owned [`OriginSecurityConfig`] snapshot.
    pub fn to_owned_config(&self) -> OriginSecurityConfig {
        OriginSecurityConfig {
            public_origin: self.public_origin.to_owned(),
            allow_insecure_loopback: self.allow_insecure_loopback,
            trusted_proxy_ips: self.trusted_proxy_ips.to_vec(),
            trusted_proxy_cidrs: self.trusted_proxy_cidrs.to_vec(),
        }
    }

    /// Parse and validate `public_origin`, restricting HTTP to explicit loopback fixtures.
    pub fn parse_origin(&self, bind: SocketAddr) -> Result<url::Url> {
        let origin = url::Url::parse(self.public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public_origin URL"))?;
        if origin.host_str().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.path() != "/"
            || !matches!(origin.scheme(), "https" | "http")
        {
            return Err(Error::InvalidArgument(
                "public_origin must be an HTTP(S) origin without path or credentials",
            ));
        }
        let insecure = self.allow_insecure_loopback
            && bind.ip().is_loopback()
            && origin.host_str().is_some_and(|host| {
                host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            });
        if origin.scheme() != "https" && !insecure {
            return Err(Error::InvalidArgument(
                "public_origin requires HTTPS; HTTP is restricted to explicit loopback fixtures",
            ));
        }
        Ok(origin)
    }

    /// Reject non-loopback listener bindings that lack trusted reverse-proxy IPs or CIDRs.
    pub fn validate_proxy_exposure(&self, bind: SocketAddr, err_msg: &'static str) -> Result<()> {
        if !bind.ip().is_loopback()
            && self.trusted_proxy_ips.is_empty()
            && self.trusted_proxy_cidrs.is_empty()
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
    }

    /// Reject non-loopback listener bindings without both HTTPS `public_origin` and trusted proxies.
    pub fn validate_non_loopback_https_proxy(
        &self,
        bind: SocketAddr,
        err_msg: &'static str,
    ) -> Result<()> {
        if !bind.ip().is_loopback() {
            let origin = url::Url::parse(self.public_origin)
                .map_err(|_| Error::InvalidArgument("invalid public_origin URL"))?;
            if origin.scheme() != "https"
                || (self.trusted_proxy_ips.is_empty() && self.trusted_proxy_cidrs.is_empty())
            {
                return Err(Error::InvalidArgument(err_msg));
            }
        }
        Ok(())
    }
}

/// Mutable borrowed view of [`OriginSecurityConfig`] fields for env overrides.
pub struct OriginSecurityViewMut<'a> {
    pub public_origin: &'a mut String,
    pub allow_insecure_loopback: &'a mut bool,
    pub trusted_proxy_ips: &'a mut Vec<IpAddr>,
    pub trusted_proxy_cidrs: &'a mut Vec<String>,
}

impl OriginSecurityViewMut<'_> {
    /// Apply `origin_keys`, `GAMJA_ALLOW_INSECURE_LOOPBACK`, and trusted proxy env overrides.
    pub fn apply_env<F>(&mut self, env: &EnvReader<F>, origin_keys: &[&str]) -> Result<()>
    where
        F: Fn(&str) -> Option<String>,
    {
        env.apply_origin_security_env(
            origin_keys,
            self.public_origin,
            self.allow_insecure_loopback,
            self.trusted_proxy_ips,
            self.trusted_proxy_cidrs,
        )
    }
}

/// Inclusive validation bounds for [`StreamTransferLimits::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamTransferBounds {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_storage_workers: usize,
    pub min_stream_buffer_bytes: usize,
    pub max_stream_buffer_bytes: usize,
    pub min_stream_buffer_count: usize,
    pub max_stream_buffer_count: usize,
    pub max_request_timeout_seconds: u64,
    pub min_spool_bytes: u64,
    pub max_spool_bytes: u64,
}

impl StreamTransferBounds {
    /// Construct bounds using the workspace-standard streaming buffer ranges (`4 KiB..=256 KiB`, `1..=8`).
    pub const fn standard(
        max_connections: usize,
        max_active_requests: usize,
        max_storage_workers: usize,
        max_request_timeout_seconds: u64,
        min_spool_bytes: u64,
        max_spool_bytes: u64,
    ) -> Self {
        Self {
            max_connections,
            max_active_requests,
            max_storage_workers,
            min_stream_buffer_bytes: MIN_STREAM_BUFFER_BYTES,
            max_stream_buffer_bytes: MAX_STREAM_BUFFER_BYTES,
            min_stream_buffer_count: MIN_STREAM_BUFFER_COUNT,
            max_stream_buffer_count: MAX_STREAM_BUFFER_COUNT,
            max_request_timeout_seconds,
            min_spool_bytes,
            max_spool_bytes,
        }
    }
}

/// Shared connection, request-concurrency, worker, streaming-buffer, timeout, and spool limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StreamTransferLimits {
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active_requests")]
    pub max_active_requests: usize,
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
}

impl Default for StreamTransferLimits {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            storage_workers: default_workers(),
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: default_timeout_secs(),
            max_spool_bytes: default_spool_bytes(),
        }
    }
}

impl StreamTransferLimits {
    /// Validate all streaming connection, concurrency, buffer, timeout, and spool bounds.
    pub fn validate(&self, bounds: &StreamTransferBounds, err_msg: &'static str) -> Result<()> {
        if !(1..=bounds.max_connections).contains(&self.max_connections)
            || !(1..=bounds.max_active_requests).contains(&self.max_active_requests)
            || !(1..=bounds.max_storage_workers).contains(&self.storage_workers)
            || !(bounds.min_stream_buffer_bytes..=bounds.max_stream_buffer_bytes)
                .contains(&self.stream_buffer_bytes)
            || !(bounds.min_stream_buffer_count..=bounds.max_stream_buffer_count)
                .contains(&self.stream_buffer_count)
            || !(1..=bounds.max_request_timeout_seconds).contains(&self.request_timeout_seconds)
            || !(bounds.min_spool_bytes..=bounds.max_spool_bytes).contains(&self.max_spool_bytes)
        {
            return Err(Error::InvalidArgument(err_msg));
        }
        Ok(())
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
        MAX_CONFIG_BYTES,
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
