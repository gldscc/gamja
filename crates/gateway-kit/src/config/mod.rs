//! Shared gateway configuration contracts, base settings, views, runtime limits, and loaders.

mod base;
mod limits;
mod security;

pub use base::{
    BaseConfig, BaseConfigWire, BaseSpec, BaseView, BaseViewMut, MAX_DRAIN_TIMEOUT_SECS,
    MIN_DRAIN_TIMEOUT_SECS,
};
pub use limits::{
    MAX_IO_WORKER_THREADS, MAX_STREAM_BUFFER_BYTES, MAX_STREAM_BUFFER_COUNT,
    MIN_STREAM_BUFFER_BYTES, MIN_STREAM_BUFFER_COUNT, RuntimeLimits, TransferBounds,
    TransferLimits, TransferLimitsWire,
};
pub use security::{
    AuthzSettings, OriginSecurity, OriginSecurityView, OriginSecurityViewMut,
    RoleClaimAuthzSettings,
};

use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use std::path::Path;

/// Read a bounded UTF-8 gateway config file, parse it, run post-parse path normalization,
/// apply environment overrides, and validate the resulting config.
pub fn read_config<C>(
    path: &Path,
    spec: &BaseSpec,
    parse: impl FnOnce(&str) -> Result<C>,
    after_parse: impl FnOnce(&Path, &mut C),
    apply_env: impl FnOnce(&mut C) -> Result<()>,
    validate: impl FnOnce(&C) -> Result<()>,
) -> Result<C> {
    let text = model::fs::read_text(path, MAX_CONFIG_BYTES).map_err(|err| match err {
        Error::ResourceExhausted(_) => Error::InvalidArgument(spec.config_too_large_err.into()),
        Error::InvalidArgument(_) => Error::InvalidArgument(spec.config_utf8_err.into()),
        other => other,
    })?;
    let mut cfg = parse(&text)?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    after_parse(base, &mut cfg);
    apply_env(&mut cfg)?;
    validate(&cfg)?;
    Ok(cfg)
}

/// Build a gateway config from `Default`, apply environment overrides via `get`, and validate it.
pub fn load_env<C, F>(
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
