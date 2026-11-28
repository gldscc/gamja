//! Configuration for standalone `gamja-autopilot` (TOML/JSON + env overrides).

use autopilot::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, LlmProvider, SecretString, is_explicit_local_url,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{
    BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR,
    pki::{DEFAULT_RENEW_BEFORE_SECS, JoinToken, validate_node_id},
};
use url::Url;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 128 * 1024;
const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 10;

fn default_listen_addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 8082))
}

fn default_metrics_addr() -> Option<SocketAddr> {
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 9090)))
}

fn default_node_id() -> String {
    "gamja-autopilot".to_owned()
}

const fn default_event_poll_interval_ms() -> u64 {
    DEFAULT_POLL_INTERVAL_MS
}

const fn default_drain_timeout_seconds() -> u64 {
    DEFAULT_DRAIN_TIMEOUT_SECS
}

/// Top-level configuration for standalone `gamja-autopilot` (`:8082` API + `:9090` probes/metrics).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotAppConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    #[serde(default = "default_metrics_addr")]
    pub metrics_addr: Option<SocketAddr>,
    #[serde(default)]
    pub controller_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<SecretString>,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_token: Option<SecretString>,
    #[serde(default = "default_event_poll_interval_ms")]
    pub event_poll_interval_ms: u64,
    #[serde(default = "default_drain_timeout_seconds")]
    pub drain_timeout_seconds: u64,
    #[serde(default)]
    pub ai: AutopilotConfig,
}

impl Default for AutopilotAppConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            metrics_addr: default_metrics_addr(),
            controller_endpoints: Vec::new(),
            tls_dir: None,
            join_token: None,
            node_id: default_node_id(),
            api_token: None,
            event_poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            drain_timeout_seconds: DEFAULT_DRAIN_TIMEOUT_SECS,
            ai: AutopilotConfig::default(),
        }
    }
}

impl AutopilotAppConfig {
    /// Load TOML or JSON config from `path`, apply environment overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        let mut raw = Vec::new();
        File::open(path)?
            .take((MAX_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::InvalidArgument(
                "gamja-autopilot config exceeds 128 KiB",
            ));
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::InvalidArgument("gamja-autopilot config must be UTF-8"))?;
        let mut cfg = Self::parse_str(text)?;
        if let Some(dir) = &mut cfg.tls_dir
            && !dir.is_absolute()
        {
            let base = path.parent().unwrap_or_else(|| Path::new("."));
            *dir = base.join(&*dir);
        }
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse TOML or JSON config string without applying env overrides.
    pub fn parse_str(text: &str) -> Result<Self> {
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') {
            serde_json::from_str(trimmed)
                .map_err(|_| Error::InvalidArgument("invalid gamja-autopilot JSON config"))
        } else {
            toml::from_str(text)
                .map_err(|_| Error::InvalidArgument("invalid gamja-autopilot TOML config"))
        }
    }

    /// Load configuration purely from process environment variables.
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    /// Deterministic environment-based loader for unit tests.
    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut cfg = Self::default();
        cfg.apply_env_with(get)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Apply environment variable overrides onto an existing configuration.
    pub fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_LISTEN_ADDR")
            .or_else(|| non_empty(&get, "GAMJA_AUTOPILOT_BIND"))
        {
            self.listen_addr = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_LISTEN_ADDR"))?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_METRICS_ADDR")
            .or_else(|| non_empty(&get, "GAMJA_METRICS_BIND"))
        {
            self.metrics_addr = if matches!(v.as_str(), "off" | "none" | "disabled") {
                None
            } else {
                Some(
                    v.parse()
                        .map_err(|_| Error::InvalidArgument("invalid GAMJA_METRICS_BIND"))?,
                )
            };
        }
        if let Some(v) = non_empty(&get, "GAMJA_CONTROLLER") {
            self.controller_endpoints = v
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_TLS_DIR")
            .or_else(|| non_empty(&get, "GAMJA_PKI_DIR"))
            .or_else(|| non_empty(&get, "GAMJA_TLS_DIR"))
        {
            self.tls_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_JOIN_TOKEN") {
            self.join_token = Some(SecretString::new(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_NODE_ID").or_else(|| non_empty(&get, "HOSTNAME")) {
            self.node_id = v;
        }
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_API_TOKEN") {
            self.api_token = Some(SecretString::new(v));
        }
        if let Some(v) = non_empty(&get, "GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS") {
            self.event_poll_interval_ms = v.parse().map_err(|_| {
                Error::InvalidArgument("invalid GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS")
            })?;
        }
        if let Some(v) = non_empty(&get, "GAMJA_DRAIN_TIMEOUT_SECS") {
            self.drain_timeout_seconds = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_DRAIN_TIMEOUT_SECS"))?;
        }
        apply_ai_env(&mut self.ai, &get)?;
        Ok(())
    }

    /// Validate all configuration invariants before starting listeners or background tasks.
    pub fn validate(&self) -> Result<()> {
        if self.event_poll_interval_ms == 0 || self.event_poll_interval_ms > 3_600_000 {
            return Err(Error::InvalidArgument(
                "autopilot event_poll_interval_ms must be in 1..=3600000",
            ));
        }
        if !(1..=600).contains(&self.drain_timeout_seconds) {
            return Err(Error::InvalidArgument(
                "autopilot drain_timeout_seconds must be in 1..=600",
            ));
        }
        validate_node_id(&self.node_id)?;
        if self.api_token.as_ref().is_some_and(SecretString::is_empty) {
            return Err(Error::InvalidArgument(
                "autopilot api_token must not be empty when set",
            ));
        }
        if let Some(metrics) = self.metrics_addr
            && metrics.port() != 0
            && self.listen_addr.port() != 0
            && metrics.port() == self.listen_addr.port()
            && (metrics.ip() == self.listen_addr.ip()
                || metrics.ip().is_unspecified()
                || self.listen_addr.ip().is_unspecified())
        {
            return Err(Error::InvalidArgument(
                "autopilot listen_addr and metrics_addr cannot share a port",
            ));
        }
        for endpoint in &self.controller_endpoints {
            validate_https_endpoint(endpoint)?;
        }
        if let Some(dir) = &self.tls_dir
            && dir.as_os_str().is_empty()
        {
            return Err(Error::InvalidArgument(
                "autopilot tls_dir must not be empty",
            ));
        }
        if let Some(token) = &self.join_token {
            if self.controller_endpoints.is_empty() {
                return Err(Error::InvalidArgument(
                    "join_token requires at least one controller_endpoints entry",
                ));
            }
            JoinToken::parse(token.expose_secret())?;
        }
        self.ai
            .validate()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration"))?;
        Ok(())
    }

    /// Build a `transport::BootstrapConfig` when `controller_endpoints` are configured.
    pub fn build_bootstrap_config(&self) -> Result<Option<BootstrapConfig>> {
        if self.controller_endpoints.is_empty() {
            return Ok(None);
        }
        let pki_dir = self
            .tls_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR));
        let normalized_seeds = self
            .controller_endpoints
            .iter()
            .map(|s| s.trim().trim_end_matches('/').to_owned())
            .collect();
        Ok(Some(BootstrapConfig {
            mode: BootstrapMode::Cluster {
                controller_seeds: normalized_seeds,
                join_token: self
                    .join_token
                    .as_ref()
                    .map(|t| Zeroizing::new(t.expose_secret().to_owned())),
                pki_dir,
                node_id: self.node_id.clone(),
                dns_names: Vec::new(),
                ip_addrs: Vec::new(),
                renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
                discover_wait_ms: 10_000,
                background_poll_interval: Duration::from_secs(5),
            },
        }))
    }
}

fn apply_ai_env(cfg: &mut AutopilotConfig, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
    let mut provider_changed = false;
    if let Some(raw_provider) = non_empty(get, "GAMJA_AI_PROVIDER") {
        let parsed = match raw_provider.to_ascii_lowercase().as_str() {
            "openrouter" => LlmProvider::OpenRouter,
            "openai_compat" | "openai-compat" | "openai" | "ollama" | "vllm" => {
                LlmProvider::OpenAiCompat
            }
            _ => return Err(Error::InvalidArgument("unsupported GAMJA_AI_PROVIDER")),
        };
        provider_changed = cfg.provider != parsed;
        cfg.provider = parsed;
    }

    if let Some(base_url) = non_empty(get, "GAMJA_AI_BASE_URL") {
        cfg.base_url = base_url;
    } else if provider_changed {
        cfg.base_url = match cfg.provider {
            LlmProvider::OpenAiCompat => DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned(),
            LlmProvider::OpenRouter => DEFAULT_OPENROUTER_BASE_URL.to_owned(),
        };
    }

    if let Some(fast) = non_empty(get, "GAMJA_AI_FAST_MODEL") {
        cfg.fast_model = fast;
    } else if cfg.fast_model.trim().is_empty() {
        cfg.fast_model = DEFAULT_FAST_MODEL.to_owned();
    }

    if let Some(deep) = non_empty(get, "GAMJA_AI_DEEP_MODEL") {
        cfg.deep_model = deep;
    } else if cfg.deep_model.trim().is_empty() {
        cfg.deep_model = DEFAULT_DEEP_MODEL.to_owned();
    }

    if let Some(key) = non_empty(get, "GAMJA_AI_API_KEY") {
        cfg.api_key = Some(SecretString::new(key));
    }

    if let Some(local) = non_empty(get, "GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
        cfg.allow_keyless_local = match local.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => {
                return Err(Error::InvalidArgument(
                    "invalid GAMJA_AI_ALLOW_KEYLESS_LOCAL",
                ));
            }
        };
    } else if cfg.provider == LlmProvider::OpenAiCompat
        && cfg.api_key.is_none()
        && is_explicit_local_url(&cfg.base_url)
    {
        cfg.allow_keyless_local = true;
    }

    if let Some(steps) = non_empty(get, "GAMJA_AI_MAX_STEPS") {
        cfg.max_steps = steps
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_MAX_STEPS"))?;
    }
    if let Some(win) = non_empty(get, "GAMJA_AI_COALESCE_WINDOW_SECS") {
        cfg.coalesce_window_secs = win
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_COALESCE_WINDOW_SECS"))?;
    }
    if let Some(timeout) = non_empty(get, "GAMJA_AI_REQUEST_TIMEOUT_SECS") {
        cfg.request_timeout_secs = timeout
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_REQUEST_TIMEOUT_SECS"))?;
    }
    cfg.apply_decision_ai_env(get)
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration"))?;
    Ok(())
}

fn validate_https_endpoint(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|_| Error::InvalidArgument("invalid controller_endpoints URL"))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() || !parsed.username().is_empty() {
        return Err(Error::InvalidArgument(
            "controller_endpoints must be https:// origins with a host",
        ));
    }
    Ok(())
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}
