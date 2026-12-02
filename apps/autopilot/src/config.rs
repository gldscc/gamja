//! Configuration for standalone `gamja-autopilot` (TOML/JSON + env overrides).

use autopilot::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, LlmProvider, SecretString, is_explicit_local_url,
};
use contracts::validation::MAX_CONFIG_BYTES;
use gateway_kit::{
    EnvReader, default_metrics_bind, loopback_addr, parse_bool_env, read_bounded_utf8_config,
    resolve_relative_path, validate_distinct_metrics_port,
};
use model::{Error, Result};
use pki::{DEFAULT_RENEW_BEFORE_SECS, JoinToken, validate_node_id};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use transport::{BootstrapConfig, BootstrapMode, DEFAULT_PKI_DIR};
use url::Url;
use zeroize::Zeroizing;

const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;
const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 10;

const fn default_listen_addr() -> SocketAddr {
    loopback_addr(8082)
}

fn default_metrics_addr() -> Option<SocketAddr> {
    default_metrics_bind()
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
        let text = read_bounded_utf8_config(
            path,
            MAX_CONFIG_BYTES,
            "gamja-autopilot config exceeds 256 KiB",
            "gamja-autopilot config must be UTF-8",
        )?;
        let mut cfg = Self::parse_str(&text)?;
        if let Some(dir) = &mut cfg.tls_dir {
            let base = path.parent().unwrap_or_else(|| Path::new("."));
            resolve_relative_path(base, dir);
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
        let env = EnvReader::new(get);
        if let Some(v) = env.get_any(&["GAMJA_AUTOPILOT_LISTEN_ADDR", "GAMJA_AUTOPILOT_BIND"]) {
            self.listen_addr = v
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_LISTEN_ADDR"))?;
        }
        env.set_metrics_bind_keys(
            &["GAMJA_AUTOPILOT_METRICS_ADDR", "GAMJA_METRICS_BIND"],
            &mut self.metrics_addr,
            "invalid GAMJA_METRICS_BIND",
        )?;
        env.set_csv_mapped("GAMJA_CONTROLLER", &mut self.controller_endpoints, |s| {
            Ok(s.trim_end_matches('/').to_owned())
        })?;
        if let Some(v) = env.get_any(&["GAMJA_AUTOPILOT_TLS_DIR", "GAMJA_PKI_DIR", "GAMJA_TLS_DIR"])
        {
            self.tls_dir = Some(PathBuf::from(v));
        }
        if let Some(v) = env.get("GAMJA_JOIN_TOKEN") {
            self.join_token = Some(SecretString::new(v));
        }
        env.set_str_any(&["GAMJA_NODE_ID", "HOSTNAME"], &mut self.node_id);
        if let Some(v) = env.get("GAMJA_AUTOPILOT_API_TOKEN") {
            self.api_token = Some(SecretString::new(v));
        }
        env.set_parsed(
            "GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
            &mut self.event_poll_interval_ms,
            "invalid GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
        )?;
        env.set_parsed(
            "GAMJA_DRAIN_TIMEOUT_SECS",
            &mut self.drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        apply_ai_env(&mut self.ai, &env)
    }

    /// Validate all configuration invariants before starting listeners or background tasks.
    pub fn validate(&self) -> Result<()> {
        self.validate_timers_and_network()?;
        self.validate_pki_and_tokens()?;
        self.ai
            .validate()
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration"))?;
        Ok(())
    }

    fn validate_timers_and_network(&self) -> Result<()> {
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
        validate_distinct_metrics_port(
            self.listen_addr,
            self.metrics_addr,
            "autopilot listen_addr and metrics_addr cannot share a port",
        )?;
        for endpoint in &self.controller_endpoints {
            validate_https_endpoint(endpoint)?;
        }
        Ok(())
    }

    fn validate_pki_and_tokens(&self) -> Result<()> {
        if self.api_token.as_ref().is_some_and(SecretString::is_empty) {
            return Err(Error::InvalidArgument(
                "autopilot api_token must not be empty when set",
            ));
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

fn apply_ai_env<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    apply_ai_provider_and_models(cfg, env)?;
    apply_ai_auth_and_limits(cfg, env)?;
    cfg.apply_decision_ai_env(env.getter())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration"))?;
    Ok(())
}

fn apply_ai_provider_and_models<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    let mut provider_changed = false;
    if let Some(raw_provider) = env.get("GAMJA_AI_PROVIDER") {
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

    if let Some(base_url) = env.get("GAMJA_AI_BASE_URL") {
        cfg.base_url = base_url;
    } else if provider_changed {
        cfg.base_url = match cfg.provider {
            LlmProvider::OpenAiCompat => DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned(),
            LlmProvider::OpenRouter => DEFAULT_OPENROUTER_BASE_URL.to_owned(),
        };
    }

    if let Some(fast) = env.get("GAMJA_AI_FAST_MODEL") {
        cfg.fast_model = fast;
    } else if cfg.fast_model.trim().is_empty() {
        cfg.fast_model = DEFAULT_FAST_MODEL.to_owned();
    }

    if let Some(deep) = env.get("GAMJA_AI_DEEP_MODEL") {
        cfg.deep_model = deep;
    } else if cfg.deep_model.trim().is_empty() {
        cfg.deep_model = DEFAULT_DEEP_MODEL.to_owned();
    }
    Ok(())
}

fn apply_ai_auth_and_limits<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    if let Some(key) = env.get("GAMJA_AI_API_KEY") {
        cfg.api_key = Some(SecretString::new(key));
    }

    if let Some(local) = env.get("GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
        cfg.allow_keyless_local = parse_bool_env(&local)
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_ALLOW_KEYLESS_LOCAL"))?;
    } else if cfg.provider == LlmProvider::OpenAiCompat
        && cfg.api_key.is_none()
        && is_explicit_local_url(&cfg.base_url)
    {
        cfg.allow_keyless_local = true;
    }

    env.set_parsed(
        "GAMJA_AI_MAX_STEPS",
        &mut cfg.max_steps,
        "invalid GAMJA_AI_MAX_STEPS",
    )?;
    env.set_parsed(
        "GAMJA_AI_COALESCE_WINDOW_SECS",
        &mut cfg.coalesce_window_secs,
        "invalid GAMJA_AI_COALESCE_WINDOW_SECS",
    )?;
    env.set_parsed(
        "GAMJA_AI_REQUEST_TIMEOUT_SECS",
        &mut cfg.request_timeout_secs,
        "invalid GAMJA_AI_REQUEST_TIMEOUT_SECS",
    )?;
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
