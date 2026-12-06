//! Configuration for standalone `gamja-autopilot` (TOML + env overrides).

use autopilot::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, DEFAULT_REPLICA_LEASE_TTL_MS, LlmProvider, SecretString,
    is_explicit_local_url,
};
use contracts::validation::{MAX_CONFIG_BYTES, MAX_IDENTIFIER_BYTES, trim_non_empty_max_len};
use gateway_kit::{
    EnvReader, check_distinct_port, default_metrics_bind, loopback_addr, parse_bool_env,
    resolve_relative_path,
};
use model::{Error, Result, env};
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

const fn default_replica_lease_ttl_ms() -> u64 {
    DEFAULT_REPLICA_LEASE_TTL_MS
}

const DEFAULT_INGEST_PRINCIPAL: &str = "autopilot-ingest";
const DEFAULT_OPERATOR_PRINCIPAL: &str = "autopilot-operator";

/// Role-scoped bearer token credential paired with its immutable audited principal identity.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotTokenConfig {
    pub secret: SecretString,
    pub principal: String,
}

impl AutopilotTokenConfig {
    pub fn new(secret: impl Into<String>, principal: impl Into<String>) -> Self {
        Self {
            secret: SecretString::new(secret),
            principal: principal.into(),
        }
    }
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
    pub state_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<SecretString>,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_token: Option<AutopilotTokenConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_token: Option<AutopilotTokenConfig>,
    #[serde(default = "default_event_poll_interval_ms")]
    pub event_poll_interval_ms: u64,
    #[serde(default = "default_drain_timeout_seconds")]
    pub drain_timeout_seconds: u64,
    #[serde(default = "default_replica_lease_ttl_ms")]
    pub replica_lease_ttl_ms: u64,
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
            state_dir: None,
            join_token: None,
            node_id: default_node_id(),
            ingest_token: None,
            operator_token: None,
            event_poll_interval_ms: DEFAULT_POLL_INTERVAL_MS,
            drain_timeout_seconds: DEFAULT_DRAIN_TIMEOUT_SECS,
            replica_lease_ttl_ms: DEFAULT_REPLICA_LEASE_TTL_MS,
            ai: AutopilotConfig::default(),
        }
    }
}

impl AutopilotAppConfig {
    /// Load TOML config from `path`, apply environment overrides, and validate.
    pub fn read(path: &Path) -> Result<Self> {
        let text = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        let mut cfg = Self::parse_str(&text)?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        if let Some(dir) = &mut cfg.tls_dir {
            resolve_relative_path(base, dir);
        }
        if let Some(dir) = &mut cfg.state_dir {
            resolve_relative_path(base, dir);
        }
        cfg.apply_env_with(|k| std::env::var(k).ok())?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse TOML config string without applying env overrides.
    pub fn parse_str(text: &str) -> Result<Self> {
        toml::from_str(text)
            .map_err(|e| Error::invalid_input("invalid gamja-autopilot TOML config", e))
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
        env.set_parsed(
            env::AUTOPILOT_BIND,
            &mut self.listen_addr,
            "invalid GAMJA_AUTOPILOT_BIND",
        )?;
        env.set_metrics_bind(&mut self.metrics_addr)?;
        env.set_csv_mapped(env::CONTROLLER, &mut self.controller_endpoints, |s| {
            Ok(s.trim_end_matches('/').to_owned())
        })?;
        env.set_opt_path(env::PKI_DIR, &mut self.tls_dir);
        env.set_opt_path("GAMJA_AUTOPILOT_STATE_DIR", &mut self.state_dir);
        if let Some(v) = env.get(env::JOIN_TOKEN) {
            self.join_token = Some(SecretString::new(v));
        }
        env.set_str_any(&[env::NODE_ID, "HOSTNAME"], &mut self.node_id);
        apply_token_env(
            &env,
            env::AUTOPILOT_INGEST_TOKEN,
            env::AUTOPILOT_INGEST_PRINCIPAL,
            DEFAULT_INGEST_PRINCIPAL,
            &mut self.ingest_token,
        );
        apply_token_env(
            &env,
            env::AUTOPILOT_OPERATOR_TOKEN,
            env::AUTOPILOT_OPERATOR_PRINCIPAL,
            DEFAULT_OPERATOR_PRINCIPAL,
            &mut self.operator_token,
        );
        env.set_parsed(
            "GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
            &mut self.event_poll_interval_ms,
            "invalid GAMJA_AUTOPILOT_EVENT_POLL_INTERVAL_MS",
        )?;
        env.set_parsed(
            env::DRAIN_TIMEOUT_SECS,
            &mut self.drain_timeout_seconds,
            "invalid GAMJA_DRAIN_TIMEOUT_SECS",
        )?;
        env.set_parsed(
            "GAMJA_AUTOPILOT_LEASE_TTL_MS",
            &mut self.replica_lease_ttl_ms,
            "invalid GAMJA_AUTOPILOT_LEASE_TTL_MS",
        )?;
        apply_ai_env(&mut self.ai, &env)
    }

    /// Validate all configuration invariants before starting listeners or background tasks.
    pub fn validate(&self) -> Result<()> {
        self.validate_timers_and_network()?;
        self.validate_pki_and_tokens()?;
        self.ai.validate().map_err(|_| {
            Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration".into())
        })?;
        Ok(())
    }

    fn validate_timers_and_network(&self) -> Result<()> {
        if self.event_poll_interval_ms == 0 || self.event_poll_interval_ms > 3_600_000 {
            return Err(Error::InvalidArgument(
                "autopilot event_poll_interval_ms must be in 1..=3600000".into(),
            ));
        }
        if !(1..=600).contains(&self.drain_timeout_seconds) {
            return Err(Error::InvalidArgument(
                "autopilot drain_timeout_seconds must be in 1..=600".into(),
            ));
        }
        if !(50..=300_000).contains(&self.replica_lease_ttl_ms) {
            return Err(Error::InvalidArgument(
                "autopilot replica_lease_ttl_ms must be in 50..=300000".into(),
            ));
        }
        validate_node_id(&self.node_id)?;
        check_distinct_port(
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
        validate_token_config("ingest_token", self.ingest_token.as_ref())?;
        validate_token_config("operator_token", self.operator_token.as_ref())?;
        if let (Some(ingest), Some(operator)) = (&self.ingest_token, &self.operator_token)
            && model::crypto::ct_str_eq(
                ingest.secret.expose_secret(),
                operator.secret.expose_secret(),
            )
        {
            return Err(Error::InvalidArgument(
                "autopilot ingest_token and operator_token secrets must be distinct".into(),
            ));
        }
        if !self.listen_addr.ip().is_loopback()
            && (self.ingest_token.is_none() || self.operator_token.is_none())
        {
            return Err(Error::InvalidArgument(
                "autopilot ingest_token and operator_token are required when listen_addr is non-loopback".into(),
            ));
        }
        if let Some(dir) = &self.tls_dir
            && dir.as_os_str().is_empty()
        {
            return Err(Error::InvalidArgument(
                "autopilot tls_dir must not be empty".into(),
            ));
        }
        if let Some(dir) = &self.state_dir
            && dir.as_os_str().is_empty()
        {
            return Err(Error::InvalidArgument(
                "autopilot state_dir must not be empty".into(),
            ));
        }
        if let Some(token) = &self.join_token {
            if self.controller_endpoints.is_empty() {
                return Err(Error::InvalidArgument(
                    "join_token requires at least one controller_endpoints entry".into(),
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

fn apply_token_env<F: Fn(&str) -> Option<String>>(
    env: &EnvReader<F>,
    token_key: &str,
    principal_key: &str,
    default_principal: &str,
    slot: &mut Option<AutopilotTokenConfig>,
) {
    let secret = env.get(token_key);
    let principal = env.get(principal_key);
    match (secret, principal, slot.as_mut()) {
        (Some(s), Some(p), _) => {
            *slot = Some(AutopilotTokenConfig::new(s, p));
        }
        (Some(s), None, Some(existing)) => {
            existing.secret = SecretString::new(s);
        }
        (Some(s), None, None) => {
            *slot = Some(AutopilotTokenConfig::new(s, default_principal));
        }
        (None, Some(p), Some(existing)) => {
            existing.principal = p;
        }
        (None, _, _) => {}
    }
}

fn validate_token_config(label: &str, cfg: Option<&AutopilotTokenConfig>) -> Result<()> {
    let Some(cfg) = cfg else {
        return Ok(());
    };
    if cfg.secret.is_empty() {
        return Err(Error::InvalidArgument(
            format!("autopilot {label} secret must not be empty").into(),
        ));
    }
    if trim_non_empty_max_len(&cfg.principal, MAX_IDENTIFIER_BYTES).is_none()
        || cfg.principal.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            format!(
                "autopilot {label} principal must be 1..={MAX_IDENTIFIER_BYTES} non-control bytes"
            )
            .into(),
        ));
    }
    Ok(())
}

fn apply_ai_env<F: Fn(&str) -> Option<String>>(
    cfg: &mut AutopilotConfig,
    env: &EnvReader<F>,
) -> Result<()> {
    apply_ai_provider_and_models(cfg, env)?;
    apply_ai_auth_and_limits(cfg, env)?;
    cfg.apply_decision_ai_env(env.getter())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration".into()))?;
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
            _ => {
                return Err(Error::InvalidArgument(
                    "unsupported GAMJA_AI_PROVIDER".into(),
                ));
            }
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
            .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_ALLOW_KEYLESS_LOCAL".into()))?;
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
        .map_err(|_| Error::InvalidArgument("invalid controller_endpoints URL".into()))?;
    if parsed.scheme() != "https" || parsed.host_str().is_none() || !parsed.username().is_empty() {
        return Err(Error::InvalidArgument(
            "controller_endpoints must be https:// origins with a host".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_listen_addr_requires_distinct_ingest_and_operator_tokens() {
        let ingest = AutopilotTokenConfig::new("ap-ingest-prod-1", "alertmanager");
        let operator = AutopilotTokenConfig::new("ap-operator-prod-2", "console-ops");
        for addr in ["0.0.0.0:8082", "[::]:8082", "10.0.0.5:8082"] {
            let missing_both = AutopilotAppConfig {
                listen_addr: addr.parse().unwrap(),
                ingest_token: None,
                operator_token: None,
                ..AutopilotAppConfig::default()
            };
            assert!(
                matches!(missing_both.validate(), Err(Error::InvalidArgument(_))),
                "non-loopback {addr} without tokens must fail closed"
            );

            let missing_operator = AutopilotAppConfig {
                listen_addr: addr.parse().unwrap(),
                ingest_token: Some(ingest.clone()),
                operator_token: None,
                ..AutopilotAppConfig::default()
            };
            assert!(
                matches!(missing_operator.validate(), Err(Error::InvalidArgument(_))),
                "non-loopback {addr} without operator_token must fail closed"
            );

            let empty_tok = AutopilotAppConfig {
                listen_addr: addr.parse().unwrap(),
                ingest_token: Some(AutopilotTokenConfig::new("", "alertmanager")),
                operator_token: Some(operator.clone()),
                ..AutopilotAppConfig::default()
            };
            assert!(
                matches!(empty_tok.validate(), Err(Error::InvalidArgument(_))),
                "non-loopback {addr} with empty ingest_token must fail closed"
            );

            let shared_secret = AutopilotAppConfig {
                listen_addr: addr.parse().unwrap(),
                ingest_token: Some(AutopilotTokenConfig::new("shared-secret", "ingest")),
                operator_token: Some(AutopilotTokenConfig::new("shared-secret", "ops")),
                ..AutopilotAppConfig::default()
            };
            assert!(
                matches!(shared_secret.validate(), Err(Error::InvalidArgument(_))),
                "non-loopback {addr} with identical ingest/operator secrets must fail closed"
            );

            let authed = AutopilotAppConfig {
                listen_addr: addr.parse().unwrap(),
                ingest_token: Some(ingest.clone()),
                operator_token: Some(operator.clone()),
                ..AutopilotAppConfig::default()
            };
            assert!(
                authed.validate().is_ok(),
                "non-loopback {addr} with distinct ingest and operator tokens must validate"
            );
        }

        // Loopback binds remain usable without tokens for local dev.
        for local in ["127.0.0.1:8082", "[::1]:8082"] {
            let cfg = AutopilotAppConfig {
                listen_addr: local.parse().unwrap(),
                ingest_token: None,
                operator_token: None,
                ..AutopilotAppConfig::default()
            };
            assert!(
                cfg.validate().is_ok(),
                "loopback {local} without tokens should remain valid for local dev"
            );
        }
    }
}
