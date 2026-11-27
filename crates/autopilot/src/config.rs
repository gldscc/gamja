//! Configuration and zeroized credential handling for Gamja Autopilot.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

/// Default fast triage model for OpenRouter / OpenAI-compatible routing.
pub const DEFAULT_FAST_MODEL: &str = "google/gemini-2.5-flash";

/// Default deep RCA escalation model for OpenRouter / OpenAI-compatible routing.
pub const DEFAULT_DEEP_MODEL: &str = "anthropic/claude-sonnet-4";

/// Hard upper bound on autonomous agent tool-use steps per ticket or operator query.
pub const MAX_AGENT_STEPS: usize = 8;

/// Default incident coalescing window in seconds.
pub const DEFAULT_COALESCE_WINDOW_SECS: u64 = 60;

/// Default OpenRouter API base URL.
pub const DEFAULT_OPENROUTER_BASE_URL: &str = "https://openrouter.ai/api/v1";

/// Default local OpenAI-compatible (Ollama/vLLM) API base URL.
pub const DEFAULT_OPENAI_COMPAT_BASE_URL: &str = "http://127.0.0.1:11434/v1";

/// Default HTTP request timeout in seconds.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;

/// Supported LLM API providers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    #[default]
    OpenRouter,
    OpenAiCompat,
}

/// Execution mode derived from [`AutopilotConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutopilotExecutionMode {
    /// No LLM network traffic or background polling is permitted.
    Disabled,
    /// Outbound LLM calls are enabled against the configured provider endpoint.
    Enabled,
}

/// Heap-backed secret string that zeroizes its contents on drop and redacts `Debug`/`Display`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

const fn default_max_steps() -> usize {
    MAX_AGENT_STEPS
}

const fn default_coalesce_window_secs() -> u64 {
    DEFAULT_COALESCE_WINDOW_SECS
}

const fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

fn default_fast_model() -> String {
    DEFAULT_FAST_MODEL.to_owned()
}

fn default_deep_model() -> String {
    DEFAULT_DEEP_MODEL.to_owned()
}

fn default_base_url() -> String {
    DEFAULT_OPENROUTER_BASE_URL.to_owned()
}

/// Configuration for the console-only AI Ops Harness (`crates/autopilot`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotConfig {
    #[serde(default)]
    pub provider: LlmProvider,
    #[serde(default)]
    pub api_key: Option<SecretString>,
    #[serde(default = "default_base_url")]
    pub base_url: String,
    #[serde(default = "default_fast_model")]
    pub fast_model: String,
    #[serde(default = "default_deep_model")]
    pub deep_model: String,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_coalesce_window_secs")]
    pub coalesce_window_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default)]
    pub http_referer: Option<String>,
    #[serde(default)]
    pub x_title: Option<String>,
    /// Must be `true` when using `OpenAiCompat` with a key-less local Ollama/vLLM URL.
    #[serde(default)]
    pub allow_keyless_local: bool,
}

impl Default for AutopilotConfig {
    fn default() -> Self {
        Self {
            provider: LlmProvider::OpenRouter,
            api_key: None,
            base_url: DEFAULT_OPENROUTER_BASE_URL.to_owned(),
            fast_model: DEFAULT_FAST_MODEL.to_owned(),
            deep_model: DEFAULT_DEEP_MODEL.to_owned(),
            max_steps: MAX_AGENT_STEPS,
            coalesce_window_secs: DEFAULT_COALESCE_WINDOW_SECS,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
            http_referer: Some("https://gamja.local".to_owned()),
            x_title: Some("Gamja Autopilot".to_owned()),
            allow_keyless_local: false,
        }
    }
}

impl AutopilotConfig {
    /// Returns `true` if `api_key` is present and non-empty, or if `OpenAiCompat` is
    /// explicitly configured with a local loopback URL (Ollama/vLLM) and `allow_keyless_local`.
    pub fn is_llm_enabled(&self) -> bool {
        if self.api_key.as_ref().is_some_and(|k| !k.is_empty()) {
            return true;
        }
        self.provider == LlmProvider::OpenAiCompat
            && self.allow_keyless_local
            && is_explicit_local_url(&self.base_url)
    }

    pub fn execution_mode(&self) -> AutopilotExecutionMode {
        if self.is_llm_enabled() {
            AutopilotExecutionMode::Enabled
        } else {
            AutopilotExecutionMode::Disabled
        }
    }

    pub fn effective_max_steps(&self) -> usize {
        self.max_steps.clamp(1, MAX_AGENT_STEPS)
    }

    pub fn validate(&self) -> Result<(), String> {
        let parsed = Url::parse(self.base_url.trim())
            .map_err(|e| format!("invalid autopilot base_url: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("autopilot base_url scheme must be http or https".to_owned());
        }
        if parsed.host_str().is_none() {
            return Err("autopilot base_url must include a host".to_owned());
        }
        if self.fast_model.trim().is_empty() {
            return Err("autopilot fast_model must not be empty".to_owned());
        }
        if self.deep_model.trim().is_empty() {
            return Err("autopilot deep_model must not be empty".to_owned());
        }
        if self.max_steps == 0 || self.max_steps > MAX_AGENT_STEPS {
            return Err(format!(
                "autopilot max_steps must be in 1..={MAX_AGENT_STEPS}"
            ));
        }
        if self.coalesce_window_secs == 0 {
            return Err("autopilot coalesce_window_secs must be > 0".to_owned());
        }
        if self.request_timeout_secs == 0 {
            return Err("autopilot request_timeout_secs must be > 0".to_owned());
        }
        if self.allow_keyless_local
            && (self.provider != LlmProvider::OpenAiCompat
                || !is_explicit_local_url(&self.base_url))
        {
            return Err(
                "allow_keyless_local requires OpenAiCompat with a loopback base_url".to_owned(),
            );
        }
        Ok(())
    }
}

/// Returns `true` only when `raw_url` parses as HTTP/HTTPS targeting localhost / loopback.
pub fn is_explicit_local_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_disabled_and_redacts_secret_debug() {
        let cfg = AutopilotConfig::default();
        assert_eq!(cfg.execution_mode(), AutopilotExecutionMode::Disabled);
        assert!(!cfg.is_llm_enabled());
        assert_eq!(cfg.fast_model, "google/gemini-2.5-flash");
        assert_eq!(cfg.deep_model, "anthropic/claude-sonnet-4");
        assert_eq!(cfg.max_steps, 8);
        assert_eq!(cfg.coalesce_window_secs, 60);
        assert!(cfg.validate().is_ok());

        let secret = SecretString::new("sk-or-v1-secret-value");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"[REDACTED]\"");
    }

    #[test]
    fn keyless_local_ollama_requires_explicit_local_url_and_flag() {
        let mut cfg = AutopilotConfig {
            provider: LlmProvider::OpenAiCompat,
            api_key: None,
            base_url: DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned(),
            allow_keyless_local: false,
            ..AutopilotConfig::default()
        };
        assert!(!cfg.is_llm_enabled());

        cfg.allow_keyless_local = true;
        assert!(cfg.is_llm_enabled());
        assert!(cfg.validate().is_ok());

        cfg.base_url = "https://remote.example.com/v1".to_owned();
        assert!(!cfg.is_llm_enabled());
        assert!(cfg.validate().is_err());
    }
}
