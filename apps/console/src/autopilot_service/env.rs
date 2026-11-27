//! Environment variable parsing for [`AutopilotConfig`].

use autopilot::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, LlmProvider, SecretString, is_explicit_local_url,
};
use model::{Error, Result};

/// Read [`AutopilotConfig`] from environment variables without making any network calls.
pub fn autopilot_config_from_env() -> Result<AutopilotConfig> {
    autopilot_config_from_env_with(|k| std::env::var(k).ok())
}

/// Deterministic helper for building [`AutopilotConfig`] from a lookup function.
pub fn autopilot_config_from_env_with(
    get: impl Fn(&str) -> Option<String>,
) -> Result<AutopilotConfig> {
    let mut cfg = AutopilotConfig::default();

    if let Some(raw_provider) = non_empty(&get, "GAMJA_AI_PROVIDER") {
        cfg.provider = match raw_provider.to_ascii_lowercase().as_str() {
            "openrouter" => LlmProvider::OpenRouter,
            "openai_compat" | "openai-compat" | "openai" | "ollama" | "vllm" => {
                LlmProvider::OpenAiCompat
            }
            _ => return Err(Error::InvalidArgument("unsupported GAMJA_AI_PROVIDER")),
        };
    }

    if let Some(base_url) = non_empty(&get, "GAMJA_AI_BASE_URL") {
        cfg.base_url = base_url;
    } else if cfg.provider == LlmProvider::OpenAiCompat {
        cfg.base_url = DEFAULT_OPENAI_COMPAT_BASE_URL.to_owned();
    } else {
        cfg.base_url = DEFAULT_OPENROUTER_BASE_URL.to_owned();
    }

    if let Some(fast) = non_empty(&get, "GAMJA_AI_FAST_MODEL") {
        cfg.fast_model = fast;
    } else {
        cfg.fast_model = DEFAULT_FAST_MODEL.to_owned();
    }

    if let Some(deep) = non_empty(&get, "GAMJA_AI_DEEP_MODEL") {
        cfg.deep_model = deep;
    } else {
        cfg.deep_model = DEFAULT_DEEP_MODEL.to_owned();
    }

    if let Some(key) = non_empty(&get, "GAMJA_AI_API_KEY") {
        cfg.api_key = Some(SecretString::new(key));
    }

    if let Some(local) = non_empty(&get, "GAMJA_AI_ALLOW_KEYLESS_LOCAL") {
        cfg.allow_keyless_local = matches!(
            local.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    } else if cfg.provider == LlmProvider::OpenAiCompat
        && cfg.api_key.is_none()
        && is_explicit_local_url(&cfg.base_url)
    {
        cfg.allow_keyless_local = true;
    }

    cfg.validate()
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_AI_* autopilot configuration"))?;
    Ok(cfg)
}

fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}
