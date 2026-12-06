#![forbid(unsafe_code)]
//! Webhook delivery, event routing, preset formatting, circuit breaking, DLQ, and HMAC signing.

pub mod circuit;
pub mod engine;
pub mod error;
pub mod format;
pub mod secret;

pub use circuit::{CircuitBreaker, CircuitBreakerConfig, CircuitState};
pub use engine::{
    HookDispatchReport, HookDispatcher, HookDispatcherConfig, HookEngine, wildcard_match,
};
pub use error::{HookError, Result};
pub use format::{
    DiscordFormatter, OpsgenieFormatter, PagerDutyFormatter, SlackFormatter, TargetFormatter,
    TeamsFormatter, WebhookFormatter, derive_dedup_key, format_hook_payload,
    format_hook_payload_with_secret, formatter_for, resolve_pagerduty_routing_key,
};
pub use secret::{GAMJA_SIGNATURE_HEADER, HookSecret, sign_hmac_sha256, verify_hmac_sha256};
