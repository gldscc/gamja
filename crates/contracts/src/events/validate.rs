//! Fail-closed validation rules for CloudEvents, webhook configs/URLs, and outbox requests.

use super::types::{
    CLOUD_EVENT_SPEC_VERSION, CloudEvent, HookConfig, HookEventFilter, HookUpsertRequest,
    MAX_EVENT_DATA_BYTES, MAX_EVENT_FIELD_BYTES, MAX_HOOK_DEDUP_WINDOW_SECS,
    MAX_HOOK_FILTER_PATTERNS, MAX_OUTBOX_REPLAY_LIMIT, OutboxEventRecord, OutboxReplayRequest,
};
use model::{Error, Result};

fn validate_hook_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid hook identifier".into()));
    }
    Ok(())
}

/// Validate a webhook target URL against SSRF vectors (loopback disallowed by default).
pub fn validate_hook_url(url: &str) -> Result<()> {
    validate_hook_url_with_loopback(url, false)
}

/// Validate a webhook target URL against SSRF vectors, permitting loopback only when
/// `allow_loopback` is explicitly enabled for local development or mock tests.
pub fn validate_hook_url_with_loopback(url: &str, allow_loopback: bool) -> Result<()> {
    crate::ssrf::validate_external_url(url, allow_loopback)
}

impl CloudEvent {
    pub fn validate(&self) -> Result<()> {
        if self.specversion != CLOUD_EVENT_SPEC_VERSION {
            return Err(Error::InvalidArgument(
                "CloudEvent specversion must be \"1.0\"".into(),
            ));
        }
        if self.id.is_empty() || self.id.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent id".into()));
        }
        if self.source.is_empty() || self.source.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent source".into()));
        }
        if self.event_type.is_empty() || self.event_type.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent type".into()));
        }
        if self.subject.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument(
                "CloudEvent subject exceeds max len".into(),
            ));
        }
        let data_bytes = serde_json::to_vec(&self.data)
            .map_err(|_| Error::InvalidArgument("failed to serialize CloudEvent data".into()))?;
        if data_bytes.len() > MAX_EVENT_DATA_BYTES {
            return Err(Error::InvalidArgument(
                "CloudEvent data exceeds 64 KiB cap".into(),
            ));
        }
        Ok(())
    }
}

impl HookEventFilter {
    pub fn validate(&self) -> Result<()> {
        if self.event_types.len() > MAX_HOOK_FILTER_PATTERNS
            || self.subjects.len() > MAX_HOOK_FILTER_PATTERNS
        {
            return Err(Error::InvalidArgument(
                "hook filter exceeds maximum pattern count".into(),
            ));
        }
        for pat in self.event_types.iter().chain(&self.subjects) {
            if pat.is_empty() || pat.len() > MAX_EVENT_FIELD_BYTES {
                return Err(Error::InvalidArgument("invalid hook filter pattern".into()));
            }
        }
        Ok(())
    }
}

impl HookConfig {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_loopback(false)
    }

    pub fn validate_with_loopback(&self, allow_loopback: bool) -> Result<()> {
        validate_hook_id(&self.id)?;
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(Error::InvalidArgument("invalid hook name".into()));
        }
        validate_hook_url_with_loopback(&self.url, allow_loopback)?;
        if self.dedup_window_secs > MAX_HOOK_DEDUP_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "hook dedup_window_secs exceeds 24h cap".into(),
            ));
        }
        if let Some(masked) = &self.secret_masked
            && masked.len() > 128
        {
            return Err(Error::InvalidArgument(
                "invalid secret_masked length".into(),
            ));
        }
        self.filter.validate()
    }
}

impl HookUpsertRequest {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_loopback(false)
    }

    pub fn validate_with_loopback(&self, allow_loopback: bool) -> Result<()> {
        validate_hook_id(&self.id)?;
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(Error::InvalidArgument("invalid hook name".into()));
        }
        validate_hook_url_with_loopback(&self.url, allow_loopback)?;
        if let Some(secret) = &self.secret
            && (secret.expose_secret().is_empty() || secret.len() > 1024)
        {
            return Err(Error::InvalidArgument("invalid hook secret length".into()));
        }
        if self.dedup_window_secs > MAX_HOOK_DEDUP_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "hook dedup_window_secs exceeds 24h cap".into(),
            ));
        }
        self.filter.validate()
    }
}

impl OutboxEventRecord {
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(Error::InvalidArgument("outbox seq must be >= 1".into()));
        }
        self.event.validate()
    }
}

impl OutboxReplayRequest {
    pub fn validate(&self) -> Result<()> {
        if self.limit == 0 || self.limit > MAX_OUTBOX_REPLAY_LIMIT {
            return Err(Error::InvalidArgument(
                "outbox replay limit must be within 1..=4096".into(),
            ));
        }
        if let Some(to_seq) = self.to_seq
            && to_seq < self.from_seq
        {
            return Err(Error::InvalidArgument(
                "outbox replay to_seq must be >= from_seq".into(),
            ));
        }
        if let Some(hook_id) = &self.hook_id {
            validate_hook_id(hook_id)?;
        }
        Ok(())
    }
}
