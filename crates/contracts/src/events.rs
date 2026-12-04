//! Canonical CloudEvents 1.0 audit and control-plane event envelope (`unsafe_code` forbidden).

use crate::{secret::SecretString, serde_defaults::default_true};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical CloudEvents specification version emitted and accepted by Gamja.
pub const CLOUD_EVENT_SPEC_VERSION: &str = "1.0";

/// Maximum length of CloudEvents metadata string attributes (`id`, `source`, `type`, `subject`).
pub const MAX_EVENT_FIELD_BYTES: usize = 256;

/// Maximum serialized JSON byte size permitted for a `CloudEvent::data` payload (64 KiB).
pub const MAX_EVENT_DATA_BYTES: usize = 64 * 1024;

/// Severity level attached to a Gamja control-plane [`CloudEvent`].
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EventSeverity {
    #[default]
    Info,
    Warning,
    Critical,
}

impl EventSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for EventSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const fn default_specversion() -> String {
    String::new()
}

/// Canonical CloudEvents 1.0 JSON event envelope for cluster lifecycle, failover, and audit events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudEvent {
    #[serde(default = "default_specversion")]
    pub specversion: String,
    pub id: String,
    pub source: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub time_ms: u64,
    pub subject: String,
    pub severity: EventSeverity,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl CloudEvent {
    /// Construct a validated CloudEvents 1.0 event envelope (`specversion = "1.0"`).
    pub fn new(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time_ms: u64,
        subject: impl Into<String>,
        severity: EventSeverity,
        data: serde_json::Value,
    ) -> Self {
        Self {
            specversion: CLOUD_EVENT_SPEC_VERSION.to_owned(),
            id: id.into(),
            source: source.into(),
            event_type: event_type.into(),
            time_ms,
            subject: subject.into(),
            severity,
            data,
        }
    }

    /// Serialize a typed `data` payload into JSON, construct a [`CloudEvent`],
    /// and validate it fail-closed before returning.
    pub fn from_typed<T: Serialize>(
        id: impl Into<String>,
        source: impl Into<String>,
        event_type: impl Into<String>,
        time_ms: u64,
        subject: impl Into<String>,
        severity: EventSeverity,
        data: &T,
    ) -> Result<Self> {
        let value = serde_json::to_value(data).map_err(|_| {
            Error::InvalidArgument("failed to serialize CloudEvent typed data".into())
        })?;
        let event = Self::new(id, source, event_type, time_ms, subject, severity, value);
        event.validate()?;
        Ok(event)
    }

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

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON string.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON".into()))
    }

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON bytes".into()))
    }

    /// Decode and validate a CloudEvents 1.0 JSON string.
    pub fn from_json(input: &str) -> Result<Self> {
        let event: Self = serde_json::from_str(input)
            .map_err(|_| Error::InvalidArgument("invalid CloudEvent JSON payload".into()))?;
        event.validate()?;
        Ok(event)
    }

    /// Decode and validate a CloudEvents 1.0 JSON byte slice.
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        let event: Self = serde_json::from_slice(input)
            .map_err(|_| Error::InvalidArgument("invalid CloudEvent JSON bytes".into()))?;
        event.validate()?;
        Ok(event)
    }
}

/// Maximum number of patterns permitted in a single [`HookEventFilter`].
pub const MAX_HOOK_FILTER_PATTERNS: usize = 64;

/// Maximum dedup window for hook alert suppression (24 hours).
pub const MAX_HOOK_DEDUP_WINDOW_SECS: u64 = 86_400;

/// Maximum outbox replay batch limit.
pub const MAX_OUTBOX_REPLAY_LIMIT: usize = 4096;

const fn default_outbox_replay_limit() -> usize {
    128
}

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

pub use crate::secret::mask_secret;

/// Supported webhook delivery target formatting presets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookTargetPreset {
    #[default]
    Webhook,
    Slack,
    Discord,
    Teams,
    #[serde(alias = "pagerduty")]
    PagerDuty,
    Opsgenie,
}

impl HookTargetPreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Teams => "teams",
            Self::PagerDuty => "pager_duty",
            Self::Opsgenie => "opsgenie",
        }
    }
}

impl fmt::Display for HookTargetPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Event matching criteria attached to a configured webhook target.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookEventFilter {
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub min_severity: EventSeverity,
    #[serde(default)]
    pub subjects: Vec<String>,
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

/// Publicly inspectable webhook configuration with secret masked (`secret_masked`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookConfig {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_masked: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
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

impl fmt::Display for HookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hook(id={}, name={}, preset={}, enabled={}, secret={})",
            self.id,
            self.name,
            self.preset,
            self.enabled,
            self.secret_masked.as_deref().unwrap_or("<none>")
        )
    }
}

/// Create/update request for registering a webhook target; `Debug` redacts `secret`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookUpsertRequest {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub preset: HookTargetPreset,
    pub url: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub secret: Option<SecretString>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub dedup_window_secs: u64,
    #[serde(default)]
    pub filter: HookEventFilter,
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

    /// Convert to a public [`HookConfig`] with the secret masked.
    pub fn to_masked_config(&self) -> HookConfig {
        HookConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            preset: self.preset,
            url: self.url.clone(),
            secret_masked: self.secret.as_ref().map(|s| mask_secret(s.expose_secret())),
            enabled: self.enabled,
            dedup_window_secs: self.dedup_window_secs,
            filter: self.filter.clone(),
        }
    }
}

/// Delivery lifecycle state for an individual webhook dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDeliveryStatus {
    #[default]
    Pending,
    Delivered,
    Retrying,
    DeadLetter,
}

impl HookDeliveryStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Retrying => "retrying",
            Self::DeadLetter => "dead_letter",
        }
    }
}

impl fmt::Display for HookDeliveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-delivery status record tracked by the hook dispatcher.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDeliveryRecord {
    pub delivery_id: String,
    pub hook_id: String,
    pub event_id: String,
    pub event_type: String,
    pub status: HookDeliveryStatus,
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub updated_at_ms: u64,
}

/// Dead-letter queue entry captured after bounded hook delivery retries are exhausted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDlqEntry {
    pub entry_id: String,
    pub hook_id: String,
    pub event: CloudEvent,
    pub attempts: u32,
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_http_status: Option<u16>,
    pub failed_at_ms: u64,
}

/// Sequenced transactional outbox record pairing a monotonically increasing sequence with an event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxEventRecord {
    pub seq: u64,
    pub event: CloudEvent,
    pub created_at_ms: u64,
}

impl OutboxEventRecord {
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(Error::InvalidArgument("outbox seq must be >= 1".into()));
        }
        self.event.validate()
    }
}

/// Bounded request to replay events from the transactional outbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxReplayRequest {
    #[serde(default)]
    pub from_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_id: Option<String>,
    #[serde(default = "default_outbox_replay_limit")]
    pub limit: usize,
}

impl Default for OutboxReplayRequest {
    fn default() -> Self {
        Self {
            from_seq: 0,
            to_seq: None,
            hook_id: None,
            limit: default_outbox_replay_limit(),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cloudevent_hook_and_outbox_validation_and_redaction() -> Result<()> {
        let ev = CloudEvent::new(
            "evt-0001",
            "gamja-controller/ctrl-1",
            "io.gamja.node.state_changed",
            1_700_000_000_000,
            "node-a",
            EventSeverity::Warning,
            json!({"from": "active", "to": "degraded"}),
        );
        let enc = ev.to_json()?;
        let val: serde_json::Value = serde_json::from_str(&enc).unwrap();
        assert_eq!(
            (&val["specversion"], &val["type"], &val["severity"]),
            (
                &json!("1.0"),
                &json!("io.gamja.node.state_changed"),
                &json!("warning")
            )
        );
        assert_eq!(CloudEvent::from_json(&enc)?, ev);
        assert_eq!(CloudEvent::from_json_bytes(&ev.to_json_bytes()?)?, ev);
        assert!(CloudEvent::from_json(r#"{"id":"1","source":"s","type":"t","time_ms":1,"subject":"sub","severity":"info"}"#).is_err());

        for mutate in [
            (|e: &mut CloudEvent| e.specversion = "0.3".into()) as fn(&mut CloudEvent),
            |e| e.id.clear(),
            |e| e.source.clear(),
            |e| e.event_type.clear(),
            |e| e.data = json!({"blob": "x".repeat(MAX_EVENT_DATA_BYTES + 1)}),
        ] {
            let mut bad = ev.clone();
            mutate(&mut bad);
            assert!(bad.validate().is_err());
        }

        assert_eq!(
            (
                mask_secret(""),
                mask_secret("abc"),
                mask_secret("super-secret-token-1234")
            ),
            ("".into(), "****".into(), "****1234".into())
        );
        let req = HookUpsertRequest {
            id: "slack-alerts".into(),
            name: "Cluster Alerts".into(),
            preset: HookTargetPreset::Slack,
            url: "https://hooks.slack.com/services/T00/B00/XXX".into(),
            secret: Some("whsec_very_secret_9876".into()),
            enabled: true,
            dedup_window_secs: 60,
            filter: HookEventFilter {
                event_types: vec!["io.gamja.node.*".into()],
                min_severity: EventSeverity::Warning,
                subjects: vec![],
            },
        };
        req.validate()?;
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("whsec_very_secret_9876") && dbg.contains("[REDACTED]"));
        let cfg = req.to_masked_config();
        cfg.validate()?;
        assert_eq!(cfg.secret_masked.as_deref(), Some("****9876"));
        assert!(!cfg.to_string().contains("whsec_very_secret_9876"));

        OutboxEventRecord {
            seq: 1,
            event: ev,
            created_at_ms: 1000,
        }
        .validate()?;
        OutboxReplayRequest {
            from_seq: 1,
            to_seq: Some(10),
            hook_id: Some("hook-1".into()),
            limit: 100,
        }
        .validate()?;
        assert!(
            OutboxReplayRequest {
                from_seq: 10,
                to_seq: Some(5),
                ..Default::default()
            }
            .validate()
            .is_err()
        );

        #[derive(Serialize)]
        struct TypedPayload<'a> {
            node: &'a str,
            count: u32,
        }
        let typed = CloudEvent::from_typed(
            "evt-typed",
            "gamja-pool/sealer",
            "placement.scheme_upgraded",
            1234,
            "tier2",
            EventSeverity::Info,
            &TypedPayload {
                node: "n1",
                count: 3,
            },
        )?;
        assert_eq!(typed.data["node"], json!("n1"));
        assert_eq!(typed.data["count"], json!(3));
        Ok(())
    }

    #[test]
    fn hook_url_validation_rejects_ssrf_and_requires_opt_in_for_loopback() {
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/hook",
            "https://127.0.0.1/hook",
            "https://10.0.0.1/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://0x7f000001/hook",
            "https://user:pass@example.com/hook",
            "http://hooks.example.com/webhook",
        ] {
            let req = HookUpsertRequest {
                id: "ssrf-check".into(),
                name: "SSRF Check".into(),
                preset: HookTargetPreset::Webhook,
                url: bad.into(),
                secret: None,
                enabled: true,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
            };
            assert!(
                req.validate().is_err(),
                "default validate must reject {bad}"
            );
            assert!(
                validate_hook_url(bad).is_err(),
                "validate_hook_url must reject {bad}"
            );
        }

        let loopback_req = HookUpsertRequest {
            id: "local-dev".into(),
            name: "Local".into(),
            preset: HookTargetPreset::Webhook,
            url: "http://127.0.0.1:9999/hook".into(),
            secret: None,
            enabled: true,
            dedup_window_secs: 0,
            filter: HookEventFilter::default(),
        };
        assert!(loopback_req.validate().is_err());
        assert!(loopback_req.validate_with_loopback(true).is_ok());
        assert!(
            validate_hook_url_with_loopback("http://169.254.169.254/latest/meta-data/", true)
                .is_err()
        );
    }
}
