//! Canonical CloudEvents 1.0 audit and control-plane event envelope (`unsafe_code` forbidden).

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

    pub fn validate(&self) -> Result<()> {
        if self.specversion != CLOUD_EVENT_SPEC_VERSION {
            return Err(Error::InvalidArgument(
                "CloudEvent specversion must be \"1.0\"",
            ));
        }
        if self.id.is_empty() || self.id.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent id"));
        }
        if self.source.is_empty() || self.source.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent source"));
        }
        if self.event_type.is_empty() || self.event_type.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("invalid CloudEvent type"));
        }
        if self.subject.len() > MAX_EVENT_FIELD_BYTES {
            return Err(Error::InvalidArgument("CloudEvent subject exceeds max len"));
        }
        let data_bytes = serde_json::to_vec(&self.data)
            .map_err(|_| Error::InvalidArgument("failed to serialize CloudEvent data"))?;
        if data_bytes.len() > MAX_EVENT_DATA_BYTES {
            return Err(Error::InvalidArgument("CloudEvent data exceeds 64 KiB cap"));
        }
        Ok(())
    }

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON string.
    pub fn to_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON"))
    }

    /// Validate and encode this event into canonical CloudEvents 1.0 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self)
            .map_err(|_| Error::InvalidArgument("failed to encode CloudEvent JSON bytes"))
    }

    /// Decode and validate a CloudEvents 1.0 JSON string.
    pub fn from_json(input: &str) -> Result<Self> {
        let event: Self = serde_json::from_str(input)
            .map_err(|_| Error::InvalidArgument("invalid CloudEvent JSON payload"))?;
        event.validate()?;
        Ok(event)
    }

    /// Decode and validate a CloudEvents 1.0 JSON byte slice.
    pub fn from_json_bytes(input: &[u8]) -> Result<Self> {
        let event: Self = serde_json::from_slice(input)
            .map_err(|_| Error::InvalidArgument("invalid CloudEvent JSON bytes"))?;
        event.validate()?;
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cloudevent_roundtrip_and_validation() -> Result<()> {
        let event = CloudEvent::new(
            "evt-0001",
            "gamja-controller/ctrl-1",
            "io.gamja.node.state_changed",
            1_700_000_000_000,
            "node-a",
            EventSeverity::Warning,
            json!({"from": "active", "to": "degraded"}),
        );
        let encoded = event.to_json()?;
        let parsed_val: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed_val["specversion"], "1.0");
        assert_eq!(parsed_val["type"], "io.gamja.node.state_changed");
        assert_eq!(parsed_val["severity"], "warning");

        let decoded = CloudEvent::from_json(&encoded)?;
        assert_eq!(decoded, event);
        assert_eq!(CloudEvent::from_json_bytes(&event.to_json_bytes()?)?, event);

        let mut bad_ver = event.clone();
        bad_ver.specversion = "0.3".into();
        assert!(bad_ver.validate().is_err());

        let mut empty_id = event.clone();
        empty_id.id.clear();
        assert!(empty_id.validate().is_err());

        let mut empty_source = event.clone();
        empty_source.source.clear();
        assert!(empty_source.validate().is_err());

        let mut empty_type = event.clone();
        empty_type.event_type.clear();
        assert!(empty_type.validate().is_err());

        let mut oversized_data = event;
        oversized_data.data = json!({"blob": "x".repeat(MAX_EVENT_DATA_BYTES + 1)});
        assert!(oversized_data.validate().is_err());

        assert!(CloudEvent::from_json(r#"{"id":"1","source":"s","type":"t","time_ms":1,"subject":"sub","severity":"info"}"#).is_err());
        Ok(())
    }
}
