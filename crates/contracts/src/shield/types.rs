#![forbid(unsafe_code)]
//! Zero-ms Ransomware Entropy Kill-Switch & Immutable WORM Snapshot contracts.

use crate::events::{CloudEvent, EventSeverity};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Canonical CloudEvents 1.0 type emitted when a write burst indicates suspected ransomware encryption.
pub const RANSOMWARE_SUSPECTED_EVENT_TYPE: &str = "io.gamja.security.ransomware_suspected";

/// Canonical HTTP 403 message returned when a quarantined principal attempts a write/mutation/STS call.
pub const QUARANTINED_PRINCIPAL_MESSAGE: &str = "principal quarantined by ransomware shield";

/// Reserved `volume::Store` keyspace prefix for fail-closed WORM lock records (`\x82worm_lock/<lock_id>`).
pub const WORM_LOCK_PREFIX: &[u8] = b"\x82worm_lock/";

/// Maximum identifier byte length for WORM locks, snapshots, incidents, and principals.
pub const MAX_SHIELD_ID_BYTES: usize = 128;

/// Maximum text byte length for scope and reason fields.
pub const MAX_SHIELD_TEXT_BYTES: usize = 512;

/// Maximum number of sample keys attached to a [`RansomwareAlertPayload`].
pub const MAX_SHIELD_SAMPLE_KEYS: usize = 16;

/// Maximum number of entries in `exempt_principals` or `exempt_buckets` on [`ShieldPolicy`].
pub const MAX_SHIELD_EXEMPT_ENTRIES: usize = 256;

/// Maximum WORM retention period in seconds (10 years).
pub const MAX_WORM_RETAIN_SECS: u64 = 10 * 365 * 86_400;

/// Maximum sliding-window duration in seconds (24 hours).
pub const MAX_SHIELD_WINDOW_SECS: u64 = 86_400;

const fn default_true() -> bool {
    true
}

const fn default_compression_ratio_floor() -> f64 {
    0.96
}

const fn default_min_burst_ops() -> u32 {
    32
}

const fn default_min_burst_bytes() -> u64 {
    1024 * 1024
}

const fn default_window_secs() -> u64 {
    30
}

const fn default_worm_retain_secs() -> u64 {
    86_400
}

fn validate_identifier(value: &str, err: &'static str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_SHIELD_ID_BYTES
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

fn validate_path_safe_id(value: &str, err: &'static str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_SHIELD_ID_BYTES
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

fn validate_non_empty_text(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}

/// Configurable policy governing zero-ms ransomware burst detection and automated defense.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_compression_ratio_floor")]
    pub compression_ratio_floor: f64,
    #[serde(default = "default_min_burst_ops")]
    pub min_burst_ops: u32,
    #[serde(default = "default_min_burst_bytes")]
    pub min_burst_bytes: u64,
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,
    #[serde(default = "default_true")]
    pub auto_worm_freeze: bool,
    #[serde(default = "default_true")]
    pub auto_quarantine_principal: bool,
    #[serde(default = "default_worm_retain_secs")]
    pub worm_retain_secs: u64,
    #[serde(default)]
    pub exempt_principals: Vec<String>,
    #[serde(default)]
    pub exempt_buckets: Vec<String>,
}

impl Default for ShieldPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            compression_ratio_floor: default_compression_ratio_floor(),
            min_burst_ops: default_min_burst_ops(),
            min_burst_bytes: default_min_burst_bytes(),
            window_secs: default_window_secs(),
            auto_worm_freeze: true,
            auto_quarantine_principal: true,
            worm_retain_secs: default_worm_retain_secs(),
            exempt_principals: Vec::new(),
            exempt_buckets: Vec::new(),
        }
    }
}

impl ShieldPolicy {
    /// Returns `true` when either `principal` or `bucket` matches an explicit exemption entry.
    pub fn is_exempt(&self, principal: &str, bucket: &str) -> bool {
        self.exempt_principals.iter().any(|p| p == principal)
            || self.exempt_buckets.iter().any(|b| b == bucket)
    }

    /// Validate policy thresholds and bounds.
    pub fn validate(&self) -> Result<()> {
        if !self.compression_ratio_floor.is_finite()
            || self.compression_ratio_floor <= 0.0
            || self.compression_ratio_floor > 1.0
        {
            return Err(Error::InvalidArgument(
                "compression_ratio_floor must be finite within (0.0, 1.0]",
            ));
        }
        if self.min_burst_ops == 0 || self.min_burst_ops > 1_000_000 {
            return Err(Error::InvalidArgument(
                "min_burst_ops must be within 1..=1_000_000",
            ));
        }
        if self.min_burst_bytes == 0 {
            return Err(Error::InvalidArgument("min_burst_bytes must be >= 1"));
        }
        if self.window_secs == 0 || self.window_secs > MAX_SHIELD_WINDOW_SECS {
            return Err(Error::InvalidArgument(
                "window_secs must be within 1..=86400",
            ));
        }
        if self.worm_retain_secs == 0 || self.worm_retain_secs > MAX_WORM_RETAIN_SECS {
            return Err(Error::InvalidArgument(
                "worm_retain_secs must be within 1..=315360000",
            ));
        }
        if self.exempt_principals.len() > MAX_SHIELD_EXEMPT_ENTRIES {
            return Err(Error::InvalidArgument(
                "exempt_principals exceeds max count (256)",
            ));
        }
        for principal in &self.exempt_principals {
            validate_non_empty_text(
                principal,
                MAX_SHIELD_ID_BYTES,
                "invalid exempt_principal in ShieldPolicy",
            )?;
        }
        if self.exempt_buckets.len() > MAX_SHIELD_EXEMPT_ENTRIES {
            return Err(Error::InvalidArgument(
                "exempt_buckets exceeds max count (256)",
            ));
        }
        for bucket in &self.exempt_buckets {
            validate_non_empty_text(bucket, 256, "invalid exempt_bucket in ShieldPolicy")?;
        }
        Ok(())
    }
}

/// Fail-closed immutable WORM retention lock pinned over a pre-infection snapshot or branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WormLockRecord {
    pub lock_id: String,
    pub scope: String,
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    pub base_generation: u64,
    pub retain_until_ms: u64,
    pub sealed_at_ms: u64,
    pub reason: String,
    pub principal_id: String,
    pub sealed_by: String,
}

impl WormLockRecord {
    /// Returns `true` only when `now_ms` has reached or passed `retain_until_ms`.
    pub const fn can_expire_at(&self, now_ms: u64) -> bool {
        now_ms >= self.retain_until_ms
    }

    /// Validate identifier bounds and retention timestamps.
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")?;
        validate_non_empty_text(&self.scope, MAX_SHIELD_TEXT_BYTES, "invalid worm scope")?;
        validate_path_safe_id(&self.snapshot_id, "invalid worm snapshot_id")?;
        if let Some(branch_id) = &self.branch_id {
            crate::branch::BranchId::validate_str(branch_id)?;
        }
        if self.retain_until_ms < self.sealed_at_ms {
            return Err(Error::InvalidArgument(
                "worm retain_until_ms must be >= sealed_at_ms",
            ));
        }
        validate_non_empty_text(&self.reason, MAX_SHIELD_TEXT_BYTES, "invalid worm reason")?;
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid worm principal_id",
        )?;
        validate_non_empty_text(
            &self.sealed_by,
            MAX_SHIELD_ID_BYTES,
            "invalid worm sealed_by",
        )?;
        Ok(())
    }
}

/// Record of an attacker or anomalous principal quarantined by the ransomware shield.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinedPrincipal {
    pub principal_id: String,
    pub reason: String,
    pub incident_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_id: Option<String>,
    pub quarantined_at_ms: u64,
    pub quarantined_by: String,
}

impl QuarantinedPrincipal {
    /// Validate quarantine record bounds.
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined principal_id",
        )?;
        validate_non_empty_text(
            &self.reason,
            MAX_SHIELD_TEXT_BYTES,
            "invalid quarantine reason",
        )?;
        validate_identifier(&self.incident_id, "invalid quarantine incident_id")?;
        if let Some(lock_id) = &self.worm_lock_id {
            validate_path_safe_id(lock_id, "invalid quarantine worm_lock_id")?;
        }
        validate_non_empty_text(
            &self.quarantined_by,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined_by",
        )?;
        Ok(())
    }
}

/// Telemetry alert payload emitted when a principal exhibits a high-entropy incompressible write burst.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RansomwareAlertPayload {
    pub principal_id: String,
    pub bucket: String,
    pub burst_ops: u32,
    pub burst_bytes: u64,
    pub observed_ratio_pct: u32,
    pub window_secs: u64,
    pub pre_infection_generation: u64,
    #[serde(default)]
    pub sample_keys: Vec<String>,
    pub detected_at_ms: u64,
    #[serde(default)]
    pub overwrite_ops: u32,
    #[serde(default)]
    pub delete_ops: u32,
    #[serde(default)]
    pub extension_mutated_ops: u32,
    #[serde(default)]
    pub ransom_note_detected: bool,
}

impl RansomwareAlertPayload {
    /// Returns `true` only when definite destructive ransomware evidence is present:
    /// a ransom note was detected, or extension-mutated writes occurred alongside
    /// destruction of existing objects (`overwrite_ops > 0` or `delete_ops > 0`).
    ///
    /// Normal overwrite bursts (`overwrite_ops > 0`, `delete_ops == 0`,
    /// `extension_mutated_ops == 0`, `!ransom_note_detected`) return `false`.
    pub const fn has_definite_ransomware_signal(&self) -> bool {
        self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0))
    }

    /// Validate payload bounds.
    pub fn validate(&self) -> Result<()> {
        validate_non_empty_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid alert principal_id",
        )?;
        validate_non_empty_text(&self.bucket, 256, "invalid alert bucket")?;
        if self.burst_ops == 0 {
            return Err(Error::InvalidArgument("alert burst_ops must be >= 1"));
        }
        if self.burst_bytes == 0 {
            return Err(Error::InvalidArgument("alert burst_bytes must be >= 1"));
        }
        if self.observed_ratio_pct > 100 {
            return Err(Error::InvalidArgument(
                "alert observed_ratio_pct must be <= 100",
            ));
        }
        if self.window_secs == 0 || self.window_secs > MAX_SHIELD_WINDOW_SECS {
            return Err(Error::InvalidArgument("invalid alert window_secs"));
        }
        if self.sample_keys.len() > MAX_SHIELD_SAMPLE_KEYS {
            return Err(Error::InvalidArgument(
                "alert sample_keys exceeds max count",
            ));
        }
        for key in &self.sample_keys {
            if key.is_empty() || key.len() > 4096 || key.chars().any(char::is_control) {
                return Err(Error::InvalidArgument("invalid sample_key in alert"));
            }
        }
        Ok(())
    }

    /// Wrap this payload into a validated CloudEvents 1.0 [`CloudEvent`] (`io.gamja.security.ransomware_suspected`).
    pub fn to_cloud_event(
        &self,
        event_id: impl Into<String>,
        source: impl Into<String>,
    ) -> Result<CloudEvent> {
        self.validate()?;
        let data = serde_json::to_value(self)
            .map_err(|_| Error::InvalidArgument("failed to encode RansomwareAlertPayload"))?;
        let evt = CloudEvent::new(
            event_id,
            source,
            RANSOMWARE_SUSPECTED_EVENT_TYPE,
            self.detected_at_ms,
            self.principal_id.clone(),
            EventSeverity::Critical,
            data,
        );
        evt.validate()?;
        Ok(evt)
    }

    /// Extract and validate a [`RansomwareAlertPayload`] from a [`CloudEvent`].
    pub fn from_cloud_event(event: &CloudEvent) -> Result<Self> {
        event.validate()?;
        if event.event_type != RANSOMWARE_SUSPECTED_EVENT_TYPE {
            return Err(Error::InvalidArgument(
                "CloudEvent type is not io.gamja.security.ransomware_suspected",
            ));
        }
        let payload: Self = serde_json::from_value(event.data.clone())
            .map_err(|_| Error::InvalidArgument("invalid RansomwareAlertPayload in CloudEvent"))?;
        payload.validate()?;
        Ok(payload)
    }
}

/// Unified security shield control-plane status reply.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldStatusReply {
    pub policy: ShieldPolicy,
    #[serde(default)]
    pub active_worm_locks: Vec<WormLockRecord>,
    #[serde(default)]
    pub quarantined_principals: Vec<QuarantinedPrincipal>,
    pub suspected_alerts_total: u64,
}

impl ShieldStatusReply {
    /// Validate status reply components.
    pub fn validate(&self) -> Result<()> {
        self.policy.validate()?;
        for lock in &self.active_worm_locks {
            lock.validate()?;
        }
        for principal in &self.quarantined_principals {
            principal.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shield_policy_defaults_and_validation() -> Result<()> {
        let policy = ShieldPolicy::default();
        policy.validate()?;
        assert!(policy.enabled);
        assert!((policy.compression_ratio_floor - 0.96).abs() < f64::EPSILON);

        let mut bad = policy.clone();
        bad.compression_ratio_floor = 1.05;
        assert!(bad.validate().is_err());

        let mut nan = policy.clone();
        nan.compression_ratio_floor = f64::NAN;
        assert!(nan.validate().is_err());

        let mut zero_ops = policy;
        zero_ops.min_burst_ops = 0;
        assert!(zero_ops.validate().is_err());
        Ok(())
    }

    #[test]
    fn worm_lock_expiration_and_payload_roundtrip() -> Result<()> {
        let lock = WormLockRecord {
            lock_id: "worm-001".into(),
            scope: "bucket:finance".into(),
            snapshot_id: "pre-attack-snap-1".into(),
            branch_id: Some("recovery/gen-42".into()),
            base_generation: 42,
            retain_until_ms: 2_000_000,
            sealed_at_ms: 1_000_000,
            reason: "ransomware suspected".into(),
            principal_id: "user:alice".into(),
            sealed_by: "native-decision-engine".into(),
        };
        lock.validate()?;
        assert!(!lock.can_expire_at(1_999_999));
        assert!(lock.can_expire_at(2_000_000));
        assert!(lock.can_expire_at(2_500_000));

        let payload = RansomwareAlertPayload {
            principal_id: "user:mallory".into(),
            bucket: "finance".into(),
            burst_ops: 64,
            burst_bytes: 4 * 1024 * 1024,
            observed_ratio_pct: 99,
            window_secs: 30,
            pre_infection_generation: 42,
            sample_keys: vec!["ledger.csv.locked".into()],
            detected_at_ms: 1_000_000,
            overwrite_ops: 0,
            delete_ops: 64,
            extension_mutated_ops: 64,
            ransom_note_detected: false,
        };
        assert!(payload.has_definite_ransomware_signal());
        let evt = payload.to_cloud_event("evt-rw-1", "gamja-pool")?;
        assert_eq!(evt.event_type, RANSOMWARE_SUSPECTED_EVENT_TYPE);
        let decoded = RansomwareAlertPayload::from_cloud_event(&evt)?;
        assert_eq!(decoded, payload);

        let reply = ShieldStatusReply {
            policy: ShieldPolicy::default(),
            active_worm_locks: vec![lock],
            quarantined_principals: vec![QuarantinedPrincipal {
                principal_id: "user:mallory".into(),
                reason: "ransomware burst".into(),
                incident_id: "inc-001".into(),
                worm_lock_id: Some("worm-001".into()),
                quarantined_at_ms: 1_000_010,
                quarantined_by: "native-decision-engine".into(),
            }],
            suspected_alerts_total: 1,
        };
        reply.validate()?;
        Ok(())
    }

    #[test]
    fn shield_policy_exemptions_validation_and_exact_match() -> Result<()> {
        let mut policy = ShieldPolicy::default();
        assert!(policy.exempt_principals.is_empty());
        assert!(policy.exempt_buckets.is_empty());
        assert!(!policy.is_exempt("svc:backup", "backups"));

        policy.exempt_principals = vec!["svc:backup".into(), "user:alice".into()];
        policy.exempt_buckets = vec!["backups".into(), "etl-staging".into()];
        policy.validate()?;

        assert!(policy.is_exempt("svc:backup", "other"));
        assert!(policy.is_exempt("other", "backups"));
        assert!(policy.is_exempt("user:alice", "etl-staging"));
        // Must require exact match (no prefix, substring, or empty match).
        assert!(!policy.is_exempt("svc:backup-2", "other"));
        assert!(!policy.is_exempt("svc", "backup"));
        assert!(!policy.is_exempt("", ""));

        let too_many_principals = ShieldPolicy {
            exempt_principals: (0..=MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("p-{i}"))
                .collect(),
            ..Default::default()
        };
        assert!(too_many_principals.validate().is_err());

        let too_many_buckets = ShieldPolicy {
            exempt_buckets: (0..=MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("b-{i}"))
                .collect(),
            ..Default::default()
        };
        assert!(too_many_buckets.validate().is_err());

        let max_ok = ShieldPolicy {
            exempt_principals: (0..MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("p-{i}"))
                .collect(),
            exempt_buckets: (0..MAX_SHIELD_EXEMPT_ENTRIES)
                .map(|i| format!("b-{i}"))
                .collect(),
            ..Default::default()
        };
        max_ok.validate()?;

        let empty_principal = ShieldPolicy {
            exempt_principals: vec!["   ".into()],
            ..Default::default()
        };
        assert!(empty_principal.validate().is_err());

        let ctrl_principal = ShieldPolicy {
            exempt_principals: vec!["user:\nalice".into()],
            ..Default::default()
        };
        assert!(ctrl_principal.validate().is_err());

        let long_principal = ShieldPolicy {
            exempt_principals: vec!["a".repeat(MAX_SHIELD_ID_BYTES + 1)],
            ..Default::default()
        };
        assert!(long_principal.validate().is_err());

        let empty_bucket = ShieldPolicy {
            exempt_buckets: vec!["".into()],
            ..Default::default()
        };
        assert!(empty_bucket.validate().is_err());

        let ctrl_bucket = ShieldPolicy {
            exempt_buckets: vec!["bucket\x00".into()],
            ..Default::default()
        };
        assert!(ctrl_bucket.validate().is_err());

        let long_bucket = ShieldPolicy {
            exempt_buckets: vec!["b".repeat(257)],
            ..Default::default()
        };
        assert!(long_bucket.validate().is_err());

        Ok(())
    }

    #[test]
    fn backwards_compatible_deserialization_defaults_new_fields() -> Result<()> {
        let legacy_policy_json = serde_json::json!({
            "enabled": true,
            "compression_ratio_floor": 0.96,
            "min_burst_ops": 32,
            "min_burst_bytes": 1048576,
            "window_secs": 30,
            "auto_worm_freeze": true,
            "auto_quarantine_principal": true,
            "worm_retain_secs": 86400
        });
        let policy: ShieldPolicy = serde_json::from_value(legacy_policy_json)
            .map_err(|_| Error::InvalidArgument("policy json decode"))?;
        policy.validate()?;
        assert!(policy.exempt_principals.is_empty());
        assert!(policy.exempt_buckets.is_empty());

        let legacy_alert_json = serde_json::json!({
            "principal_id": "user:alice",
            "bucket": "docs",
            "burst_ops": 32,
            "burst_bytes": 2097152,
            "observed_ratio_pct": 98,
            "window_secs": 30,
            "pre_infection_generation": 10,
            "sample_keys": ["report.json"],
            "detected_at_ms": 1700000000000u64
        });
        let payload: RansomwareAlertPayload = serde_json::from_value(legacy_alert_json)
            .map_err(|_| Error::InvalidArgument("alert json decode"))?;
        payload.validate()?;
        assert_eq!(payload.overwrite_ops, 0);
        assert_eq!(payload.delete_ops, 0);
        assert_eq!(payload.extension_mutated_ops, 0);
        assert!(!payload.ransom_note_detected);
        assert!(!payload.has_definite_ransomware_signal());
        Ok(())
    }

    #[test]
    fn has_definite_ransomware_signal_boundaries() -> Result<()> {
        let base = RansomwareAlertPayload {
            principal_id: "user:alice".into(),
            bucket: "workspace".into(),
            burst_ops: 64,
            burst_bytes: 4 * 1024 * 1024,
            observed_ratio_pct: 99,
            window_secs: 30,
            pre_infection_generation: 12,
            sample_keys: vec!["doc.json".into()],
            detected_at_ms: 1_700_000_000_000,
            overwrite_ops: 0,
            delete_ops: 0,
            extension_mutated_ops: 0,
            ransom_note_detected: false,
        };
        base.validate()?;
        assert!(!base.has_definite_ransomware_signal());

        // Normal document / JSON overwrite burst must NOT trigger definite ransomware signal.
        let normal_overwrite = RansomwareAlertPayload {
            overwrite_ops: 64,
            ..base.clone()
        };
        assert!(!normal_overwrite.has_definite_ransomware_signal());

        // Normal batch deletion without extension mutation or ransom note must NOT trigger.
        let normal_delete = RansomwareAlertPayload {
            delete_ops: 64,
            ..base.clone()
        };
        assert!(!normal_delete.has_definite_ransomware_signal());

        // Overwrite + delete without extension mutation or ransom note must NOT trigger.
        let overwrite_and_delete = RansomwareAlertPayload {
            overwrite_ops: 32,
            delete_ops: 32,
            ..base.clone()
        };
        assert!(!overwrite_and_delete.has_definite_ransomware_signal());

        // Extension-suffixed writes alone without destructive overwrite/delete must NOT trigger.
        let new_ext_only = RansomwareAlertPayload {
            extension_mutated_ops: 16,
            ..base.clone()
        };
        assert!(!new_ext_only.has_definite_ransomware_signal());

        // Delete + extension mutation (original deletion + encrypted extension rename) -> definite.
        let delete_and_ext = RansomwareAlertPayload {
            delete_ops: 16,
            extension_mutated_ops: 16,
            ..base.clone()
        };
        assert!(delete_and_ext.has_definite_ransomware_signal());

        // Overwrite + extension mutation -> definite.
        let overwrite_and_ext = RansomwareAlertPayload {
            overwrite_ops: 16,
            extension_mutated_ops: 16,
            ..base.clone()
        };
        assert!(overwrite_and_ext.has_definite_ransomware_signal());

        // Ransom note creation alone -> definite.
        let ransom_note_only = RansomwareAlertPayload {
            ransom_note_detected: true,
            ..base
        };
        assert!(ransom_note_only.has_definite_ransomware_signal());

        Ok(())
    }
}
