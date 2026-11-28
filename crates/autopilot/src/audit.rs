//! Tamper-evident append-only BLAKE3 hash chain for Autopilot decisions & executions.

use crate::{config::LlmProvider, policy::ActionTier};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Canonical zero genesis `prev_hash` (64 hex zeros).
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const HASH_DOMAIN: &[u8] = b"gamja.autopilot.audit.v1";

/// One immutable record in the Autopilot BLAKE3 audit chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub actor: String,
    pub tier: ActionTier,
    pub action: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Errors detected while verifying an [`AuditLog`] hash chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditIntegrityError {
    SequenceMismatch {
        expected: u64,
        actual: u64,
    },
    PrevHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    EntryHashMismatch {
        seq: u64,
        expected: String,
        actual: String,
    },
    InvalidHexHash {
        seq: u64,
        field: &'static str,
    },
}

impl fmt::Display for AuditIntegrityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "audit sequence mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PrevHashMismatch {
                seq,
                expected,
                actual,
            } => write!(
                f,
                "audit prev_hash mismatch at seq {seq}: expected {expected}, got {actual}"
            ),
            Self::EntryHashMismatch {
                seq,
                expected,
                actual,
            } => write!(
                f,
                "audit entry_hash mismatch at seq {seq}: expected {expected}, got {actual}"
            ),
            Self::InvalidHexHash { seq, field } => {
                write!(f, "invalid hex hash in audit entry seq {seq} field {field}")
            }
        }
    }
}

impl std::error::Error for AuditIntegrityError {}

/// Append-only BLAKE3 hash-chained audit log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<AuditEntry>) -> Self {
        Self { entries }
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn head_hash(&self) -> &str {
        self.entries
            .last()
            .map_or(GENESIS_PREV_HASH, |e| e.entry_hash.as_str())
    }

    /// Append a new entry with `actor` (`decision-ai:<provider>:<model>`, `autopilot:{model}` or `human:{user}`), chaining `prev_hash`.
    pub fn append(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
    ) -> &AuditEntry {
        self.append_internal(timestamp_ms, actor, tier, action, status, None)
    }

    /// Append a new entry with structured tamper-evident `detail` metadata (e.g., `evidence_hash`,
    /// `confidence_pct`, and Decision AI `reasoning`), chaining `prev_hash`.
    pub fn append_with_detail(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
    ) -> &AuditEntry {
        self.append_internal(
            timestamp_ms,
            actor,
            tier,
            action,
            status,
            Some(detail.into()),
        )
    }

    fn append_internal(
        &mut self,
        timestamp_ms: u64,
        actor: impl Into<String>,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
        detail: Option<String>,
    ) -> &AuditEntry {
        let seq = (self.entries.len() as u64) + 1;
        let prev_hash = self.head_hash().to_owned();
        let actor = actor.into();
        let action = action.into();
        let status = status.into();
        let mut entry = AuditEntry {
            seq,
            timestamp_ms,
            actor,
            tier,
            action,
            status,
            detail,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry);
        let idx = self.entries.len();
        self.entries.push(entry);
        &self.entries[idx]
    }

    /// Format canonical AI actor string `autopilot:<model>`.
    pub fn autopilot_actor(model: &str) -> String {
        format!("autopilot:{model}")
    }

    /// Format canonical Decision AI actor string `decision-ai:openrouter:<model>` (or provider tag).
    pub fn decision_ai_actor(provider: LlmProvider, model: &str) -> String {
        let provider_tag = match provider {
            LlmProvider::OpenRouter => "openrouter",
            LlmProvider::OpenAiCompat => "openai_compat",
        };
        format!("decision-ai:{provider_tag}:{model}")
    }

    /// Format canonical human actor string `human:<user>`.
    pub fn human_actor(user: &str) -> String {
        format!("human:{user}")
    }

    /// Verify sequence numbers, `prev_hash` linkage, and BLAKE3 `entry_hash` digests.
    pub fn verify_chain(&self) -> Result<(), AuditIntegrityError> {
        let mut expected_prev = GENESIS_PREV_HASH.to_owned();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq {
                return Err(AuditIntegrityError::SequenceMismatch {
                    expected: expected_seq,
                    actual: entry.seq,
                });
            }
            if !is_valid_blake3_hex(&entry.prev_hash) {
                return Err(AuditIntegrityError::InvalidHexHash {
                    seq: entry.seq,
                    field: "prev_hash",
                });
            }
            if !is_valid_blake3_hex(&entry.entry_hash) {
                return Err(AuditIntegrityError::InvalidHexHash {
                    seq: entry.seq,
                    field: "entry_hash",
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(AuditIntegrityError::PrevHashMismatch {
                    seq: entry.seq,
                    expected: expected_prev,
                    actual: entry.prev_hash.clone(),
                });
            }
            let expected_hash = compute_entry_hash(entry);
            if entry.entry_hash != expected_hash {
                return Err(AuditIntegrityError::EntryHashMismatch {
                    seq: entry.seq,
                    expected: expected_hash,
                    actual: entry.entry_hash.clone(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(())
    }
}

fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn compute_entry_hash(entry: &AuditEntry) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HASH_DOMAIN);
    hasher.update(&entry.seq.to_le_bytes());
    hasher.update(&entry.timestamp_ms.to_le_bytes());
    hash_len_prefixed(&mut hasher, entry.actor.as_bytes());
    hash_len_prefixed(&mut hasher, entry.tier.as_str().as_bytes());
    hash_len_prefixed(&mut hasher, entry.action.as_bytes());
    hash_len_prefixed(&mut hasher, entry.status.as_bytes());
    if let Some(detail_text) = entry.detail.as_deref() {
        hasher.update(&[1u8]);
        hash_len_prefixed(&mut hasher, detail_text.as_bytes());
    }
    hash_len_prefixed(&mut hasher, entry.prev_hash.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

fn hash_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_verify_and_detect_tampering() {
        let mut log = AuditLog::new();
        log.append(
            1_700_000_000_000,
            AuditLog::autopilot_actor("google/gemini-2.5-flash"),
            ActionTier::Tier0ReadOnly,
            "get_cluster_health",
            "executed",
        );
        log.append(
            1_700_000_001_000,
            AuditLog::human_actor("alice"),
            ActionTier::Tier2HumanApprovalRequired,
            "ForceFailover",
            "approved_by_human",
        );
        assert!(log.verify_chain().is_ok());

        let mut tampered = log.entries().to_vec();
        tampered[0].action = "delete_all".to_owned();
        let err = AuditLog::from_entries(tampered).verify_chain().unwrap_err();
        assert!(matches!(
            err,
            AuditIntegrityError::EntryHashMismatch { seq: 1, .. }
        ));
    }

    #[test]
    fn detail_is_blake3_chain_protected_and_decision_ai_actor_formatted() {
        let mut log = AuditLog::new();
        let actor =
            AuditLog::decision_ai_actor(LlmProvider::OpenRouter, "anthropic/claude-sonnet-4");
        assert_eq!(actor, "decision-ai:openrouter:anthropic/claude-sonnet-4");
        log.append_with_detail(
            1_700_000_000_000,
            actor,
            ActionTier::Tier2HumanApprovalRequired,
            "ForceFailover",
            "auto_approved_by_decision_ai",
            "evidence_hash=abc confidence_pct=94 reasoning=verified",
        );
        assert!(log.verify_chain().is_ok());

        let mut tampered = log.entries().to_vec();
        tampered[0].detail = Some("tampered".to_owned());
        assert!(matches!(
            AuditLog::from_entries(tampered).verify_chain(),
            Err(AuditIntegrityError::EntryHashMismatch { seq: 1, .. })
        ));
    }
}
