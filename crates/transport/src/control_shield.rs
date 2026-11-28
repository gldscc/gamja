#![forbid(unsafe_code)]
//! Ransomware Shield & WORM Retention Lock JSON-over-mTLS client methods and DTOs
//! for `gamja-controller:7443/v1/ctrl/ops/shield/*`.

use crate::control::ControllerClient;
use contracts::security_shield::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, MAX_WORM_RETAIN_SECS, QuarantinedPrincipal,
    ShieldPolicy, ShieldStatusReply, WormLockRecord,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Request payload for `POST /v1/ctrl/ops/shield/worm/seal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealWormRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_id: Option<String>,
    pub scope: String,
    pub snapshot_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<String>,
    pub base_generation: u64,
    pub retain_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_until_ms: Option<u64>,
    pub principal_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_by: Option<String>,
}

impl SealWormRequest {
    pub fn validate(&self) -> Result<()> {
        if let Some(lock_id) = &self.lock_id {
            validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        }
        validate_text(&self.scope, MAX_SHIELD_TEXT_BYTES, "invalid worm scope")?;
        validate_path_safe_id(&self.snapshot_id, "invalid worm snapshot_id")?;
        if let Some(branch_id) = &self.branch_id {
            contracts::branch::BranchId::validate_str(branch_id)?;
        }
        if self.retain_secs == 0 || self.retain_secs > MAX_WORM_RETAIN_SECS {
            return Err(Error::InvalidArgument(
                "worm retain_secs must be within 1..=315360000",
            ));
        }
        validate_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid worm principal_id",
        )?;
        validate_text(&self.reason, MAX_SHIELD_TEXT_BYTES, "invalid worm reason")?;
        if let Some(sealed_by) = &self.sealed_by {
            validate_text(sealed_by, MAX_SHIELD_ID_BYTES, "invalid worm sealed_by")?;
        }
        Ok(())
    }
}

/// Request payload for `POST /v1/ctrl/ops/shield/worm/restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreWormRequest {
    pub lock_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_generation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RestoreWormRequest {
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")?;
        if let Some(scope) = &self.target_scope {
            validate_text(scope, MAX_SHIELD_TEXT_BYTES, "invalid restore target_scope")?;
        }
        if let Some(reason) = &self.reason {
            validate_text(reason, MAX_SHIELD_TEXT_BYTES, "invalid restore reason")?;
        }
        Ok(())
    }
}

/// Response payload for `POST /v1/ctrl/ops/shield/worm/restore`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreWormReply {
    pub restored: bool,
    pub lock: WormLockRecord,
    pub target_scope: String,
    pub target_generation: u64,
    pub restored_at_ms: u64,
}

/// Selector payload for `POST /v1/ctrl/ops/shield/worm/delete`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteWormRequest {
    pub lock_id: String,
}

impl DeleteWormRequest {
    pub fn validate(&self) -> Result<()> {
        validate_path_safe_id(&self.lock_id, "invalid worm lock_id")
    }
}

/// Request payload for `POST /v1/ctrl/ops/shield/quarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRequest {
    pub principal_id: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_by: Option<String>,
}

impl QuarantineRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined principal_id",
        )?;
        validate_text(
            &self.reason,
            MAX_SHIELD_TEXT_BYTES,
            "invalid quarantine reason",
        )?;
        if let Some(incident_id) = &self.incident_id {
            validate_identifier(incident_id, "invalid quarantine incident_id")?;
        }
        if let Some(lock_id) = &self.worm_lock_id {
            validate_path_safe_id(lock_id, "invalid quarantine worm_lock_id")?;
        }
        if let Some(by) = &self.quarantined_by {
            validate_text(by, MAX_SHIELD_ID_BYTES, "invalid quarantined_by")?;
        }
        Ok(())
    }
}

/// Selector payload for `POST /v1/ctrl/ops/shield/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnquarantineRequest {
    pub principal_id: String,
}

impl UnquarantineRequest {
    pub fn validate(&self) -> Result<()> {
        validate_text(
            &self.principal_id,
            MAX_SHIELD_ID_BYTES,
            "invalid quarantined principal_id",
        )
    }
}

/// Response payload for `POST /v1/ctrl/ops/shield/unquarantine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnquarantineReply {
    pub unquarantined: bool,
    pub principal: QuarantinedPrincipal,
}

impl ControllerClient {
    pub fn shield_status(&self) -> Result<ShieldStatusReply> {
        self.post_json("/v1/ctrl/ops/shield/status", &serde_json::json!({}), None)
    }

    pub fn shield_update_policy(&self, policy: &ShieldPolicy) -> Result<ShieldPolicy> {
        policy.validate()?;
        self.post_json("/v1/ctrl/ops/shield/policy", policy, None)
    }

    pub fn shield_seal_worm(&self, req: &SealWormRequest) -> Result<WormLockRecord> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/worm/seal", req, None)
    }

    pub fn shield_restore_worm(&self, req: &RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/worm/restore", req, None)
    }

    pub fn shield_delete_worm(&self, lock_id: &str) -> Result<WormLockRecord> {
        let req = DeleteWormRequest {
            lock_id: lock_id.to_owned(),
        };
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/worm/delete", &req, None)
    }

    pub fn shield_quarantine(&self, req: &QuarantineRequest) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/quarantine", req, None)
    }

    pub fn shield_unquarantine(&self, principal_id: &str) -> Result<UnquarantineReply> {
        let req = UnquarantineRequest {
            principal_id: principal_id.to_owned(),
        };
        req.validate()?;
        self.post_json("/v1/ctrl/ops/shield/unquarantine", &req, None)
    }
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

fn validate_text(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(err));
    }
    Ok(())
}
