//! Ransomware Shield Tier-1/Tier-2 blocking executors over `transport::ControllerClient`.

use autopilot::{Tier1Action, Tier2Action};
use contracts::security_shield::{QuarantineTarget, WormLockTarget};
use transport::{ControllerClient, QuarantineRequest, RestoreWormRequest, SealWormRequest};

pub(crate) fn seal_worm_snapshot_blocking(
    controller: Option<&ControllerClient>,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    let Tier1Action::SealWormSnapshot {
        scope,
        snapshot_id,
        base_generation,
        retain_secs,
        principal_id,
        reason,
    } = action
    else {
        return Err("expected Tier1Action::SealWormSnapshot".to_owned());
    };
    if let Some(ctrl) = controller {
        let req = SealWormRequest {
            lock_id: None,
            target: WormLockTarget {
                scope: scope.clone(),
                snapshot_id: snapshot_id.clone(),
                branch_id: None,
                base_generation: *base_generation,
                principal_id: principal_id.clone(),
                reason: reason.clone(),
            },
            retain_secs: *retain_secs,
            sealed_at_ms: None,
            retain_until_ms: None,
            sealed_by: Some("native-decision-engine".to_owned()),
        };
        let record = ctrl.shield_seal_worm(&req).map_err(|e| e.to_string())?;
        return Ok(serde_json::json!({
            "sealed": true,
            "lock_id": record.lock_id,
            "lock": record,
        }));
    }
    Ok(serde_json::json!({
        "sealed": true,
        "recorded_standalone": true,
        "lock_id": format!("worm-{base_generation}-{snapshot_id}"),
        "scope": scope,
        "snapshot_id": snapshot_id,
        "base_generation": base_generation,
        "retain_secs": retain_secs,
        "principal_id": principal_id,
        "reason": reason,
    }))
}

pub(crate) fn quarantine_principal_blocking(
    controller: Option<&ControllerClient>,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    let Tier1Action::QuarantinePrincipal {
        principal_id,
        incident_id,
        worm_lock_id,
        reason,
    } = action
    else {
        return Err("expected Tier1Action::QuarantinePrincipal".to_owned());
    };
    if let Some(ctrl) = controller {
        let req = QuarantineRequest {
            target: QuarantineTarget {
                principal_id: principal_id.clone(),
                reason: reason.clone(),
                worm_lock_id: worm_lock_id.clone(),
            },
            incident_id: Some(incident_id.clone()),
            quarantined_by: Some("native-decision-engine".to_owned()),
        };
        let record = ctrl.shield_quarantine(&req).map_err(|e| e.to_string())?;
        return Ok(serde_json::json!({
            "quarantined": true,
            "principal_id": record.target.principal_id,
            "record": record,
        }));
    }
    Ok(serde_json::json!({
        "quarantined": true,
        "recorded_standalone": true,
        "principal_id": principal_id,
        "incident_id": incident_id,
        "worm_lock_id": worm_lock_id,
        "reason": reason,
    }))
}

pub(crate) fn restore_worm_snapshot_blocking(
    controller: Option<&ControllerClient>,
    action: &Tier2Action,
) -> Result<serde_json::Value, String> {
    let Tier2Action::RestoreWormSnapshot {
        lock_id,
        target_scope,
        target_generation,
        reason,
    } = action
    else {
        return Err("expected Tier2Action::RestoreWormSnapshot".to_owned());
    };
    if let Some(ctrl) = controller {
        let req = RestoreWormRequest {
            lock_id: lock_id.clone(),
            target_scope: Some(target_scope.clone()),
            target_generation: Some(*target_generation),
            reason: Some(reason.clone()),
        };
        let reply = ctrl.shield_restore_worm(&req).map_err(|e| e.to_string())?;
        return serde_json::to_value(reply).map_err(|e| e.to_string());
    }
    Ok(serde_json::json!({
        "executed": true,
        "recorded_approval": true,
        "restored": true,
        "action": "RestoreWormSnapshot",
        "lock_id": lock_id,
        "target_scope": target_scope,
        "target_generation": target_generation,
        "reason": reason,
    }))
}
