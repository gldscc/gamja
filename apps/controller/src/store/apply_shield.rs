use super::{
    AUDIT_LOG, OPS_STATE,
    apply_ops::append_outbox_event_in_tx,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind},
    decode_guard, encode,
    snapshot::{SecuritySnapshotDelta, SnapshotDelta},
};
use crate::audit::{AuditInput, append_audit_entry};
use contracts::{
    events::{CloudEvent, EventSeverity},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, WORM_LOCK_PREFIX, WormLockRecord},
};
use model::Result;

pub(in crate::store) const OPS_SHIELD_POLICY_KEY: &[u8] = b"shield_policy";
pub(in crate::store) const OPS_SHIELD_ALERTS_TOTAL_KEY: &[u8] = b"shield_alerts_total";
pub(in crate::store) const OPS_WORM_LOCK_PREFIX: &[u8] = WORM_LOCK_PREFIX;
pub(in crate::store) const OPS_QUARANTINE_PREFIX: &[u8] = b"\x82quarantine/";

pub(in crate::store) fn worm_lock_ops_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_WORM_LOCK_PREFIX.len() + lock_id.len());
    key.extend_from_slice(OPS_WORM_LOCK_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(in crate::store) fn quarantine_ops_key(principal_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_QUARANTINE_PREFIX.len() + principal_id.len());
    key.extend_from_slice(OPS_QUARANTINE_PREFIX);
    key.extend_from_slice(principal_id.as_bytes());
    key
}

fn rejected(kind: RejectedKind, message: impl Into<String>) -> (ApplyOutcome, SnapshotDelta) {
    (
        ApplyOutcome::Rejected {
            kind,
            message: message.into(),
        },
        SnapshotDelta::default(),
    )
}

fn finalize_shield_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    mut delta: SnapshotDelta,
    evt: CloudEvent,
    evt_time_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let next_rev = meta.revision.saturating_add(1);
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, evt_time_ms)?;
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = next_rev;
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn increment_suspected_alerts_in_tx(
    tx: &kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
) -> Result<()> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let current = decode_guard::<u64>(
        tbl.get(OPS_SHIELD_ALERTS_TOTAL_KEY)?,
        "corrupt ops_state shield_alerts_total record",
    )?
    .unwrap_or(0);
    let next = current.saturating_add(1);
    let encoded = encode(&next)?;
    tbl.insert(OPS_SHIELD_ALERTS_TOTAL_KEY, encoded.as_slice())?;
    delta.security.shield_suspected_alerts_delta = delta
        .security
        .shield_suspected_alerts_delta
        .saturating_add(1);
    Ok(())
}

pub(super) fn apply_shield_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::UpsertShieldPolicy { policy, audit } => {
            apply_upsert_shield_policy(tx, meta, *policy, audit)
        }
        ControllerCommand::SealWormSnapshot { lock, audit } => {
            apply_seal_worm_snapshot(tx, meta, *lock, audit)
        }
        ControllerCommand::DeleteWormSnapshot {
            lock_id,
            now_ms,
            audit,
        } => apply_delete_worm_snapshot(tx, meta, lock_id, now_ms, audit),
        ControllerCommand::RestoreWormSnapshot {
            lock_id,
            target_scope,
            target_generation,
            reason,
            now_ms,
            audit,
        } => apply_restore_worm_snapshot(
            tx,
            meta,
            RestoreWormSnapshotParams {
                lock_id,
                target_scope,
                target_generation,
                reason,
                now_ms,
                audit,
            },
        ),
        ControllerCommand::QuarantinePrincipal { record, audit } => {
            apply_quarantine_principal(tx, meta, *record, audit)
        }
        ControllerCommand::UnquarantinePrincipal {
            principal_id,
            now_ms,
            audit,
        } => apply_unquarantine_principal(tx, meta, principal_id, now_ms, audit),
        _ => Ok(rejected(
            RejectedKind::InvalidArgument,
            "unexpected non-shield command",
        )),
    }
}

fn apply_upsert_shield_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: ShieldPolicy,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = policy.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let bytes = encode(&policy)?;
    tbl.insert(OPS_SHIELD_POLICY_KEY, bytes.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            shield_policy: Some(policy.clone()),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-policy-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.shield_policy_updated",
        audit.timestamp_ms,
        "shield-policy",
        EventSeverity::Info,
        serde_json::json!({
            "enabled": policy.enabled,
            "auto_worm_freeze": policy.auto_worm_freeze,
            "auto_quarantine_principal": policy.auto_quarantine_principal,
            "compression_ratio_floor": policy.compression_ratio_floor,
            "min_burst_ops": policy.min_burst_ops,
            "min_burst_bytes": policy.min_burst_bytes,
            "window_secs": policy.window_secs,
            "worm_retain_secs": policy.worm_retain_secs,
        }),
    );
    let ts = audit.timestamp_ms;
    finalize_shield_tx(tx, meta, delta, evt, ts, audit)
}

fn apply_seal_worm_snapshot(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    lock: WormLockRecord,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = lock.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock.lock_id);
    if tbl.get(key.as_slice())?.is_some() {
        return Ok(rejected(
            RejectedKind::Conflict,
            format!(
                "WORM lock '{}' already exists and is immutable",
                lock.lock_id
            ),
        ));
    }
    let bytes = encode(&lock)?;
    tbl.insert(key.as_slice(), bytes.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            upsert_worm_locks: vec![lock.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("worm-seal-{}-{next_rev}", lock.lock_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_sealed",
        lock.sealed_at_ms,
        lock.lock_id.clone(),
        EventSeverity::Warning,
        serde_json::json!({
            "lock_id": lock.lock_id,
            "scope": lock.scope,
            "snapshot_id": lock.snapshot_id,
            "base_generation": lock.base_generation,
            "retain_until_ms": lock.retain_until_ms,
            "principal_id": lock.principal_id,
        }),
    );
    let ts = audit.timestamp_ms;
    finalize_shield_tx(tx, meta, delta, evt, ts, audit)
}

fn apply_delete_worm_snapshot(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    lock_id: String,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock_id);
    let Some(lock) = decode_guard::<WormLockRecord>(
        tbl.get(key.as_slice())?,
        "corrupt ops_state worm_lock record",
    )?
    else {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("WORM lock '{lock_id}' not found"),
        ));
    };

    if !lock.can_expire_at(now_ms) {
        return Ok(rejected(
            RejectedKind::Unauthorized,
            format!(
                "WORM lock '{lock_id}' is immutable until retain_until_ms={}",
                lock.retain_until_ms
            ),
        ));
    }

    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            delete_worm_locks: vec![lock_id.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("worm-delete-{lock_id}-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_expired",
        now_ms,
        lock_id,
        EventSeverity::Info,
        serde_json::json!({
            "lock_id": lock.lock_id,
            "retain_until_ms": lock.retain_until_ms,
            "deleted_at_ms": now_ms,
        }),
    );
    finalize_shield_tx(tx, meta, delta, evt, now_ms, audit)
}

struct RestoreWormSnapshotParams {
    lock_id: String,
    target_scope: String,
    target_generation: u64,
    reason: String,
    now_ms: u64,
    audit: AuditInput,
}

fn apply_restore_worm_snapshot(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    params: RestoreWormSnapshotParams,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let RestoreWormSnapshotParams {
        lock_id,
        target_scope,
        target_generation,
        reason,
        now_ms,
        audit,
    } = params;
    if target_scope.trim().is_empty() || reason.trim().is_empty() {
        return Ok(rejected(
            RejectedKind::InvalidArgument,
            "restore target_scope and reason must be non-empty",
        ));
    }
    let tbl = tx.open_table(OPS_STATE)?;
    let key = worm_lock_ops_key(&lock_id);
    let Some(lock) = decode_guard::<WormLockRecord>(
        tbl.get(key.as_slice())?,
        "corrupt ops_state worm_lock record",
    )?
    else {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("WORM lock '{lock_id}' not found"),
        ));
    };
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let evt = CloudEvent::new(
        format!("worm-restore-{lock_id}-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.worm_restored",
        now_ms,
        lock_id,
        EventSeverity::Warning,
        serde_json::json!({
            "lock_id": lock.lock_id,
            "snapshot_id": lock.snapshot_id,
            "target_scope": target_scope,
            "target_generation": target_generation,
            "reason": reason,
        }),
    );
    finalize_shield_tx(tx, meta, SnapshotDelta::default(), evt, now_ms, audit)
}

fn apply_quarantine_principal(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: QuarantinedPrincipal,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = record.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = quarantine_ops_key(&record.principal_id);
    let bytes = encode(&record)?;
    tbl.insert(key.as_slice(), bytes.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            upsert_quarantined: vec![record.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-quarantine-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.principal_quarantined",
        record.quarantined_at_ms,
        record.principal_id.clone(),
        EventSeverity::Critical,
        serde_json::json!({
            "principal_id": record.principal_id,
            "incident_id": record.incident_id,
            "worm_lock_id": record.worm_lock_id,
            "reason": record.reason,
        }),
    );
    let ts = audit.timestamp_ms;
    finalize_shield_tx(tx, meta, delta, evt, ts, audit)
}

fn apply_unquarantine_principal(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    principal_id: String,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if principal_id.trim().is_empty() {
        return Ok(rejected(
            RejectedKind::InvalidArgument,
            "principal_id must be non-empty",
        ));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = quarantine_ops_key(&principal_id);
    let Some(prior) = decode_guard::<QuarantinedPrincipal>(
        tbl.get(key.as_slice())?,
        "corrupt ops_state quarantine record",
    )?
    else {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("principal '{principal_id}' is not quarantined"),
        ));
    };
    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            delete_quarantined: vec![principal_id.clone()],
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("shield-unquarantine-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.security.principal_unquarantined",
        now_ms,
        principal_id,
        EventSeverity::Info,
        serde_json::json!({
            "principal_id": prior.principal_id,
            "incident_id": prior.incident_id,
            "released_at_ms": now_ms,
        }),
    );
    finalize_shield_tx(tx, meta, delta, evt, now_ms, audit)
}
