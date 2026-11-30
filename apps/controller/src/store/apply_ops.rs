use super::{
    HOOK_CONFIGS, HOOK_DLQ, ILM_POLICIES, MAX_OUTBOX_EVENTS, OPS_EXTERNAL_AUTH_KEY,
    OPS_FEATURE_GATE_KEY, OPS_STATE, OUTBOX_EVENTS, SNAPSHOT_SCHEDULES, TENANT_QUOTAS,
    commands::{
        ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind, StoredExternalAuthConfig,
        StoredHookConfig,
    },
    decode_guard, encode,
    snapshot::{OpsSnapshotDelta, SecuritySnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::AUDIT_LOG;
use contracts::{
    controller::AdminOpKind,
    events::{CloudEvent, EventSeverity, HookDlqEntry, OutboxEventRecord},
    ops::{ClusterFeatureGate, IlmPolicy, SnapshotSchedule, TenantQuota},
};
use model::Result;
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

pub(in crate::store) const OPS_SCRUB_IOPS_PREFIX: &[u8] = b"\x82scrub_iops/";
pub(in crate::store) const OPS_REBALANCE_THROTTLE_PREFIX: &[u8] = b"\x82rebal_mbps/";

fn scrub_iops_ops_key(target_node_id: &str) -> Vec<u8> {
    [OPS_SCRUB_IOPS_PREFIX, target_node_id.as_bytes()].concat()
}

fn rebalance_throttle_ops_key(target: &str) -> Vec<u8> {
    [OPS_REBALANCE_THROTTLE_PREFIX, target.as_bytes()].concat()
}

pub(super) fn append_outbox_event_in_tx(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    delta: &mut SnapshotDelta,
    event: CloudEvent,
    created_at_ms: u64,
) -> Result<Option<OutboxEventRecord>> {
    if event.validate().is_err() {
        return Ok(None);
    }
    meta.outbox_head_seq = meta.outbox_head_seq.saturating_add(1).max(1);
    let record = OutboxEventRecord {
        seq: meta.outbox_head_seq,
        event,
        created_at_ms,
    };
    let mut tbl = tx.open_table(OUTBOX_EVENTS)?;
    let bytes = encode(&record)?;
    tbl.insert(record.seq.to_be_bytes().as_slice(), bytes.as_slice())?;
    let prune_before = meta
        .outbox_head_seq
        .saturating_sub(MAX_OUTBOX_EVENTS as u64);
    if prune_before > 0 {
        let mut stale_keys = Vec::new();
        for row in tbl.iter()? {
            let (k, _) = row?;
            if let Ok(bytes) = <[u8; 8]>::try_from(k.value()) {
                let seq = u64::from_be_bytes(bytes);
                if seq <= prune_before {
                    stale_keys.push(bytes.to_vec());
                } else {
                    break;
                }
            }
        }
        for key in stale_keys {
            let _ = tbl.remove(key.as_slice())?;
        }
    }
    delta.ops.outbox_events.push(record.clone());
    Ok(Some(record))
}

pub(super) fn apply_record_outbox_event(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    event: CloudEvent,
    created_at_ms: u64,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = event.validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut delta = SnapshotDelta::default();
    if event.event_type == contracts::security_shield::RANSOMWARE_SUSPECTED_EVENT_TYPE {
        super::apply_shield::increment_suspected_alerts_in_tx(tx, &mut delta)?;
    }
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, event, created_at_ms)?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_upsert_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook: StoredHookConfig,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = hook.to_upsert_request().validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(HOOK_CONFIGS)?;
    let bytes = encode(&hook)?;
    tbl.insert(hook.id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_hooks: vec![hook],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_delete_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook_id: String,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(HOOK_CONFIGS)?;
    if tbl.remove(hook_id.as_bytes())?.is_none() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::NotFound,
                message: "hook not found".into(),
            },
            SnapshotDelta::default(),
        ));
    }
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_hooks: vec![hook_id],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_upsert_hook_dlq(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry: HookDlqEntry,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(HOOK_DLQ)?;
    let bytes = encode(&entry)?;
    tbl.insert(entry.entry_id.as_bytes(), bytes.as_slice())?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_hook_dlq: vec![entry],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_remove_hook_dlq(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry_id: String,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(HOOK_DLQ)?;
    let _ = tbl.remove(entry_id.as_bytes())?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_hook_dlq: vec![entry_id],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_upsert_tenant_quota(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    quota: TenantQuota,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = quota.validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(TENANT_QUOTAS)?;
    let bytes = encode(&quota)?;
    tbl.insert(quota.tenant_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_quotas: vec![quota.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let sev = if quota.hard_bytes > 0 && quota.warn_at_pct >= 95 {
        EventSeverity::Warning
    } else {
        EventSeverity::Info
    };
    let evt = CloudEvent::new(
        format!("quota-{}-{}", quota.tenant_id, audit.timestamp_ms),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.quota.updated",
        audit.timestamp_ms,
        quota.tenant_id.clone(),
        sev,
        serde_json::json!({
            "tenant_id": quota.tenant_id,
            "soft_bytes": quota.soft_bytes,
            "hard_bytes": quota.hard_bytes,
            "max_iops": quota.max_iops,
            "max_bandwidth_bps": quota.max_bandwidth_bps,
            "warn_at_pct": quota.warn_at_pct,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_upsert_ilm_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: IlmPolicy,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = policy.validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(ILM_POLICIES)?;
    let bytes = encode(&policy)?;
    tbl.insert(policy.policy_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_ilm_policies: vec![policy],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_upsert_snapshot_schedule(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schedule: SnapshotSchedule,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = schedule.validate() {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(SNAPSHOT_SCHEDULES)?;
    let bytes = encode(&schedule)?;
    tbl.insert(schedule.schedule_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_snapshot_schedules: vec![schedule],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_update_feature_gate(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    gate: ClusterFeatureGate,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let bytes = encode(&gate)?;
    tbl.insert(OPS_FEATURE_GATE_KEY, bytes.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            feature_gate: Some(gate.clone()),
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!(
            "upgrade-gate-{}-{}",
            gate.min_node_version, audit.timestamp_ms
        ),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.upgrade.feature_gate_activated",
        audit.timestamp_ms,
        gate.min_node_version.clone(),
        EventSeverity::Info,
        serde_json::json!({
            "min_node_version": gate.min_node_version,
            "active_features": gate.active_features,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_upsert_external_auth(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: StoredExternalAuthConfig,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let bytes = encode(&config)?;
    tbl.insert(OPS_EXTERNAL_AUTH_KEY, bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            external_auth: Some(config),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_rotate_scim_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_hash: String,
    token_masked: String,
    updated_at_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let mut config = decode_guard::<StoredExternalAuthConfig>(
        tbl.get(OPS_EXTERNAL_AUTH_KEY)?,
        "corrupt ops_state external_auth record",
    )?
    .unwrap_or_default();
    config.scim.token_hash = Some(token_hash);
    config.scim.token_masked = Some(token_masked);
    config.updated_at_ms = updated_at_ms;
    let bytes = encode(&config)?;
    tbl.insert(OPS_EXTERNAL_AUTH_KEY, bytes.as_slice())?;
    drop(tbl);

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            external_auth: Some(config),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_set_scrub_iops(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: ScrubIopsLimitRecord,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = (AdminOpKind::AdjustScrubIops {
        target_node_id: config.target_node_id.clone(),
        iops_limit: config.iops_limit,
    })
    .validate()
    {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = scrub_iops_ops_key(&config.target_node_id);
    let bytes = encode(&config)?;
    tbl.insert(key.as_slice(), bytes.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_scrub_iops: vec![config.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!(
            "scrub-iops-{}-{}",
            config.target_node_id, audit.timestamp_ms
        ),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.ops.scrub_iops_adjusted",
        audit.timestamp_ms,
        config.target_node_id.clone(),
        EventSeverity::Info,
        serde_json::json!({
            "target_node_id": config.target_node_id,
            "iops_limit": config.iops_limit,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_set_rebalance_throttle(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: RebalanceThrottleRecord,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = (AdminOpKind::SetRebalanceThrottle {
        target: config.target.clone(),
        mbps: config.mbps,
    })
    .validate()
    {
        return Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: err.to_string(),
            },
            SnapshotDelta::default(),
        ));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = rebalance_throttle_ops_key(&config.target);
    let bytes = encode(&config)?;
    tbl.insert(key.as_slice(), bytes.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_rebalance_throttles: vec![config.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("rebal-throttle-{}-{}", config.target, audit.timestamp_ms),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.ops.rebalance_throttle_adjusted",
        audit.timestamp_ms,
        config.target.clone(),
        EventSeverity::Info,
        serde_json::json!({
            "target": config.target,
            "mbps": config.mbps,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        delta,
    ))
}

pub(super) fn apply_ops_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::RecordOutboxEvent {
            event,
            created_at_ms,
        } => apply_record_outbox_event(tx, meta, event, created_at_ms),
        ControllerCommand::UpsertHook { hook, audit } => apply_upsert_hook(tx, meta, hook, audit),
        ControllerCommand::DeleteHook { hook_id, audit } => {
            apply_delete_hook(tx, meta, hook_id, audit)
        }
        ControllerCommand::UpsertHookDlq { entry } => apply_upsert_hook_dlq(tx, meta, entry),
        ControllerCommand::RemoveHookDlq { entry_id } => apply_remove_hook_dlq(tx, meta, entry_id),
        ControllerCommand::UpsertTenantQuota { quota, audit } => {
            apply_upsert_tenant_quota(tx, meta, quota, audit)
        }
        ControllerCommand::UpsertIlmPolicy { policy, audit } => {
            apply_upsert_ilm_policy(tx, meta, policy, audit)
        }
        ControllerCommand::UpsertSnapshotSchedule { schedule, audit } => {
            apply_upsert_snapshot_schedule(tx, meta, schedule, audit)
        }
        ControllerCommand::UpdateFeatureGate { gate, audit } => {
            apply_update_feature_gate(tx, meta, gate, audit)
        }
        ControllerCommand::UpsertExternalAuth { config, audit } => {
            apply_upsert_external_auth(tx, meta, config, audit)
        }
        ControllerCommand::RotateScimToken {
            token_hash,
            token_masked,
            updated_at_ms,
            audit,
        } => apply_rotate_scim_token(tx, meta, token_hash, token_masked, updated_at_ms, audit),
        ControllerCommand::SetScrubIops { config, audit } => {
            apply_set_scrub_iops(tx, meta, config, audit)
        }
        ControllerCommand::SetRebalanceThrottle { config, audit } => {
            apply_set_rebalance_throttle(tx, meta, config, audit)
        }
        _ => Ok((
            ApplyOutcome::Rejected {
                kind: RejectedKind::InvalidArgument,
                message: "unexpected non-ops command".into(),
            },
            SnapshotDelta::default(),
        )),
    }
}
