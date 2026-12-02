use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    HOOK_CONFIGS, HOOK_DLQ, ILM_POLICIES, SNAPSHOT_SCHEDULES, TENANT_QUOTAS,
    apply::{ApplyRejection, ApplyResult},
    commands::{ApplyOutcome, RaftMeta},
    encode,
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity, HookDlqEntry, HookUpsertRequest},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
};

pub(super) fn apply_upsert_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook: HookUpsertRequest,
    audit: AuditInput,
) -> ApplyResult {
    hook.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(HOOK_CONFIGS)?;
    let bytes = encode(&hook)?;
    tbl.insert(hook.id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_hooks: vec![hook],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_delete_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook_id: String,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(HOOK_CONFIGS)?;
    if tbl.remove(hook_id.as_bytes())?.is_none() {
        return Err(ApplyRejection::not_found("hook not found").into());
    }
    drop(tbl);

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_hooks: vec![hook_id],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_hook_dlq(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry: HookDlqEntry,
) -> ApplyResult {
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
) -> ApplyResult {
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
) -> ApplyResult {
    quota.validate().map_err(ApplyRejection::invalid)?;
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
    let sev = if quota.limits.hard_bytes > 0 && quota.limits.warn_at_pct >= 95 {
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
            "soft_bytes": quota.limits.soft_bytes,
            "hard_bytes": quota.limits.hard_bytes,
            "max_iops": quota.limits.max_iops,
            "max_bandwidth_bps": quota.limits.max_bandwidth_bps,
            "warn_at_pct": quota.limits.warn_at_pct,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_ilm_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: IlmPolicy,
    audit: AuditInput,
) -> ApplyResult {
    policy.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(ILM_POLICIES)?;
    let bytes = encode(&policy)?;
    tbl.insert(policy.policy_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_ilm_policies: vec![policy],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_snapshot_schedule(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schedule: SnapshotSchedule,
    audit: AuditInput,
) -> ApplyResult {
    schedule.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(SNAPSHOT_SCHEDULES)?;
    let bytes = encode(&schedule)?;
    tbl.insert(schedule.schedule_id.as_bytes(), bytes.as_slice())?;
    drop(tbl);

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_snapshot_schedules: vec![schedule],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}
