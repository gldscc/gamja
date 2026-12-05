use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    HOOK_CONFIGS_TABLE, HOOK_DLQ_TABLE, ILM_POLICIES_TABLE, SNAPSHOT_SCHEDULES_TABLE,
    TENANT_QUOTAS_TABLE,
    apply::{
        ApplyRejection, ApplyResult,
        events::{QuotaUpdatedPayload, encode_event_data},
    },
    commands::{ApplyOutcome, RaftMeta},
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
    allow_loopback_hooks: bool,
) -> ApplyResult {
    hook.validate_with_loopback(allow_loopback_hooks)
        .map_err(ApplyRejection::invalid)?;
    HOOK_CONFIGS_TABLE.put(tx, hook.id.as_bytes(), &hook)?;

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_hooks: vec![hook],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    meta.domain_revisions.hooks = meta.domain_revisions.hooks.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_delete_hook(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    hook_id: String,
    audit: AuditInput,
) -> ApplyResult {
    if !HOOK_CONFIGS_TABLE.delete(tx, hook_id.as_bytes())? {
        return Err(ApplyRejection::not_found("hook not found").into());
    }

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_hooks: vec![hook_id],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    meta.domain_revisions.hooks = meta.domain_revisions.hooks.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_hook_dlq(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    entry: HookDlqEntry,
) -> ApplyResult {
    HOOK_DLQ_TABLE.put(tx, entry.entry_id.as_bytes(), &entry)?;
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
    let _ = HOOK_DLQ_TABLE.delete(tx, entry_id.as_bytes())?;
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
    TENANT_QUOTAS_TABLE.put(tx, quota.tenant_id.as_bytes(), &quota)?;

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
        encode_event_data(&QuotaUpdatedPayload {
            tenant_id: &quota.tenant_id,
            soft_bytes: quota.limits.soft_bytes,
            hard_bytes: quota.limits.hard_bytes,
            max_iops: quota.limits.max_iops,
            max_bandwidth_bps: quota.limits.max_bandwidth_bps,
            warn_at_pct: quota.limits.warn_at_pct,
        })?,
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    meta.domain_revisions.quota = meta.domain_revisions.quota.saturating_add(1);
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_ilm_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy: IlmPolicy,
    audit: AuditInput,
) -> ApplyResult {
    policy.validate().map_err(ApplyRejection::invalid)?;
    ILM_POLICIES_TABLE.put(tx, policy.policy_id.as_bytes(), &policy)?;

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
    SNAPSHOT_SCHEDULES_TABLE.put(tx, schedule.schedule_id.as_bytes(), &schedule)?;

    let delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_snapshot_schedules: vec![schedule],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}
