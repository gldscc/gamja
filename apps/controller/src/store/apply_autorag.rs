use super::{
    AUDIT_LOG, OPS_STATE,
    apply_ops::append_outbox_event_in_tx,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind, validate_autorag_id},
    decode_guard, encode,
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use crate::audit::{AuditInput, append_audit_entry};
use contracts::{
    auto_rag::{AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, CreateAutoRagPolicyReq},
    events::{CloudEvent, EventSeverity},
};
use model::Result;

pub(in crate::store) const OPS_AUTORAG_POLICY_PREFIX: &[u8] = b"\x82rag_pol/";
pub(in crate::store) const OPS_AUTORAG_STATS_PREFIX: &[u8] = b"\x82rag_stat/";
pub(in crate::store) const OPS_AUTORAG_DLQ_PREFIX: &[u8] = b"\x82rag_dlq/";

pub(in crate::store) fn autorag_policy_key(policy_id: &str) -> Vec<u8> {
    [OPS_AUTORAG_POLICY_PREFIX, policy_id.as_bytes()].concat()
}

pub(in crate::store) fn autorag_stats_key(policy_id: &str) -> Vec<u8> {
    [OPS_AUTORAG_STATS_PREFIX, policy_id.as_bytes()].concat()
}

pub(in crate::store) fn autorag_dlq_policy_prefix(policy_id: &str) -> Vec<u8> {
    [OPS_AUTORAG_DLQ_PREFIX, policy_id.as_bytes(), b"/"].concat()
}

pub(in crate::store) fn autorag_dlq_key(policy_id: &str, entry_id: &str) -> Vec<u8> {
    [
        autorag_dlq_policy_prefix(policy_id).as_slice(),
        entry_id.as_bytes(),
    ]
    .concat()
}

pub(in crate::store) fn autorag_dlq_storage_id(policy_id: &str, entry_id: &str) -> String {
    format!("{policy_id}/{entry_id}")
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

fn validate_policy_id_arg(policy_id: &str) -> std::result::Result<(), &'static str> {
    validate_autorag_id(policy_id)
}

pub(super) fn apply_upsert_autorag_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: CreateAutoRagPolicyReq,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut policy = match req.into_policy(now_ms) {
        Ok(p) => p,
        Err(err) => return Ok(rejected(RejectedKind::InvalidArgument, err.to_string())),
    };

    let mut tbl = tx.open_table(OPS_STATE)?;
    let p_key = autorag_policy_key(&policy.policy_id);
    if let Some(existing) = decode_guard::<AutoRagPolicy>(
        tbl.get(p_key.as_slice())?,
        "corrupt ops_state autorag policy record",
    )? {
        policy.created_at_ms = existing.created_at_ms;
        if let (Some(next_dense), Some(prev_dense)) =
            (policy.dense_embed.as_mut(), existing.dense_embed.as_ref())
        {
            let masked_prev = prev_dense.masked().api_key.clone();
            let same_endpoint = next_dense.endpoint_url == prev_dense.endpoint_url;
            let keep_secret = same_endpoint
                && (next_dense.api_key.is_none()
                    || (next_dense.api_key.is_some() && next_dense.api_key == masked_prev));
            if keep_secret {
                next_dense.api_key = prev_dense.api_key.clone();
            }
        }
    }
    if let Err(err) = policy.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }

    let p_bytes = encode(&policy)?;
    tbl.insert(p_key.as_slice(), p_bytes.as_slice())?;

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_autorag_policies: vec![policy.clone()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };

    let s_key = autorag_stats_key(&policy.policy_id);
    if tbl.get(s_key.as_slice())?.is_none() {
        let init_stats = AutoRagStats {
            policy_id: policy.policy_id.clone(),
            ..AutoRagStats::default()
        };
        let s_bytes = encode(&init_stats)?;
        tbl.insert(s_key.as_slice(), s_bytes.as_slice())?;
        delta.ops.upsert_autorag_stats.push(init_stats);
    }
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let evt = CloudEvent::new(
        format!("autorag-upsert-{}-{next_rev}", policy.policy_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.autorag.policy.upserted",
        now_ms,
        policy.policy_id.clone(),
        EventSeverity::Info,
        serde_json::json!({
            "policy_id": policy.policy_id,
            "source_bucket": policy.source_bucket,
            "target_table": policy.target_table,
            "enabled": policy.enabled,
            "mode": if policy.dense_embed.is_some() { "hybrid" } else { "bm25" },
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, now_ms)?;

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

pub(super) fn apply_delete_autorag_policy(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy_id: String,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(msg) = validate_policy_id_arg(&policy_id) {
        return Ok(rejected(RejectedKind::InvalidArgument, msg));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let p_key = autorag_policy_key(&policy_id);
    if tbl.get(p_key.as_slice())?.is_none() {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("Auto-RAG policy '{policy_id}' not found"),
        ));
    }
    let _ = tbl.remove(p_key.as_slice())?;
    let s_key = autorag_stats_key(&policy_id);
    let _ = tbl.remove(s_key.as_slice())?;

    let dlq_prefix = autorag_dlq_policy_prefix(&policy_id);
    let mut dlq_keys: Vec<(Vec<u8>, String)> = Vec::new();
    for row in tbl.iter()? {
        let (k, v) = row?;
        if k.value().starts_with(&dlq_prefix) {
            let entry = decode_guard::<AutoRagDlqEntry>(
                Some(v),
                "corrupt ops_state autorag dlq record during delete",
            )?;
            let storage_id = entry
                .map(|e| autorag_dlq_storage_id(&e.policy_id, &e.entry_id))
                .unwrap_or_else(|| {
                    String::from_utf8_lossy(&k.value()[OPS_AUTORAG_DLQ_PREFIX.len()..]).into_owned()
                });
            dlq_keys.push((k.value().to_vec(), storage_id));
        }
    }
    let mut delete_autorag_dlq = Vec::with_capacity(dlq_keys.len());
    for (k, storage_id) in dlq_keys {
        let _ = tbl.remove(k.as_slice())?;
        delete_autorag_dlq.push(storage_id);
    }
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_autorag_policies: vec![policy_id.clone()],
            delete_autorag_stats: vec![policy_id.clone()],
            delete_autorag_dlq,
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("autorag-delete-{policy_id}-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.autorag.policy.deleted",
        audit.timestamp_ms,
        policy_id.clone(),
        EventSeverity::Info,
        serde_json::json!({ "policy_id": policy_id }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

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

pub(super) fn apply_record_autorag_status(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    stats: Option<AutoRagStats>,
    upsert_dlq: Vec<AutoRagDlqEntry>,
    audit: Option<AuditInput>,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let mut delta = SnapshotDelta::default();
    if let Some(s) = stats {
        if let Err(msg) = validate_policy_id_arg(&s.policy_id) {
            return Ok(rejected(RejectedKind::InvalidArgument, msg));
        }
        let s_key = autorag_stats_key(&s.policy_id);
        let bytes = encode(&s)?;
        tbl.insert(s_key.as_slice(), bytes.as_slice())?;
        delta.ops.upsert_autorag_stats.push(s);
    }
    for entry in upsert_dlq {
        if let Err(msg) = validate_policy_id_arg(&entry.policy_id) {
            return Ok(rejected(RejectedKind::InvalidArgument, msg));
        }
        if let Err(msg) = validate_policy_id_arg(&entry.entry_id) {
            return Ok(rejected(RejectedKind::InvalidArgument, msg));
        }
        let d_key = autorag_dlq_key(&entry.policy_id, &entry.entry_id);
        let bytes = encode(&entry)?;
        tbl.insert(d_key.as_slice(), bytes.as_slice())?;
        delta.ops.upsert_autorag_dlq.push(entry);
    }
    drop(tbl);

    let audit_entry = if let Some(audit_in) = audit {
        let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
        Some(Box::new(append_audit_entry(
            &mut audit_tbl,
            &mut meta.audit_head_seq,
            &mut meta.audit_head_hash,
            audit_in,
        )?))
    } else {
        None
    };
    meta.revision = meta.revision.saturating_add(1);
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: audit_entry,
        },
        delta,
    ))
}

pub(super) fn apply_replay_autorag_dlq(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    policy_id: Option<String>,
    entry_id: Option<String>,
    limit: usize,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Some(pid) = policy_id.as_deref()
        && let Err(msg) = validate_policy_id_arg(pid)
    {
        return Ok(rejected(RejectedKind::InvalidArgument, msg));
    }
    if let Some(eid) = entry_id.as_deref()
        && let Err(msg) = validate_policy_id_arg(eid)
    {
        return Ok(rejected(RejectedKind::InvalidArgument, msg));
    }

    let max_items = limit.clamp(1, 256);
    let prefix = match policy_id.as_deref() {
        Some(pid) => autorag_dlq_policy_prefix(pid),
        None => OPS_AUTORAG_DLQ_PREFIX.to_vec(),
    };

    let mut tbl = tx.open_table(OPS_STATE)?;
    let mut matched: Vec<(Vec<u8>, AutoRagDlqEntry)> = Vec::new();
    for row in tbl.iter()? {
        if matched.len() >= max_items {
            break;
        }
        let (k, v) = row?;
        if !k.value().starts_with(&prefix) {
            continue;
        }
        if let Some(entry) =
            decode_guard::<AutoRagDlqEntry>(Some(v), "corrupt ops_state autorag dlq record")?
            && entry_id
                .as_deref()
                .is_none_or(|wanted| entry.entry_id == wanted)
        {
            matched.push((k.value().to_vec(), entry));
        }
    }

    if entry_id.is_some() && matched.is_empty() {
        return Ok(rejected(
            RejectedKind::NotFound,
            "Auto-RAG DLQ entry not found",
        ));
    }

    let mut delta = SnapshotDelta::default();
    let mut per_policy_cleared: std::collections::BTreeMap<String, u64> =
        std::collections::BTreeMap::new();
    for (key_bytes, entry) in matched {
        let _ = tbl.remove(key_bytes.as_slice())?;
        delta
            .ops
            .delete_autorag_dlq
            .push(autorag_dlq_storage_id(&entry.policy_id, &entry.entry_id));
        *per_policy_cleared.entry(entry.policy_id).or_insert(0) += 1;
    }

    for (pid, cleared) in &per_policy_cleared {
        let s_key = autorag_stats_key(pid);
        let mut stats = decode_guard::<AutoRagStats>(
            tbl.get(s_key.as_slice())?,
            "corrupt ops_state autorag stats record",
        )?
        .unwrap_or_else(|| AutoRagStats {
            policy_id: pid.clone(),
            ..AutoRagStats::default()
        });
        stats.dlq_count = stats.dlq_count.saturating_sub(*cleared);
        stats.last_sync_ms = now_ms;
        if stats.dlq_count == 0 {
            stats.last_error = None;
        }
        let s_bytes = encode(&stats)?;
        tbl.insert(s_key.as_slice(), s_bytes.as_slice())?;
        delta.ops.upsert_autorag_stats.push(stats);
    }
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let evt = CloudEvent::new(
        format!("autorag-replay-{next_rev}"),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.autorag.dlq.replayed",
        now_ms,
        policy_id.unwrap_or_else(|| "all".to_owned()),
        EventSeverity::Info,
        serde_json::json!({
            "replayed_count": delta.ops.delete_autorag_dlq.len(),
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, now_ms)?;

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

pub(super) fn apply_autorag_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::UpsertAutoRagPolicy { req, now_ms, audit } => {
            apply_upsert_autorag_policy(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteAutoRagPolicy { policy_id, audit } => {
            apply_delete_autorag_policy(tx, meta, policy_id, audit)
        }
        ControllerCommand::RecordAutoRagStatus {
            stats,
            upsert_dlq,
            audit,
        } => apply_record_autorag_status(tx, meta, stats, upsert_dlq, audit),
        ControllerCommand::ReplayAutoRagDlq {
            policy_id,
            entry_id,
            limit,
            now_ms,
            audit,
        } => apply_replay_autorag_dlq(tx, meta, policy_id, entry_id, limit, now_ms, audit),
        _ => Ok(rejected(
            RejectedKind::InvalidArgument,
            "unexpected non-autorag command",
        )),
    }
}
