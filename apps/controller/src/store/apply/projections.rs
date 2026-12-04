use super::{
    ApplyRejection, ApplyResult, branches::branch_ops_key, ops::append_outbox_event_in_tx,
};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, BRANCH_REF_CODEC, OPS_STATE, PROJECTION_REF_CODEC,
    apply::events::{ProjectionCreatedPayload, ProjectionDeletedPayload, encode_event_data},
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use contracts::{
    branch::BranchStatus,
    events::{CloudEvent, EventSeverity},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionMode, ProjectionRef,
        normalize_relative_path,
    },
};
use model::{Error, Result};
use std::collections::BTreeSet;

pub(in crate::store) const OPS_PROJECTION_PREFIX: &[u8] = b"\x82proj/";

pub(in crate::store) fn projection_ops_key(projection_id: &ProjectionId) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_PROJECTION_PREFIX.len() + projection_id.as_bytes().len());
    key.extend_from_slice(OPS_PROJECTION_PREFIX);
    key.extend_from_slice(projection_id.as_bytes());
    key
}

fn compute_tree_stats(req: &CreateProjectionReq) -> Result<(u64, u64, u64)> {
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes = 0u64;
    for entry in &req.spec.entries {
        let segments = normalize_relative_path(&entry.logical_path)?;
        let mut prefix = String::new();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            dirs.insert(prefix.clone());
        }
        total_bytes = total_bytes
            .checked_add(entry.size_bytes)
            .ok_or(Error::InvalidArgument(
                "projection total_bytes overflow".into(),
            ))?;
    }
    let dir_count = 1u64.saturating_add(dirs.len() as u64);
    let file_count = req.spec.entries.len() as u64;
    Ok((file_count, dir_count, total_bytes))
}

pub(super) fn apply_create_projection(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: CreateProjectionReq,
    now_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    req.validate().map_err(ApplyRejection::invalid)?;
    let stats = compute_tree_stats(&req).map_err(ApplyRejection::invalid)?;

    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = projection_ops_key(&req.spec.projection_id);
    if tbl.get(key.as_slice())?.is_some() {
        return Err(ApplyRejection::conflict(format!(
            "projection '{}' already exists",
            req.spec.projection_id
        ))
        .into());
    }

    if let ProjectionMode::CowBranchOverlay { branch_id } = &req.spec.mode {
        let br_key = branch_ops_key(branch_id);
        if let Some(br_ref) = BRANCH_REF_CODEC.get_from(&tbl, br_key.as_slice())?
            && br_ref.status != BranchStatus::Active
        {
            return Err(
                ApplyRejection::conflict(format!("branch '{branch_id}' is not active")).into(),
            );
        }
    }

    let projection_ref = ProjectionRef {
        projection_id: req.spec.projection_id.clone(),
        export_path: req.spec.export_path.clone(),
        source: req.spec.source.clone(),
        mode: req.spec.mode.clone(),
        rbac: req.spec.rbac.clone(),
        file_count: stats.0,
        dir_count: stats.1,
        total_bytes: stats.2,
        copied_bytes: 0,
        created_at_ms: now_ms,
    };
    PROJECTION_REF_CODEC.put_into(&mut tbl, key.as_slice(), &projection_ref)?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_projections: vec![projection_ref],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("projection-create-{}-{next_rev}", req.spec.projection_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.projection.created",
        now_ms,
        req.spec.projection_id.as_str().to_owned(),
        EventSeverity::Info,
        encode_event_data(&ProjectionCreatedPayload {
            projection_id: &req.spec.projection_id,
            export_path: &req.spec.export_path,
            source_kind: req.spec.source.kind_str(),
        })?,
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

pub(super) fn apply_delete_projection(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: DeleteProjectionReq,
    audit: AuditInput,
) -> ApplyResult {
    req.validate().map_err(ApplyRejection::invalid)?;
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = projection_ops_key(&req.projection_id);
    if tbl.get(key.as_slice())?.is_none() {
        return Err(ApplyRejection::not_found(format!(
            "projection '{}' not found",
            req.projection_id
        ))
        .into());
    }
    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let next_rev = meta.revision.saturating_add(1);
    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_projections: vec![req.projection_id.as_str().to_owned()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("projection-delete-{}-{next_rev}", req.projection_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.projection.deleted",
        audit.timestamp_ms,
        req.projection_id.as_str().to_owned(),
        EventSeverity::Info,
        encode_event_data(&ProjectionDeletedPayload {
            projection_id: &req.projection_id,
        })?,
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

pub(super) fn apply_projections_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::CreateProjection { req, now_ms, audit } => {
            apply_create_projection(tx, meta, *req, now_ms, *audit)
        }
        ControllerCommand::DeleteProjection { req, audit } => {
            apply_delete_projection(tx, meta, req, *audit)
        }
        _ => Err(ApplyRejection::invalid_arg("unexpected non-projections command").into()),
    }
}
