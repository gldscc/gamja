use super::{
    AUDIT_LOG, OPS_STATE,
    apply_ops::append_outbox_event_in_tx,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, RejectedKind},
    decode_guard, encode,
    snapshot::{OpsSnapshotDelta, SnapshotDelta},
};
use crate::audit::{AuditInput, append_audit_entry};
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchRef, BranchStatus, CreateBranchReq, DeleteBranchReq,
        MergeBranchReq,
    },
    events::{CloudEvent, EventSeverity},
};
use model::Result;
use std::collections::BTreeMap;

pub(in crate::store) const OPS_BRANCH_PREFIX: &[u8] = b"branch/";
pub(in crate::store) const OPS_BRANCH_TS_PREFIX: &[u8] = b"branch_ts/";

pub(in crate::store) fn branch_ops_key(branch_id: &BranchId) -> Vec<u8> {
    let mut key = Vec::with_capacity(OPS_BRANCH_PREFIX.len() + branch_id.as_bytes().len());
    key.extend_from_slice(OPS_BRANCH_PREFIX);
    key.extend_from_slice(branch_id.as_bytes());
    key
}

pub(in crate::store) fn branch_ts_ops_key(timestamp_ms: u64, revision: u64) -> [u8; 26] {
    let mut key = [0u8; 26];
    key[..OPS_BRANCH_TS_PREFIX.len()].copy_from_slice(OPS_BRANCH_TS_PREFIX);
    key[10..18].copy_from_slice(&timestamp_ms.to_be_bytes());
    key[18..26].copy_from_slice(&revision.to_be_bytes());
    key
}

pub(in crate::store) fn decode_branch_ts_ops_key(key: &[u8]) -> Option<(u64, u64)> {
    if key.len() != 26 || !key.starts_with(OPS_BRANCH_TS_PREFIX) {
        return None;
    }
    let ts = u64::from_be_bytes(key[10..18].try_into().ok()?);
    let rev = u64::from_be_bytes(key[18..26].try_into().ok()?);
    Some((ts, rev))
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

fn resolve_as_of_in_tx(
    tbl: &kv::Table<'_, '_, &[u8], &[u8]>,
    current_rev: u64,
    as_of: AsOfPoint,
) -> Result<std::result::Result<u64, RejectedKind>> {
    match as_of {
        AsOfPoint::Latest => Ok(Ok(current_rev)),
        AsOfPoint::Generation(g) => {
            if g > current_rev {
                Ok(Err(RejectedKind::NotFound))
            } else {
                Ok(Ok(g))
            }
        }
        AsOfPoint::TimestampMs(ts) => {
            let mut matched: Option<(u64, u64)> = None;
            for row in tbl.iter()? {
                let (k, v) = row?;
                if let Some((entry_ts, _)) = decode_branch_ts_ops_key(k.value())
                    && entry_ts <= ts
                    && let Ok(gen_bytes) = <[u8; 8]>::try_from(v.value())
                {
                    let gen_val = u64::from_be_bytes(gen_bytes);
                    if matched
                        .is_none_or(|(prev_ts, prev_g)| (entry_ts, gen_val) >= (prev_ts, prev_g))
                    {
                        matched = Some((entry_ts, gen_val));
                    }
                }
            }
            Ok(matched.map(|(_, g)| g).ok_or(RejectedKind::NotFound))
        }
    }
}

pub(super) fn apply_create_branch(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: CreateBranchReq,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = req.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = branch_ops_key(&req.branch_id);
    if tbl.get(key.as_slice())?.is_some() {
        return Ok(rejected(
            RejectedKind::Conflict,
            format!("branch '{}' already exists", req.branch_id),
        ));
    }

    let mut parent_base_gen = None;
    if let Some(parent) = &req.parent_branch
        && !parent.is_main()
    {
        let p_key = branch_ops_key(parent);
        let Some(p_ref) = decode_guard::<BranchRef>(
            tbl.get(p_key.as_slice())?,
            "corrupt ops_state parent branch record",
        )?
        else {
            return Ok(rejected(
                RejectedKind::NotFound,
                format!("parent branch '{}' not found", parent),
            ));
        };
        if p_ref.status != BranchStatus::Active {
            return Ok(rejected(
                RejectedKind::Conflict,
                format!("parent branch '{}' is not active", parent),
            ));
        }
        parent_base_gen = Some(p_ref.base_generation);
    }

    let next_rev = meta.revision.saturating_add(1);
    let resolved_as_of_gen = match req.as_of {
        Some(AsOfPoint::Generation(g)) => {
            match resolve_as_of_in_tx(&tbl, meta.revision, AsOfPoint::Generation(g))? {
                Ok(resolved) => Some(resolved),
                Err(kind) => return Ok(rejected(kind, format!("generation {g} not found"))),
            }
        }
        Some(AsOfPoint::TimestampMs(ts)) => {
            match resolve_as_of_in_tx(&tbl, meta.revision, AsOfPoint::TimestampMs(ts))? {
                Ok(resolved) => Some(resolved),
                Err(kind) => return Ok(rejected(kind, format!("timestamp {ts} not found"))),
            }
        }
        Some(AsOfPoint::Latest) | None => None,
    };

    let base_generation = resolved_as_of_gen
        .or(parent_base_gen)
        .unwrap_or(meta.revision);
    let base_timestamp_ms = match req.as_of {
        Some(AsOfPoint::TimestampMs(ts)) => ts,
        _ => now_ms,
    };
    let branch_ref = BranchRef {
        branch_id: req.branch_id.clone(),
        parent_branch: req.parent_branch.clone(),
        scope: req.scope.clone(),
        base_generation,
        base_timestamp_ms,
        created_at_ms: now_ms,
        overlay_key_count: 0,
        status: BranchStatus::Active,
    };
    let bytes = encode(&branch_ref)?;
    tbl.insert(key.as_slice(), bytes.as_slice())?;
    let ts_key = branch_ts_ops_key(now_ms, next_rev);
    tbl.insert(ts_key.as_slice(), next_rev.to_be_bytes().as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_branches: vec![branch_ref.clone()],
            upsert_branch_timestamps: vec![(now_ms, next_rev)],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("branch-create-{}-{next_rev}", req.branch_id),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.branch.created",
        now_ms,
        req.branch_id.as_str().to_owned(),
        EventSeverity::Info,
        serde_json::json!({
            "branch_id": req.branch_id,
            "scope": req.scope,
            "base_generation": base_generation,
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

pub(super) fn apply_merge_branch(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: MergeBranchReq,
    now_ms: u64,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = req.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let src_key = branch_ops_key(&req.source_branch);
    let Some(mut src_ref) = decode_guard::<BranchRef>(
        tbl.get(src_key.as_slice())?,
        "corrupt ops_state source branch record",
    )?
    else {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("source branch '{}' not found", req.source_branch),
        ));
    };
    if src_ref.status != BranchStatus::Active {
        return Ok(rejected(
            RejectedKind::Conflict,
            format!("source branch '{}' is not active", req.source_branch),
        ));
    }
    if !req.target_branch.is_main() {
        let dst_key = branch_ops_key(&req.target_branch);
        let Some(dst_ref) = decode_guard::<BranchRef>(
            tbl.get(dst_key.as_slice())?,
            "corrupt ops_state target branch record",
        )?
        else {
            return Ok(rejected(
                RejectedKind::NotFound,
                format!("target branch '{}' not found", req.target_branch),
            ));
        };
        if dst_ref.status != BranchStatus::Active {
            return Ok(rejected(
                RejectedKind::Conflict,
                format!("target branch '{}' is not active", req.target_branch),
            ));
        }
    }

    let next_rev = meta.revision.saturating_add(1);
    src_ref.status = BranchStatus::Merged;
    let bytes = encode(&src_ref)?;
    tbl.insert(src_key.as_slice(), bytes.as_slice())?;
    let ts_key = branch_ts_ops_key(now_ms, next_rev);
    tbl.insert(ts_key.as_slice(), next_rev.to_be_bytes().as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            upsert_branches: vec![src_ref],
            upsert_branch_timestamps: vec![(now_ms, next_rev)],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("branch-merge-{}-{next_rev}", req.source_branch),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.branch.merged",
        now_ms,
        req.source_branch.as_str().to_owned(),
        EventSeverity::Info,
        serde_json::json!({
            "source_branch": req.source_branch,
            "target_branch": req.target_branch,
            "strategy": req.strategy,
            "committed_generation": next_rev,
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

pub(super) fn apply_delete_branch(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    req: DeleteBranchReq,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    if let Err(err) = req.validate() {
        return Ok(rejected(RejectedKind::InvalidArgument, err.to_string()));
    }
    let mut tbl = tx.open_table(OPS_STATE)?;
    let key = branch_ops_key(&req.branch_id);
    if tbl.get(key.as_slice())?.is_none() {
        return Ok(rejected(
            RejectedKind::NotFound,
            format!("branch '{}' not found", req.branch_id),
        ));
    }

    let mut children: BTreeMap<String, BranchRef> = BTreeMap::new();
    for row in tbl.iter()? {
        let (k, v) = row?;
        if k.value().starts_with(OPS_BRANCH_PREFIX)
            && let Some(rec) = decode_guard::<BranchRef>(
                Some(v),
                "corrupt ops_state branch record during delete check",
            )?
        {
            children.insert(rec.branch_id.as_str().to_owned(), rec);
        }
    }
    for other in children.values() {
        if other.branch_id != req.branch_id
            && other.status == BranchStatus::Active
            && other.parent_branch.as_ref() == Some(&req.branch_id)
        {
            return Ok(rejected(
                RejectedKind::Conflict,
                format!(
                    "cannot delete branch '{}' while child branch '{}' is active",
                    req.branch_id, other.branch_id
                ),
            ));
        }
    }

    let _ = tbl.remove(key.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        ops: OpsSnapshotDelta {
            delete_branches: vec![req.branch_id.as_str().to_owned()],
            ..OpsSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!("branch-delete-{}-{}", req.branch_id, audit.timestamp_ms),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.branch.deleted",
        audit.timestamp_ms,
        req.branch_id.as_str().to_owned(),
        EventSeverity::Info,
        serde_json::json!({
            "branch_id": req.branch_id,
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

pub(super) fn apply_branches_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    match cmd {
        ControllerCommand::CreateBranch { req, now_ms, audit } => {
            apply_create_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::MergeBranch { req, now_ms, audit } => {
            apply_merge_branch(tx, meta, req, now_ms, audit)
        }
        ControllerCommand::DeleteBranch { req, audit } => apply_delete_branch(tx, meta, req, audit),
        _ => Ok(rejected(
            RejectedKind::InvalidArgument,
            "unexpected non-branches command",
        )),
    }
}
