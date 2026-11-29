use super::{
    AUDIT_LOG, CLAIMS, MAX_RECORDS, OWNERS, PLACEMENTS, REPLICA_GROUPS,
    commands::{ApplyOutcome, RaftMeta, RejectedKind},
    encode, insert_bounded, placement_key,
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use crate::audit::{AuditInput, append_audit_entry};
use contracts::controller::ReplicaGroupRecord;
use model::{Error, Result};
use transport::control::{Owner, Placement};

pub(super) fn apply_upsert_replica_group(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: ReplicaGroupRecord,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(REPLICA_GROUPS)?;
    let bytes = encode(&record)?;
    tbl.insert(record.group_id.as_bytes().as_slice(), bytes.as_slice())?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups: vec![record],
            ..TopologySnapshotDelta::default()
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

pub(super) fn apply_register_owner(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    owner: Owner,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    let mut tbl = tx.open_table(OWNERS)?;
    let bytes = encode(&owner)?;
    if let Err(err) = insert_bounded(&mut tbl, &owner.pool, &bytes, MAX_RECORDS) {
        return Ok((error_to_rejected(err), SnapshotDelta::default()));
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
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: Some(Box::new(entry)),
        },
        SnapshotDelta::default(),
    ))
}

pub(super) fn apply_create_placement(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    placement: Placement,
    audit: AuditInput,
) -> Result<(ApplyOutcome, SnapshotDelta)> {
    {
        let owners = tx.open_table(OWNERS)?;
        let expected = encode(&placement.owner)?;
        if owners
            .get(placement.owner.pool.as_slice())?
            .as_ref()
            .map(|entry| entry.value())
            != Some(expected.as_slice())
        {
            return Ok((
                ApplyOutcome::Rejected {
                    kind: RejectedKind::Conflict,
                    message: "place a registered owner with its exact binding".into(),
                },
                SnapshotDelta::default(),
            ));
        }
    }
    let key = placement_key(&placement);
    {
        let mut claims = tx.open_table(CLAIMS)?;
        if let Err(err) = insert_bounded(&mut claims, &placement.owner.pool, &key, MAX_RECORDS) {
            return Ok((error_to_rejected(err), SnapshotDelta::default()));
        }
    }
    {
        let mut placements = tx.open_table(PLACEMENTS)?;
        let bytes = encode(&placement)?;
        if let Err(err) = insert_bounded(&mut placements, &key, &bytes, MAX_RECORDS) {
            return Ok((error_to_rejected(err), SnapshotDelta::default()));
        }
    }
    let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
    let entry = append_audit_entry(
        &mut audit_tbl,
        &mut meta.audit_head_seq,
        &mut meta.audit_head_hash,
        audit,
    )?;
    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            placements: vec![(key, placement)],
            ..TopologySnapshotDelta::default()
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

fn error_to_rejected(err: Error) -> ApplyOutcome {
    match err {
        Error::NotFound => ApplyOutcome::Rejected {
            kind: RejectedKind::NotFound,
            message: "not found".into(),
        },
        Error::Unauthorized => ApplyOutcome::Rejected {
            kind: RejectedKind::Unauthorized,
            message: "unauthorized".into(),
        },
        Error::Conflict(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::Conflict,
            message: msg,
        },
        Error::ResourceExhausted(msg) => ApplyOutcome::Rejected {
            kind: RejectedKind::ResourceExhausted,
            message: msg,
        },
        other => ApplyOutcome::Rejected {
            kind: RejectedKind::InvalidArgument,
            message: other.to_string(),
        },
    }
}
