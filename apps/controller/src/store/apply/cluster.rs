use super::{ApplyError, ApplyRejection, ApplyResult};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, CLAIMS, MAX_RECORDS, OWNERS_TABLE, PLACEMENTS_TABLE, REPLICA_GROUPS_TABLE,
    check_insert_bounded,
    commands::{ApplyOutcome, RaftMeta},
    insert_bounded, placement_key,
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use contracts::controller::ReplicaGroupRecord;
use transport::control::{Owner, Placement};

pub(super) fn apply_upsert_replica_group(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: ReplicaGroupRecord,
) -> ApplyResult {
    REPLICA_GROUPS_TABLE.put(tx, record.group_id.as_bytes().as_slice(), &record)?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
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
) -> ApplyResult {
    let mut tbl = tx.open_table(OWNERS_TABLE.def())?;
    let bytes = OWNERS_TABLE.codec().encode(&owner)?;
    if let Err(err) = insert_bounded(&mut tbl, &owner.pool, &bytes, MAX_RECORDS) {
        return Err(ApplyError::classify(err));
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
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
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
) -> ApplyResult {
    {
        let owners = tx.open_table(OWNERS_TABLE.def())?;
        let expected = OWNERS_TABLE.codec().encode(&placement.owner)?;
        if owners
            .get(placement.owner.pool.as_slice())?
            .as_ref()
            .map(|entry| entry.value())
            != Some(expected.as_slice())
        {
            return Err(ApplyRejection::conflict(
                "place a registered owner with its exact binding",
            )
            .into());
        }
    }
    let key = placement_key(&placement);
    let bytes = PLACEMENTS_TABLE.codec().encode(&placement)?;
    {
        let mut claims = tx.open_table(CLAIMS)?;
        let mut placements = tx.open_table(PLACEMENTS_TABLE.def())?;
        // Pre-validate both tables before mutating either so Rejected never leaves orphan claims.
        let need_claim = check_insert_bounded(&claims, &placement.owner.pool, &key, MAX_RECORDS)
            .map_err(ApplyError::classify)?;
        let need_placement = check_insert_bounded(&placements, &key, &bytes, MAX_RECORDS)
            .map_err(ApplyError::classify)?;
        if need_claim {
            claims.insert(placement.owner.pool.as_slice(), key.as_slice())?;
        }
        if need_placement {
            placements.insert(key.as_slice(), bytes.as_slice())?;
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
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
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
