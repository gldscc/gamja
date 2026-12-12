use super::schema_pub::{ensure_no_pending_schema_publication, ensure_schema_version_for_split};
use super::{advance_table_counters, validate_partition_groups};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, PARTITION_DIRECTORIES_TABLE, REPLICA_GROUPS_TABLE, TABLE_SPLIT_OPS_TABLE,
    apply::{ApplyRejection, ApplyResult},
    commands::{ApplyOutcome, RaftMeta, TableSplitOp, TableSplitPhase},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{PartitionDirectorySnapshot, TableId, directory_epoch_mismatch_message},
};

pub(super) struct FlipDirectoryInput {
    pub(super) table_id: TableId,
    pub(super) expected_epoch: u64,
    pub(super) op_id: Option<u64>,
    pub(super) directory: PartitionDirectorySnapshot,
    pub(super) replica_groups: Vec<ReplicaGroupRecord>,
    pub(super) audit: Option<AuditInput>,
}

pub(super) fn apply_begin_table_split(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    op: TableSplitOp,
) -> ApplyResult {
    op.validate().map_err(ApplyRejection::invalid)?;
    if op.phase != TableSplitPhase::Preparing {
        return Err(
            ApplyRejection::invalid_arg("begin_table_split requires Preparing phase").into(),
        );
    }

    ensure_no_pending_schema_publication(tx, op.table_id)?;
    ensure_schema_version_for_split(tx, op.table_id, op.expected_schema_version, "begin")?;

    let key = op.table_id.get().to_be_bytes();
    let dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let current = PARTITION_DIRECTORIES_TABLE
        .get_from(&dir_tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "partition directory for table {} not found",
                op.table_id
            ))
        })?;
    drop(dir_tbl);

    if current.epoch != op.expected_epoch {
        return Err(ApplyRejection::conflict(directory_epoch_mismatch_message(
            op.expected_epoch,
            current.epoch,
        ))
        .into());
    }

    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    if let Some(existing) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? {
        return Err(ApplyRejection::conflict(format!(
            "table {} already has active split op {} in phase {:?}",
            op.table_id, existing.op_id, existing.phase
        ))
        .into());
    }
    TABLE_SPLIT_OPS_TABLE.put_into(&mut split_tbl, key.as_slice(), &op)?;
    drop(split_tbl);

    meta.next_partition_id = meta
        .next_partition_id
        .max(op.new_partition_id.get().saturating_add(1));
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_split_ops: vec![op],
            ..CatalogSnapshotDelta::default()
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

pub(super) fn apply_abort_table_split(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    op_id: u64,
) -> ApplyResult {
    table_id.validate().map_err(ApplyRejection::invalid)?;
    let key = table_id.get().to_be_bytes();
    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let mut op = TABLE_SPLIT_OPS_TABLE
        .get_from(&split_tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!("no active split op for table {table_id}"))
        })?;
    if op.op_id != op_id {
        return Err(ApplyRejection::conflict(format!(
            "table split op_id mismatch: expected {}, active {}",
            op_id, op.op_id
        ))
        .into());
    }
    if op.phase == TableSplitPhase::Purging {
        return Err(ApplyRejection::conflict(format!(
            "cannot abort committed split op {op_id} in Purging phase"
        ))
        .into());
    }
    op.phase = TableSplitPhase::Aborting;
    TABLE_SPLIT_OPS_TABLE.put_into(&mut split_tbl, key.as_slice(), &op)?;
    drop(split_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_split_ops: vec![op],
            ..CatalogSnapshotDelta::default()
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

pub(super) fn apply_complete_table_split(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    op_id: u64,
) -> ApplyResult {
    table_id.validate().map_err(ApplyRejection::invalid)?;
    let key = table_id.get().to_be_bytes();
    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let Some(op) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? else {
        meta.revision = meta.revision.saturating_add(1);
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    };
    if op.op_id != op_id {
        return Err(ApplyRejection::conflict(format!(
            "table split op_id mismatch: expected {}, active {}",
            op_id, op.op_id
        ))
        .into());
    }
    if op.phase == TableSplitPhase::Preparing {
        return Err(ApplyRejection::conflict(format!(
            "cannot complete split op {op_id} while still in Preparing phase"
        ))
        .into());
    }
    split_tbl.remove(key.as_slice())?;
    drop(split_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_split_ops: vec![table_id],
            ..CatalogSnapshotDelta::default()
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

pub(super) fn apply_flip_partition_directory(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    input: FlipDirectoryInput,
) -> ApplyResult {
    let FlipDirectoryInput {
        table_id,
        expected_epoch,
        op_id,
        directory,
        replica_groups,
        audit,
    } = input;
    table_id.validate().map_err(ApplyRejection::invalid)?;
    directory.validate().map_err(ApplyRejection::invalid)?;
    if directory.table_id != table_id {
        return Err(ApplyRejection::invalid_arg(
            "partition directory table_id mismatches command table_id",
        )
        .into());
    }
    for group in &replica_groups {
        group.validate().map_err(ApplyRejection::invalid)?;
    }

    ensure_no_pending_schema_publication(tx, table_id)?;
    let dir_key = table_id.get().to_be_bytes();
    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let current = PARTITION_DIRECTORIES_TABLE
        .get_from(&dir_tbl, dir_key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "partition directory for table {table_id} not found"
            ))
        })?;

    if current.epoch != expected_epoch {
        return Err(ApplyRejection::conflict(directory_epoch_mismatch_message(
            expected_epoch,
            current.epoch,
        ))
        .into());
    }
    if directory.epoch != expected_epoch.saturating_add(1) {
        return Err(ApplyRejection::conflict(format!(
            "partition directory epoch must advance from {expected_epoch} to {}, got {}",
            expected_epoch.saturating_add(1),
            directory.epoch
        ))
        .into());
    }

    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let updated_split_op =
        if let Some(mut op) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, dir_key.as_slice())? {
            if op_id != Some(op.op_id) {
                return Err(ApplyRejection::conflict(format!(
                    "table {table_id} has active split op {} (caller supplied {:?})",
                    op.op_id, op_id
                ))
                .into());
            }
            if op.phase != TableSplitPhase::Preparing {
                return Err(ApplyRejection::conflict(format!(
                    "table split op {} cannot flip from phase {:?}",
                    op.op_id, op.phase
                ))
                .into());
            }
            ensure_schema_version_for_split(tx, table_id, op.expected_schema_version, "flip")?;
            op.phase = TableSplitPhase::Purging;
            TABLE_SPLIT_OPS_TABLE.put_into(&mut split_tbl, dir_key.as_slice(), &op)?;
            Some(op)
        } else if let Some(req_op_id) = op_id {
            return Err(ApplyRejection::conflict(format!(
                "table split op {req_op_id} not found for table {table_id}"
            ))
            .into());
        } else {
            None
        };
    drop(split_tbl);

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    validate_partition_groups(&grp_tbl, &directory, &replica_groups)?;
    for group in &replica_groups {
        REPLICA_GROUPS_TABLE.put_into(&mut grp_tbl, group.group_id.as_bytes().as_slice(), group)?;
    }
    drop(grp_tbl);

    PARTITION_DIRECTORIES_TABLE.put_into(&mut dir_tbl, dir_key.as_slice(), &directory)?;
    drop(dir_tbl);

    let entry = if let Some(audit_input) = audit {
        let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
        Some(Box::new(append_audit_entry(
            &mut audit_tbl,
            &mut meta.audit_head_seq,
            &mut meta.audit_head_hash,
            audit_input,
        )?))
    } else {
        None
    };

    advance_table_counters(meta, None, &directory);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_directories: vec![directory],
            upsert_split_ops: updated_split_op.into_iter().collect(),
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}
