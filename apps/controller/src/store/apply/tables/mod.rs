mod schema_pub;

use self::schema_pub::{
    apply_complete_table_schema_publication, apply_update_table_schema,
    ensure_no_pending_schema_publication, ensure_schema_version_for_split,
};
use super::{
    ApplyError, ApplyRejection, ApplyResult,
    platform_ids::{TableIdOwners, apply_reserve_platform_table_ids},
};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES_TABLE, PLATFORM_TABLE_IDS_TABLE,
    REPLICA_GROUPS_TABLE, TABLE_CATALOG_TABLE, TABLE_SCHEMA_PUBLICATIONS_TABLE,
    TABLE_SPLIT_OPS_TABLE,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta, TableSplitOp, TableSplitPhase},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{
        PartitionDirectorySnapshot, TableId, TableSchema, directory_epoch_mismatch_message,
        table_id_conflict, table_id_exists_message, table_name_exists_message,
    },
};

pub(super) fn apply_create_table(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schema: TableSchema,
    directory: PartitionDirectorySnapshot,
    replica_groups: Vec<ReplicaGroupRecord>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    schema.validate().map_err(ApplyRejection::invalid)?;
    directory.validate().map_err(ApplyRejection::invalid)?;
    if directory.table_id != schema.id {
        return Err(ApplyRejection::invalid_arg(
            "partition directory table_id mismatches table schema id",
        )
        .into());
    }
    for group in &replica_groups {
        group.validate().map_err(ApplyRejection::invalid)?;
    }

    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    if tbl.get(schema.name.as_bytes())?.is_some() {
        return Err(ApplyRejection::conflict(table_name_exists_message(&schema.name)).into());
    }
    if tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("table_catalog limit reached").into());
    }

    let dir_key = schema.id.get().to_be_bytes();
    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let holder = {
        let platform = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
        TableIdOwners {
            catalog: &tbl,
            directories: &dir_tbl,
            platform: &platform,
        }
        .holder(schema.id)?
    };
    match holder {
        None => {}
        Some(holder) if holder.starts_with(contracts::table::PLATFORM_TABLE_PREFIX) => {
            let err = table_id_conflict(schema.id, &schema.name, &holder);
            let message = err.message().unwrap_or_default().to_owned();
            return Err(ApplyRejection::conflict(message).into());
        }
        Some(_) => {
            return Err(ApplyRejection::conflict(table_id_exists_message(schema.id)).into());
        }
    }

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    validate_partition_groups(&grp_tbl, &directory, &replica_groups)?;
    for group in &replica_groups {
        REPLICA_GROUPS_TABLE.put_into(&mut grp_tbl, group.group_id.as_bytes().as_slice(), group)?;
    }
    drop(grp_tbl);

    TABLE_CATALOG_TABLE.put_into(&mut tbl, schema.name.as_bytes(), &schema)?;
    drop(tbl);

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

    advance_table_counters(meta, Some(schema.id), &directory);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![schema],
            upsert_directories: vec![directory],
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

pub(super) fn apply_delete_table(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_name: String,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let schema = TABLE_CATALOG_TABLE
        .get_from(&tbl, table_name.as_bytes())?
        .ok_or_else(|| ApplyRejection::not_found(format!("table '{table_name}' not found")))?;
    tbl.remove(table_name.as_bytes())?;
    drop(tbl);

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let dir_key = schema.id.get().to_be_bytes();
    dir_tbl.remove(dir_key.as_slice())?;
    drop(dir_tbl);

    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    split_tbl.remove(dir_key.as_slice())?;
    drop(split_tbl);

    let mut pub_tbl = tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
    pub_tbl.remove(dir_key.as_slice())?;
    drop(pub_tbl);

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

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_tables: vec![(schema.id, schema.name)],
            delete_directories: vec![schema.id],
            delete_split_ops: vec![schema.id],
            schema_publications: [(schema.id, None)].into(),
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

struct FlipDirectoryInput {
    table_id: TableId,
    expected_epoch: u64,
    op_id: Option<u64>,
    directory: PartitionDirectorySnapshot,
    replica_groups: Vec<ReplicaGroupRecord>,
    audit: Option<AuditInput>,
}

fn apply_begin_table_split(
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

fn apply_abort_table_split(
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

fn apply_complete_table_split(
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

fn apply_flip_partition_directory(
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

pub(super) fn validate_partition_groups(
    grp_tbl: &kv::Table<'_, '_, &[u8], &[u8]>,
    directory: &PartitionDirectorySnapshot,
    replica_groups: &[ReplicaGroupRecord],
) -> std::result::Result<(), ApplyError> {
    for part in &directory.partitions {
        let in_batch = replica_groups.iter().any(|g| g.group_id == part.group_id);
        if !in_batch && grp_tbl.get(part.group_id.as_bytes().as_slice())?.is_none() {
            return Err(ApplyRejection::not_found(format!(
                "replica group {} not found for partition",
                part.group_id
            ))
            .into());
        }
    }
    Ok(())
}

pub(super) fn advance_table_counters(
    meta: &mut RaftMeta,
    table_id: Option<TableId>,
    directory: &PartitionDirectorySnapshot,
) {
    if let Some(tid) = table_id {
        meta.next_table_id = meta.next_table_id.max(tid.get().saturating_add(1));
    }
    for part in &directory.partitions {
        meta.next_partition_id = meta.next_partition_id.max(part.id.get().saturating_add(1));
    }
}

pub(super) fn apply_tables_command(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    match cmd {
        ControllerCommand::CreateTable {
            schema,
            directory,
            replica_groups,
            audit,
        } => apply_create_table(
            tx,
            meta,
            *schema,
            *directory,
            replica_groups,
            audit.map(|a| *a),
        ),
        ControllerCommand::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update,
        } => apply_update_table_schema(tx, meta, table_id, expected_schema_version, &update),
        ControllerCommand::CompleteTableSchemaPublication {
            table_id,
            schema_version,
            expected_directory_epoch,
        } => apply_complete_table_schema_publication(
            tx,
            meta,
            table_id,
            schema_version,
            expected_directory_epoch,
        ),
        ControllerCommand::DeleteTable { table_name, audit } => {
            apply_delete_table(tx, meta, table_name, audit.map(|a| *a))
        }
        ControllerCommand::ReservePlatformTableIds { records, audit } => {
            apply_reserve_platform_table_ids(tx, meta, records, audit.map(|a| *a))
        }
        ControllerCommand::BeginTableSplit { op } => apply_begin_table_split(tx, meta, *op),
        ControllerCommand::AbortTableSplit { table_id, op_id } => {
            apply_abort_table_split(tx, meta, table_id, op_id)
        }
        ControllerCommand::CompleteTableSplit { table_id, op_id } => {
            apply_complete_table_split(tx, meta, table_id, op_id)
        }
        ControllerCommand::FlipPartitionDirectory {
            table_id,
            expected_epoch,
            op_id,
            directory,
            replica_groups,
            audit,
        } => apply_flip_partition_directory(
            tx,
            meta,
            FlipDirectoryInput {
                table_id,
                expected_epoch,
                op_id: op_id.map(std::num::NonZeroU64::get),
                directory: *directory,
                replica_groups: replica_groups.into_vec(),
                audit: audit.map(|a| *a),
            },
        ),
        ControllerCommand::CreateGenerationTable {
            schema,
            generation,
            directory,
            replica_groups,
            audit,
        } => super::table_generations::apply_create_generation_table(
            tx,
            meta,
            *schema,
            generation,
            *directory,
            replica_groups,
            audit.map(|a| *a),
        ),
        ControllerCommand::SwapTableGeneration {
            table_name,
            expected_old_table_id,
            new_table_id,
            audit,
        } => super::table_generations::apply_swap_table_generation(
            tx,
            meta,
            table_name,
            expected_old_table_id,
            new_table_id,
            audit.map(|a| *a),
        ),
        ControllerCommand::DropGenerationTable { table_id, audit } => {
            super::table_generations::apply_drop_generation_table(
                tx,
                meta,
                table_id,
                audit.map(|a| *a),
            )
        }
        _ => Err(ApplyRejection::invalid_arg("unexpected non-tables command").into()),
    }
}
