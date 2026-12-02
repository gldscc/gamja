use super::{ApplyRejection, ApplyResult};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES, REPLICA_GROUPS, TABLE_CATALOG,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    decode_guard, encode,
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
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

    let mut tbl = tx.open_table(TABLE_CATALOG)?;
    if tbl.get(schema.name.as_bytes())?.is_some() {
        return Err(
            ApplyRejection::conflict(format!("table '{}' already exists", schema.name)).into(),
        );
    }
    if tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("table_catalog limit reached").into());
    }

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES)?;
    let dir_key = schema.id.get().to_be_bytes();
    if dir_tbl.get(dir_key.as_slice())?.is_some() {
        return Err(
            ApplyRejection::conflict(format!("table ID {} already exists", schema.id)).into(),
        );
    }

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
    for group in &replica_groups {
        let bytes = encode(group)?;
        grp_tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
    }
    for part in &directory.partitions {
        if grp_tbl.get(part.group_id.as_bytes().as_slice())?.is_none() {
            return Err(ApplyRejection::not_found(format!(
                "replica group {} not found for partition",
                part.group_id
            ))
            .into());
        }
    }
    drop(grp_tbl);

    let schema_bytes = encode(&schema)?;
    tbl.insert(schema.name.as_bytes(), schema_bytes.as_slice())?;
    drop(tbl);

    let dir_bytes = encode(&directory)?;
    dir_tbl.insert(dir_key.as_slice(), dir_bytes.as_slice())?;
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
    let mut tbl = tx.open_table(TABLE_CATALOG)?;
    let schema = decode_guard::<TableSchema>(
        tbl.get(table_name.as_bytes())?,
        "corrupt table_catalog record",
    )?
    .ok_or_else(|| ApplyRejection::not_found(format!("table '{table_name}' not found")))?;
    tbl.remove(table_name.as_bytes())?;
    drop(tbl);

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES)?;
    let dir_key = schema.id.get().to_be_bytes();
    dir_tbl.remove(dir_key.as_slice())?;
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

    meta.revision = meta.revision.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_tables: vec![(schema.id, schema.name)],
            delete_directories: vec![schema.id],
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

pub(super) fn apply_flip_partition_directory(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    expected_epoch: u64,
    directory: PartitionDirectorySnapshot,
    replica_groups: Vec<ReplicaGroupRecord>,
    audit: Option<AuditInput>,
) -> ApplyResult {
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

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES)?;
    let dir_key = table_id.get().to_be_bytes();
    let current = decode_guard::<PartitionDirectorySnapshot>(
        dir_tbl.get(dir_key.as_slice())?,
        "corrupt partition_directories record",
    )?
    .ok_or_else(|| {
        ApplyRejection::not_found(format!(
            "partition directory for table {table_id} not found"
        ))
    })?;

    if current.epoch != expected_epoch {
        return Err(ApplyRejection::conflict(format!(
            "partition directory epoch mismatch: expected {expected_epoch}, current {}",
            current.epoch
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

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS)?;
    for group in &replica_groups {
        let bytes = encode(group)?;
        grp_tbl.insert(group.group_id.as_bytes().as_slice(), bytes.as_slice())?;
    }
    for part in &directory.partitions {
        if grp_tbl.get(part.group_id.as_bytes().as_slice())?.is_none() {
            return Err(ApplyRejection::not_found(format!(
                "replica group {} not found for partition",
                part.group_id
            ))
            .into());
        }
    }
    drop(grp_tbl);

    let dir_bytes = encode(&directory)?;
    dir_tbl.insert(dir_key.as_slice(), dir_bytes.as_slice())?;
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

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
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

fn advance_table_counters(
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
        ControllerCommand::DeleteTable { table_name, audit } => {
            apply_delete_table(tx, meta, table_name, audit.map(|a| *a))
        }
        ControllerCommand::FlipPartitionDirectory {
            table_id,
            expected_epoch,
            directory,
            replica_groups,
            audit,
        } => apply_flip_partition_directory(
            tx,
            meta,
            table_id,
            expected_epoch,
            *directory,
            replica_groups,
            audit.map(|a| *a),
        ),
        _ => Err(ApplyRejection::invalid_arg("unexpected non-tables command").into()),
    }
}
