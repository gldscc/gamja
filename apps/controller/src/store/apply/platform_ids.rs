//! Apply-time binding of platform-managed table names to catalog `TableId`s (#889).
//!
//! The decision is delegated to [`TableIdCatalog::reserve`], the single allocation authority;
//! this module only gathers the committed owners of the requested name and id from the Raft
//! state and persists the binding.

use super::{ApplyRejection, ApplyResult};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES_TABLE, PLATFORM_TABLE_IDS_TABLE,
    TABLE_CATALOG_TABLE,
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta},
};
use contracts::table::{
    MAX_PLATFORM_TABLE_IDS, PlatformTableIdRecord, TableId, TableIdCatalog, TableIdReservation,
};
use model::Error;

/// Name of the table currently owning `id` (user table or platform binding), if any.
pub(super) fn table_id_holder(
    tx: &kv::WriteTransaction<'_>,
    id: TableId,
) -> Result<Option<String>, Error> {
    let dirs = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    if dirs.get(id.get().to_be_bytes().as_slice())?.is_some() {
        let catalog = tx.open_table(TABLE_CATALOG_TABLE.def())?;
        let name = TABLE_CATALOG_TABLE
            .scan(&catalog)?
            .into_iter()
            .find(|schema| schema.id == id)
            .map_or_else(|| format!("user table {id}"), |schema| schema.name);
        return Ok(Some(name));
    }
    let platform = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
    Ok(PLATFORM_TABLE_IDS_TABLE
        .scan(&platform)?
        .into_iter()
        .find(|record| record.table_id() == id)
        .map(|record| record.name().to_owned()))
}

fn rejection(err: Error) -> ApplyRejection {
    match err {
        Error::Conflict(message) => ApplyRejection::conflict(message.to_string()),
        other => ApplyRejection::invalid(other),
    }
}

pub(super) fn apply_reserve_platform_table_id(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: PlatformTableIdRecord,
    audit: Option<AuditInput>,
) -> ApplyResult {
    record.validate().map_err(ApplyRejection::invalid)?;
    let key = record.name().as_bytes();
    let by_name = {
        let tbl = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
        PLATFORM_TABLE_IDS_TABLE.get_from(&tbl, key)?
    };
    let holder = match by_name {
        Some(_) => None,
        None => table_id_holder(tx, record.table_id())?,
    };
    let decision =
        TableIdCatalog::reserve(by_name.as_ref(), holder.as_deref(), &record).map_err(rejection)?;
    if decision == TableIdReservation::AlreadyBound {
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    }

    let mut tbl = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
    let len = tbl.len()?;
    if len >= MAX_RECORDS || len >= MAX_PLATFORM_TABLE_IDS as u64 {
        return Err(ApplyRejection::resource_exhausted("platform_table_ids limit reached").into());
    }
    PLATFORM_TABLE_IDS_TABLE.put_into(&mut tbl, key, &record)?;
    drop(tbl);

    let entry = match audit {
        Some(input) => {
            let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
            Some(Box::new(append_audit_entry(
                &mut audit_tbl,
                &mut meta.audit_head_seq,
                &mut meta.audit_head_hash,
                input,
            )?))
        }
        None => None,
    };
    meta.next_table_id = TableIdCatalog::advance_watermark(meta.next_table_id, record.table_id());
    meta.revision = meta.revision.saturating_add(1);

    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        SnapshotDelta {
            catalog: CatalogSnapshotDelta {
                upsert_platform_table_ids: vec![record],
                ..CatalogSnapshotDelta::default()
            },
            ..SnapshotDelta::default()
        },
    ))
}
