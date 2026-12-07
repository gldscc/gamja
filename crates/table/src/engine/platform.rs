//! Platform-managed table synchronous GSI projection, directory lookup, and ensure ports.

use crate::{
    engine::{
        TableEngine,
        codec::encode_lsi_value_with_limit,
        projection::{extract_gsi_keys, project_gsi_item},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, Item,
    PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, PlatformTableEnsurePort,
    ReplicaGroupId, TableId, TableKey, TableName, TableSchema,
};
use model::{Error, Result, io::Class};

/// Projects GSI entries synchronously inside the write transaction for `PlatformManaged` tables.
pub(crate) fn project_gsis_sync(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    key: &TableKey,
    old_item: Option<&Item>,
    new_item: Option<&Item>,
) -> Result<()> {
    if schema.gsis.is_empty() {
        return Ok(());
    }
    let max_item_bytes = schema.max_item_bytes();
    for gsi in &schema.gsis {
        let gsi_id = keys::deterministic_index_id(&gsi.name);
        let old_keys = old_item.and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
        let new_keys = match new_item {
            Some(item) => extract_gsi_keys(item, gsi)?,
            None => None,
        };
        let old_k = match &old_keys {
            Some((gpk, gsk)) => Some(keys::gsi_key(schema.id, gsi_id, gpk, gsk.as_ref(), key)?),
            None => None,
        };
        let new_k = match &new_keys {
            Some((gpk, gsk)) => Some(keys::gsi_key(schema.id, gsi_id, gpk, gsk.as_ref(), key)?),
            None => None,
        };
        if let Some(ok) = &old_k
            && new_k.as_ref() != Some(ok)
        {
            tx.delete(ok)?;
        }
        if let (Some(nk), Some(item)) = (new_k, new_item) {
            let projected = project_gsi_item(item, schema, gsi);
            tx.put_owned(nk, encode_lsi_value_with_limit(&projected, max_item_bytes)?)?;
        }
    }
    Ok(())
}

impl TableEngine {
    fn single_partition_range(&self, table_id: TableId) -> PartitionRange {
        PartitionRange {
            id: self.default_partition_id,
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            epoch: 1,
        }
    }
}

impl PartitionDirectoryPort for TableEngine {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        let schema = TableEngine::get_table_schema(self, table_id)?;
        Ok((*schema).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        let schema = TableEngine::get_table_schema_by_name(self, name)?;
        Ok((*schema).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let schema = TableEngine::get_table_schema(self, table_id)?;
        Ok(PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions: vec![self.single_partition_range(schema.id)],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        let schema = TableEngine::get_table_schema(self, table_id)?;
        Ok(self.single_partition_range(schema.id))
    }

    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        TableEngine::get_table_schema(self, table_id)
            .ok()
            .map(|s| s.is_platform_managed())
    }
}

impl PlatformTableEnsurePort for TableEngine {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let _guard = self.ensure_lock.lock();
        model::io::with_class(Class::Control, || {
            let mut next_id = self
                .list_tables()?
                .iter()
                .map(|s| s.id.get())
                .max()
                .unwrap_or(0)
                .saturating_add(1)
                .max(1);
            let mut ensured = Vec::with_capacity(req.tables.len());

            for spec in &req.tables {
                let table_name = TableName::parse(&spec.name)?;
                match TableEngine::get_table_schema_by_name(self, &table_name) {
                    Ok(existing) => {
                        if !spec.matches_existing(&existing) {
                            return Err(Error::Conflict(
                                format!(
                                    "platform table '{}' exists with conflicting schema",
                                    spec.name
                                )
                                .into(),
                            ));
                        }
                        ensured.push(EnsuredPlatformTable {
                            table_id: existing.id,
                            name: existing.name.clone(),
                            service: spec.service,
                            created: false,
                        });
                    }
                    Err(Error::NotFound) => {
                        let table_id = TableId(next_id);
                        next_id = next_id.saturating_add(1);
                        let schema = spec.to_table_schema(table_id, (self.now_ms)())?;
                        match self.create_table(&schema) {
                            Ok(()) => {
                                ensured.push(EnsuredPlatformTable {
                                    table_id: schema.id,
                                    name: schema.name,
                                    service: spec.service,
                                    created: true,
                                });
                            }
                            Err(Error::Conflict(_)) => {
                                let existing =
                                    TableEngine::get_table_schema_by_name(self, &table_name)?;
                                if !spec.matches_existing(&existing) {
                                    return Err(Error::Conflict(
                                        format!(
                                            "platform table '{}' exists with conflicting schema",
                                            spec.name
                                        )
                                        .into(),
                                    ));
                                }
                                ensured.push(EnsuredPlatformTable {
                                    table_id: existing.id,
                                    name: existing.name.clone(),
                                    service: spec.service,
                                    created: false,
                                });
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    Err(err) => return Err(err),
                }
            }

            Ok(EnsurePlatformTablesReply { tables: ensured })
        })
    }
}
