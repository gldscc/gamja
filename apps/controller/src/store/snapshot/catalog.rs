use contracts::table::{PartitionDirectorySnapshot, TableId, TableSchema};
use std::{collections::BTreeMap, sync::Arc};

/// Wait-free read projection of all quorum-committed table schemas.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableCatalog {
    pub tables: BTreeMap<String, TableSchema>,
    pub table_ids: BTreeMap<TableId, String>,
}

/// Wait-free read projection of all quorum-committed table partition directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartitionDirectory {
    pub partitions: BTreeMap<TableId, PartitionDirectorySnapshot>,
}

/// Table schemas, ID mappings, and partition directories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct CatalogSnapshot {
    pub(in crate::store) table_catalog: Arc<TableCatalog>,
    pub(in crate::store) partition_directory: Arc<PartitionDirectory>,
}

/// Incremental table catalog and partition directory mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct CatalogSnapshotDelta {
    pub(in crate::store) upsert_tables: Vec<TableSchema>,
    pub(in crate::store) delete_tables: Vec<(TableId, String)>,
    pub(in crate::store) upsert_directories: Vec<PartitionDirectorySnapshot>,
    pub(in crate::store) delete_directories: Vec<TableId>,
}

impl CatalogSnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        self.upsert_tables.extend(other.upsert_tables);
        self.delete_tables.extend(other.delete_tables);
        self.upsert_directories.extend(other.upsert_directories);
        self.delete_directories.extend(other.delete_directories);
    }
}

impl CatalogSnapshot {
    pub(in crate::store) fn apply_delta(&mut self, delta: CatalogSnapshotDelta) {
        if !delta.delete_tables.is_empty() || !delta.upsert_tables.is_empty() {
            let catalog = Arc::make_mut(&mut self.table_catalog);
            for (table_id, name) in delta.delete_tables {
                catalog.tables.remove(&name);
                catalog.table_ids.remove(&table_id);
            }
            for schema in delta.upsert_tables {
                catalog.table_ids.insert(schema.id, schema.name.clone());
                catalog.tables.insert(schema.name.clone(), schema);
            }
        }
        if !delta.delete_directories.is_empty() || !delta.upsert_directories.is_empty() {
            let dirs = Arc::make_mut(&mut self.partition_directory);
            for table_id in delta.delete_directories {
                dirs.partitions.remove(&table_id);
            }
            for dir in delta.upsert_directories {
                dirs.partitions.insert(dir.table_id, dir);
            }
        }
    }
}
