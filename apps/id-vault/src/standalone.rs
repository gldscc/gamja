//! Standalone single-node `TableEngine` wiring implementing `PlatformTableEnsurePort` + `PartitionDirectoryPort`.

use contracts::{
    replication::ReplicaGroupId,
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange,
        PlatformTableEnsurePort, TableId, TableName, TablePort, TableSchema,
    },
};
use model::{Error, Result, time::now_ms};
use std::{path::Path, sync::Arc};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

pub(crate) struct StandaloneEngineAdapter {
    pub engine: Arc<TableEngine>,
}

pub(crate) fn open_standalone_table_port(
    data_dir: &Path,
) -> Result<(Arc<dyn TablePort>, Arc<StandaloneEngineAdapter>)> {
    std::fs::create_dir_all(data_dir)?;
    let img = data_dir.join("gamja-id.img");
    let group = if img.exists() {
        Group::open(&[img])?
    } else {
        Group::create_image(&img, 64 * 1024 * 1024)?
    };
    let vol = Arc::new(Store::new(group, Limits::default())?);
    let engine = Arc::new(TableEngine::new(vol));
    let adapter = Arc::new(StandaloneEngineAdapter {
        engine: Arc::clone(&engine),
    });
    let port: Arc<dyn TablePort> = engine;
    Ok((port, adapter))
}

impl PlatformTableEnsurePort for StandaloneEngineAdapter {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let mut next_id = self
            .engine
            .list_tables()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let mut ensured = Vec::with_capacity(req.tables.len());
        for spec in &req.tables {
            let tname = TableName::parse(&spec.name)?;
            match self.engine.get_table_schema_by_name(&tname) {
                Ok(existing) => {
                    if !spec.matches_existing(&existing) {
                        return Err(Error::Conflict(
                            format!("platform table '{}' schema conflict", spec.name).into(),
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
                    let tid = TableId(next_id);
                    next_id = next_id.saturating_add(1);
                    let schema = spec.to_table_schema(tid, now_ms())?;
                    self.engine.create_table(&schema)?;
                    ensured.push(EnsuredPlatformTable {
                        table_id: tid,
                        name: tname.to_string(),
                        service: spec.service,
                        created: true,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(EnsurePlatformTablesReply { tables: ensured })
    }
}

impl PartitionDirectoryPort for StandaloneEngineAdapter {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.engine.get_table_schema(table_id).map(|s| (*s).clone())
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.engine
            .get_table_schema_by_name(name)
            .map(|s| (*s).clone())
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![self.route_key(table_id, &[])?],
        })
    }

    fn route_key(&self, table_id: TableId, _pk_bytes: &[u8]) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([1u8; 16]),
            epoch: 1,
        })
    }
}
