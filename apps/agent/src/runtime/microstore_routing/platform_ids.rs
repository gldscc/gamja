//! Platform-table ensure on the multi-disk router: every id comes from the router's
//! [`TableIdAuthorityPort`] (#889). Cluster mode asks the controller catalog; direct mode uses the
//! embedded [`EmbeddedTableIdCatalog`] over this router's durable per-shard watermarks. The agent
//! never mints an id on its own.

use super::table::MicroStoreTableRouter;
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, LocalTableIds,
    PlatformTableEnsurePort, TableName, TableSchema, is_table_id_conflict,
};
use model::{Error, Result, io::Class, log::Field};
use std::sync::atomic::{AtomicU64, Ordering};

static TABLE_ID_CONFLICTS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Fail-closed `TableIdConflict` rejections this agent received from its id authority.
pub fn table_id_conflicts_total() -> u64 {
    TABLE_ID_CONFLICTS_TOTAL.load(Ordering::Relaxed)
}

fn note_conflict(err: Error, table: &str) -> Error {
    if is_table_id_conflict(&err) {
        TABLE_ID_CONFLICTS_TOTAL.fetch_add(1, Ordering::Relaxed);
        model::log::warn(
            "agent.table_ids",
            "platform_table_id_conflict",
            &[
                Field::str("table", table),
                Field::str("conflict", err.message().unwrap_or_default()),
            ],
        );
    }
    err
}

impl LocalTableIds for MicroStoreTableRouter {
    /// Fails closed unless every shard is healthy: a skipped shard could hide its held ids.
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        let healthy = self.router.healthy_shards();
        if healthy.len() != self.router.shards().len() {
            return Err(Error::backend_message(
                "table id floor needs every microstore shard healthy",
            ));
        }
        let (mut watermark, mut max_assigned) = (0, 0);
        for shard in healthy {
            let eng = self.resolve_shard_engine(&shard)?;
            watermark = watermark.max(eng.table_id_watermark()?);
            let held = eng.list_tables()?.iter().map(|s| s.id.get()).max();
            max_assigned = max_assigned.max(held.unwrap_or(0));
        }
        Ok((watermark, max_assigned))
    }
}

impl PlatformTableEnsurePort for MicroStoreTableRouter {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.router.primary_shard().runtime().require_healthy()?;

        let _ddl = self.ddl_lock.lock();
        model::io::with_class(Class::Control, || {
            let mut existing: Vec<Option<TableSchema>> = Vec::with_capacity(req.tables.len());
            for spec in &req.tables {
                match self.lookup_schema_by_name_inner(&TableName::parse(&spec.name)?) {
                    Ok(schema) => existing.push(Some(schema)),
                    Err(Error::NotFound) => existing.push(None),
                    Err(err) => return Err(err),
                }
            }
            // Tables already on disk keep their ids: bind them in the authority (idempotent)
            // before use, failing closed on a conflicting owner instead of renumbering.
            let present: Vec<TableSchema> = existing.iter().flatten().cloned().collect();
            if !present.is_empty() {
                self.table_ids
                    .adopt_platform_tables(&present)
                    .map_err(|err| note_conflict(err, &present[0].name))?;
            }

            let mut ensured = Vec::with_capacity(req.tables.len());
            for (spec, found) in req.tables.iter().zip(existing) {
                if let Some(found) = found {
                    let eng = self.engine_for_table(found.id)?;
                    let migrated = eng.ensure_platform_table_migrated(&found, spec)?;
                    ensured.push(EnsuredPlatformTable {
                        table_id: migrated.id,
                        name: migrated.name,
                        service: spec.service,
                        created: false,
                    });
                    continue;
                }
                // The authority durably binds the id before returning it, so a crash before the
                // local create re-ensures the same id on restart (never reused, never orphaned).
                let table_id = self
                    .table_ids
                    .platform_table_id(spec, self)
                    .map_err(|err| note_conflict(err, &spec.name))?;
                let schema = spec.to_table_schema(table_id, model::time::now_ms())?;
                let shard = self.router.pin_key_healthy(&table_id.0.to_be_bytes())?;
                self.resolve_shard_engine(&shard)?.create_table(&schema)?;
                self.name_index.insert(schema.name.clone(), schema.id);
                ensured.push(EnsuredPlatformTable {
                    table_id: schema.id,
                    name: schema.name,
                    service: spec.service,
                    created: true,
                });
            }
            Ok(EnsurePlatformTablesReply { tables: ensured })
        })
    }
}
