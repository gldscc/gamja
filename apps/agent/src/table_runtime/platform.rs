use super::TableRuntime;
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
    PlatformTableEnsurePort, TableId, TableName,
};
use model::{Error, Result, io::Class};
use pki::now_ms;

impl PlatformTableEnsurePort for TableRuntime {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.runtime.require_healthy()?;

        let _guard = self.ensure_lock.lock();
        model::io::with_class(Class::Control, || {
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
                let table_name = TableName::parse(&spec.name)?;
                match self.engine.get_table_schema_by_name(&table_name) {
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
                        let schema = spec.to_table_schema(table_id, now_ms())?;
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
                                let existing = self.engine.get_table_schema_by_name(&table_name)?;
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
