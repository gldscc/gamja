use super::TableRuntime;
use contracts::table::{
    EnsurePlatformTableSpec, EnsurePlatformTablesReply, EnsurePlatformTablesRequest,
    PlatformTableEnsurePort, TableSchema,
};
use model::Result;

impl TableRuntime {
    /// Verifies that an existing platform table matches `spec`, running any registered
    /// recoverable schema migration in place on the owning `TableEngine`.
    pub fn ensure_platform_table_migrated(
        &self,
        existing: &TableSchema,
        spec: &EnsurePlatformTableSpec,
    ) -> Result<TableSchema> {
        let migrated = self.engine.ensure_platform_table_migrated(existing, spec)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(migrated)
    }
}

impl PlatformTableEnsurePort for TableRuntime {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        self.runtime.require_healthy()?;

        let _guard = self.ensure_lock.lock();
        let reply = self.engine.ensure_platform_tables(req)?;
        self.metrics.refresh_inventory(&self.engine);
        Ok(reply)
    }
}
