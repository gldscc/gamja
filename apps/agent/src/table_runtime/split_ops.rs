//! `TableSplitPort` implementation for [`TableRuntime`].

use super::TableRuntime;
use contracts::table::{TableId, TableSchema};
use model::{Error, Result};
use transport::TableSplitPort;

impl TableSplitPort for TableRuntime {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .find_median_split_key(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine
                .export_range_snapshot(table_id, start_pk, end_pk)
        })
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.runtime.require_healthy()?;
        self.timed_read(|| {
            self.engine.export_range_snapshot_page(
                table_id,
                start_pk,
                end_pk,
                after_key,
                max_page_bytes,
            )
        })
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let res = self.timed_write(|| self.engine.import_range_snapshot_for_op(bytes, op_id));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn seal_split_range(&self, req: &contracts::table::SplitSealReq) -> Result<u64> {
        let res = self.timed_write(|| self.engine.seal_split_range(req));
        if res.is_ok() {
            self.metrics.record_split();
        }
        res
    }

    fn purge_fenced_out_split_range(
        &self,
        req: &contracts::table::SplitPurgeReq,
    ) -> Result<contracts::table::SplitPurgePage> {
        let res = self.timed_write(|| self.engine.purge_fenced_out_split_range(req));
        if res.is_ok() {
            self.metrics.refresh_inventory(&self.engine);
        }
        res
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        self.runtime.require_healthy()?;
        // Only the initial catalog revision may install a schema. Publications
        // are strictly update-only, even when a delayed RPC arrives after drop.
        if schema.schema_version != 0 {
            return self
                .timed_write(|| self.engine.sync_table_schema_revision(schema))
                .map(|_| ());
        }
        match self.engine.get_table_schema(schema.id) {
            Ok(_) => {
                return self
                    .timed_write(|| self.engine.sync_table_schema_revision(schema))
                    .map(|_| ());
            }
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
        match self.create_table(schema) {
            Ok(()) => Ok(()),
            Err(Error::Conflict(msg)) => match self.engine.get_table_schema(schema.id) {
                Ok(existing) if *existing == *schema => Ok(()),
                _ => Err(Error::Conflict(msg)),
            },
            Err(err) => Err(err),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        match self.delete_table(table_id) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}
