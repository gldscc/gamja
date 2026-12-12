//! `TableSplitPort`, `TableDdlPort`, and split-snapshot header decoding for [`MicroStoreTableRouter`].
#![forbid(unsafe_code)]

use super::MicroStoreTableRouter;
use contracts::table::{
    MAX_WIRE_FRAME_BYTES, SplitPurgePage, SplitPurgeReq, SplitSealReq, TableDdlPort, TableId,
    TableSchema, TableSchemaUpdate, TableSpec, decode_table_schema,
};
use model::{Error, Result, binary::Magic};
use transport::TableSplitPort;

impl TableSplitPort for MicroStoreTableRouter {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        self.engine_for_table(table_id)?
            .find_median_split_key(table_id, start_pk, end_pk)
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        self.engine_for_table(table_id)?
            .export_range_snapshot(table_id, start_pk, end_pk)
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        self.engine_for_table(table_id)?.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            after_key,
            max_page_bytes,
        )
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let schema = peek_split_snapshot_schema(bytes)?;
        // A split snapshot carries the fenced source schema and owns target
        // installation, including when that schema is no longer revision zero.
        let _ddl = self.ddl_lock.lock();
        let shard = self.router.pin_key_healthy(&schema.id.0.to_be_bytes())?;
        let eng = self.resolve_shard_engine(&shard)?;
        let res = eng.import_range_snapshot(bytes, op_id);
        match eng.get_table_schema(schema.id) {
            Ok(installed) => {
                self.cache_local_name(&installed);
            }
            Err(Error::NotFound) => {
                self.router.unpin_key(&schema.id.0.to_be_bytes())?;
            }
            Err(_) => {} // Preserve a possibly committed pin when health is uncertain.
        }
        res
    }

    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        self.engine_for_table(req.table_id)?.seal_split_range(req)
    }

    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        self.engine_for_table(req.table_id)?
            .purge_fenced_out_split_range(req)
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        schema.validate()?;
        let _ddl = self.ddl_lock.lock();
        let eng = self.engine_for_table(schema.id)?;
        match eng.get_table_schema(schema.id) {
            Ok(_) => {
                eng.sync_table_schema(schema)?;
                self.cache_local_name(schema);
                Ok(())
            }
            Err(Error::NotFound) => {
                // A primary may have missed CreateTable, regardless of the
                // current revision. Only a still-live catalog incarnation may
                // install a missing schema. Check before allocating a pin,
                // under the same DDL lock as drop_table_schema.
                self.schema_authority.authorize_schema_install(schema)?;
                if self.table_ids.owns_local_ddl() {
                    return self.install_table(schema);
                }
                // The controller owns name uniqueness across shards. A missed drop on
                // another shard must not block installation of a new catalog id.
                self.install_table_on_shard(schema)
            }
            Err(err) => Err(err),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        match self.delete_table(table_id) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(err),
        }
    }
}

impl TableDdlPort for MicroStoreTableRouter {
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        if !self.table_ids.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        let _ddl = self.ddl_lock.lock();
        self.engine_for_table(table_id)?
            .update_table_schema(table_id, expected, update)
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        MicroStoreTableRouter::create_table(self, spec)
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        MicroStoreTableRouter::list_tables(self)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        MicroStoreTableRouter::delete_table(self, table_id)
    }
}

/// Extract the [`TableSchema`] from the `GJSPL1` split snapshot header so `import_range_snapshot`
/// routes deterministically to the owning [`pool::MicroStoreShard`].
fn peek_split_snapshot_schema(bytes: &[u8]) -> Result<TableSchema> {
    const MAGIC: &[u8; 6] = &Magic::TableSplitSnapshot.as_6();
    if bytes.len() > MAX_WIRE_FRAME_BYTES {
        return Err(Error::corruption("split snapshot exceeds 8 MiB limit"));
    }
    if bytes.len() < 18 || &bytes[..6] != MAGIC {
        return Err(Error::corruption("invalid split snapshot magic"));
    }
    let mut cur = model::binary::ByteCursor::new(&bytes[6..]);
    let _epoch = cur.read_u64_be()?;
    let schema_len = cur.read_u32_be()? as usize;
    let schema = decode_table_schema(cur.read_slice(schema_len)?)?;
    schema.validate()?;
    Ok(schema)
}
