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
    let slab: Arc<dyn contracts::slab::SlabPort> = Arc::new(StoreSlabPort::new(Arc::clone(&vol)));
    let engine = Arc::new(TableEngine::new(vol, slab));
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

struct StoreSlabPort {
    store: Arc<Store>,
    next_id: std::sync::atomic::AtomicU64,
}

impl StoreSlabPort {
    fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn key(cid: contracts::slab::ContentId) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[..8].copy_from_slice(b"\x81idslab/");
        out[8..].copy_from_slice(&cid.0);
        out
    }
}

impl contracts::slab::SlabPort for StoreSlabPort {
    fn put(&self, raw: &[u8]) -> Result<contracts::slab::ExtentPtr> {
        let cid = contracts::slab::ContentId::from_bytes(raw);
        let key = Self::key(cid);
        self.store.commit_kv_ops(
            &[volume::KvOp::Put(&key, raw)],
            std::time::Duration::from_secs(5),
        )?;
        Ok(contracts::slab::ExtentPtr {
            content_id: cid,
            slab_id: contracts::slab::SlabId(
                self.next_id
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: contracts::slab::Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(
        &self,
        chunks: &[(&[u8], model::cdc::Sketch)],
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<contracts::slab::ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(
        &self,
        raw: &[u8],
        _frame_bytes: usize,
    ) -> Result<Vec<contracts::slab::ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &contracts::slab::ExtentPtr) -> Result<contracts::slab::ExtentPtr> {
        let _ = self.get(ptr)?;
        Ok(*ptr)
    }

    fn get(&self, ptr: &contracts::slab::ExtentPtr) -> Result<bytes::Bytes> {
        let key = Self::key(ptr.content_id);
        let snap = self.store.snapshot()?;
        snap.get_with(&key, |raw| Ok(bytes::Bytes::copy_from_slice(raw)))?
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[contracts::slab::ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, _ptr: &contracts::slab::ExtentPtr) -> Result<()> {
        Ok(())
    }

    fn compact(&self) -> Result<contracts::slab::CompactReport> {
        Ok(contracts::slab::CompactReport::default())
    }
}
