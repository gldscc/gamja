//! Schema-fenced data port selection and shard routing for scans and vector operations.
#![forbid(unsafe_code)]

use super::MicroStoreTableRouter;
use crate::table_runtime::TableRuntime;
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, ScanReq, ScanResp, TableId, TablePort, TableScanPort, VectorQueryReq,
    VectorQueryResp, VectorSearchPort,
};
use model::Result;
use std::sync::Arc;

impl MicroStoreTableRouter {
    pub(super) fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    pub(super) fn table_port_for_runtime(&self, rt: Arc<TableRuntime>) -> Arc<dyn TablePort> {
        if self.schema_fences.is_empty() {
            rt
        } else {
            Arc::new(rt.engine().with_schema_fences(&self.schema_fences))
        }
    }

    pub(super) fn table_port_for_table(&self, table_id: TableId) -> Result<Arc<dyn TablePort>> {
        let rt = self.engine_for_table(table_id)?;
        Ok(self.table_port_for_runtime(rt))
    }

    fn scan_port_for_table(&self, table_id: TableId) -> Result<Arc<dyn TableScanPort>> {
        let rt = self.engine_for_table(table_id)?;
        if self.schema_fences.is_empty() {
            Ok(rt)
        } else {
            Ok(Arc::new(
                rt.engine().with_schema_fences(&self.schema_fences),
            ))
        }
    }

    fn vector_port_for_table(&self, table_id: TableId) -> Result<Arc<dyn VectorSearchPort>> {
        let rt = self.engine_for_table(table_id)?;
        if self.schema_fences.is_empty() {
            Ok(rt)
        } else {
            Ok(Arc::new(
                rt.engine().with_schema_fences(&self.schema_fences),
            ))
        }
    }
}

impl TableScanPort for MicroStoreTableRouter {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.scan_port_for_table(req.table_id)?.scan(req)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl VectorSearchPort for MicroStoreTableRouter {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.vector_port_for_table(req.table_id)?.vector_query(req)
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.vector_port_for_table(req.table_id)?
            .compact_vectors(req)
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.vector_port_for_table(req.table_id)?.hybrid_query(req)
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.vector_port_for_table(req.table_id)?
            .multi_vector_query(req)
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}
