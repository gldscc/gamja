#![forbid(unsafe_code)]
//! Typed `:7000` `BranchRpcHandler` exposing shard-aware [`MicroStoreBranchRouter`],
//! `pool::block`, and `TableRuntime` branch operations over `/v1/branch/call` and `/v1/branch/table`.

use super::{Catalog, MicroStoreBranchRouter};
use crate::{
    runtime::microstore_routing::{MicroStoreBlockRouter, MicroStoreTableRouter},
    table_runtime::TableRuntime,
};
use contracts::{
    block::{BlockBranchCloneResp, VolumeId},
    branch::{AsOfPoint, BranchId},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    slab::SlabPort,
    table::{BranchRpcError, BranchTableRpcReq, BranchTableRpcResp},
};
use model::{Error, Result};
use pool::MicroStoreRouter;
use std::sync::Arc;
use transport::BranchRpcHandler;

/// Typed `:7000` handler routing COW branch lifecycle and table-branch RPCs across
/// all mounted [`MicroStoreShard`]s via [`MicroStoreBranchRouter`].
pub struct AgentBranchRpc {
    branch_router: Arc<MicroStoreBranchRouter>,
    slab: Arc<dyn SlabPort>,
    table_router: Arc<MicroStoreTableRouter>,
    block_router: Option<Arc<MicroStoreBlockRouter>>,
}

impl AgentBranchRpc {
    pub fn new(
        router: Arc<MicroStoreRouter>,
        catalog: Arc<Catalog>,
        slab: Arc<dyn SlabPort>,
        table_router: Arc<MicroStoreTableRouter>,
        block_router: Option<Arc<MicroStoreBlockRouter>>,
    ) -> Self {
        let branch_router = Arc::new(MicroStoreBranchRouter::new(
            router,
            catalog,
            Arc::clone(&table_router),
        ));
        Self {
            branch_router,
            slab,
            table_router,
            block_router,
        }
    }

    fn table_runtime_for(&self, table_id: contracts::table::TableId) -> Result<Arc<TableRuntime>> {
        self.table_router.engine_for_table(table_id)
    }

    fn store_for_volume(&self, volume: VolumeId) -> Result<Arc<volume::Store>> {
        match &self.block_router {
            Some(router) => router.store_for_volume(volume),
            None => Ok(Arc::clone(
                &self
                    .branch_router
                    .router()
                    .shard_for_key_healthy(&volume.0)?
                    .store,
            )),
        }
    }
}

impl BranchRpcHandler for AgentBranchRpc {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        match req {
            BranchRpcReq::ListBranches { scope } => Ok(BranchRpcResp::Branches(
                self.branch_router.list_branches(scope.as_ref())?,
            )),
            BranchRpcReq::GetBranch(branch_id) => Ok(BranchRpcResp::Branch(
                self.branch_router.get_branch(&branch_id)?,
            )),
            BranchRpcReq::ResolveAsOf(as_of) => Ok(BranchRpcResp::ResolvedGen(
                self.branch_router.resolve_as_of(as_of)?,
            )),
            BranchRpcReq::CreateBranch(req) => Ok(BranchRpcResp::CreatedBranch(
                self.branch_router.create_branch(&req)?,
            )),
            BranchRpcReq::DiffBranches(req) => {
                Ok(BranchRpcResp::Diff(self.branch_router.diff_branches(&req)?))
            }
            BranchRpcReq::MergeBranch(req) => {
                Ok(BranchRpcResp::Merge(self.branch_router.merge_branch(&req)?))
            }
            BranchRpcReq::DeleteBranch(req) => {
                self.branch_router.delete_branch(&req)?;
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::ListBlockVolumes => {
                let vols = match &self.block_router {
                    Some(router) => router.list_volumes(None, 1024)?,
                    None => {
                        let mut out = Vec::new();
                        for shard in self.branch_router.router().healthy_shards() {
                            out.extend(pool::block::list_block_volumes(&shard.store, None, 1024)?);
                        }
                        out.sort_unstable_by(|a, b| {
                            a.volume_id
                                .cmp(&b.volume_id)
                                .then_with(|| a.shard.0.cmp(&b.shard.0))
                        });
                        out.truncate(1024);
                        out
                    }
                };
                Ok(BranchRpcResp::BlockVolumes(vols))
            }
            BranchRpcReq::GetBlockVolume(vol_id) => {
                let vol = match &self.block_router {
                    Some(router) => router.get_volume(None, vol_id)?,
                    None => {
                        let store = self.store_for_volume(vol_id)?;
                        pool::block::get_block_volume(&store, None, vol_id)?
                    }
                };
                Ok(BranchRpcResp::BlockVolume(vol))
            }
            BranchRpcReq::CreateBlockSnapshot(req) => {
                req.source_volume.validate()?;
                let branch_name = req
                    .branch_name
                    .as_deref()
                    .ok_or_else(|| Error::InvalidArgument("missing snapshot branch_name".into()))?;
                let branch_id = BranchId::parse(branch_name)?;
                let as_of = req.as_of_ms.map(AsOfPoint::TimestampMs);
                let store = self.store_for_volume(req.source_volume)?;
                let cloned = pool::block::clone_volume_cow_branch(
                    store,
                    req.shard,
                    req.source_volume,
                    branch_id,
                    as_of,
                    Arc::clone(&self.slab),
                )?;
                Ok(BranchRpcResp::BlockSnapshot(BlockBranchCloneResp {
                    branch_id: cloned.branch_id().as_str().to_owned(),
                    base_generation: cloned.base_generation(),
                    bytes: cloned.bytes(),
                    branch_name: req.branch_name,
                    as_of_ms: req.as_of_ms,
                }))
            }
            BranchRpcReq::RestoreBlockSnapshot(req) => {
                let volume = VolumeId::from_hex(&req.volume_id)?;
                let branch_id = BranchId::parse(&req.branch_id)?;
                let store = self.store_for_volume(volume)?;
                let resp =
                    pool::block::restore_volume_cow_branch(store, req.shard, volume, &branch_id)?;
                Ok(BranchRpcResp::BlockRestore(resp))
            }
        }
    }

    fn handle_table_branch(&self, req: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        Ok(match req {
            BranchTableRpcReq::PutItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.put_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::PutItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::GetItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.get_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::GetItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::UpdateItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.update_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::UpdateItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::DeleteItem { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.delete_item_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::DeleteItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Query { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.query_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::Query(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Scan { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.scan_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::Scan(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::VectorQuery { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.vector_query_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::VectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::HybridQuery { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.hybrid_query_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::HybridQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::MultiVectorQuery { req, ctx } => {
                match self
                    .table_runtime_for(req.table_id)
                    .and_then(|rt| rt.multi_vector_query_branch(&req, Some(&ctx)))
                {
                    Ok(r) => BranchTableRpcResp::MultiVectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
        })
    }
}
