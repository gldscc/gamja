#![forbid(unsafe_code)]
//! Typed `:7000` `BranchRpcHandler` exposing `pool::BranchStore`, `pool::block`, and
//! `TableRuntime` branch operations over `/v1/branch/call` and `/v1/branch/table`.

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
use pool::branch::BranchStore;
use std::sync::Arc;
use transport::BranchRpcHandler;
use volume::Store;

/// Typed `:7000` handler replacing `__gamja_branch` and `__gamja_table_branch` `StateStore` tunnels.
pub struct AgentBranchRpc {
    branches: BranchStore,
    slab: Arc<dyn SlabPort>,
    table_runtime: Arc<TableRuntime>,
    table_router: Option<Arc<MicroStoreTableRouter>>,
    block_router: Option<Arc<MicroStoreBlockRouter>>,
}

impl AgentBranchRpc {
    pub fn new(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        table_runtime: Arc<TableRuntime>,
    ) -> Self {
        Self {
            branches: BranchStore::new(store),
            slab,
            table_runtime,
            table_router: None,
            block_router: None,
        }
    }

    pub fn with_microstore_routers(
        mut self,
        table_router: Option<Arc<MicroStoreTableRouter>>,
        block_router: Option<Arc<MicroStoreBlockRouter>>,
    ) -> Self {
        self.table_router = table_router;
        self.block_router = block_router;
        self
    }

    fn table_runtime_for(&self, table_id: contracts::table::TableId) -> Result<Arc<TableRuntime>> {
        match &self.table_router {
            Some(router) => router.engine_for_table(table_id),
            None => Ok(Arc::clone(&self.table_runtime)),
        }
    }
}

impl BranchRpcHandler for AgentBranchRpc {
    fn handle_branch(&self, req: BranchRpcReq) -> Result<BranchRpcResp> {
        match req {
            BranchRpcReq::ListBranches { scope } => Ok(BranchRpcResp::Branches(
                self.branches.list_branches(scope.as_ref())?,
            )),
            BranchRpcReq::GetBranch(branch_id) => match self.branches.get_branch(&branch_id) {
                Ok(branch) => Ok(BranchRpcResp::Branch(Some(branch))),
                Err(Error::NotFound) => Ok(BranchRpcResp::Branch(None)),
                Err(err) => Err(err),
            },
            BranchRpcReq::ResolveAsOf(as_of) => Ok(BranchRpcResp::ResolvedGen(
                self.branches.resolve_as_of(as_of)?,
            )),
            BranchRpcReq::CreateBranch(req) => Ok(BranchRpcResp::CreatedBranch(
                self.branches.create_branch(&req)?,
            )),
            BranchRpcReq::DiffBranches(req) => {
                Ok(BranchRpcResp::Diff(self.branches.diff_branches(&req)?))
            }
            BranchRpcReq::MergeBranch(req) => {
                Ok(BranchRpcResp::Merge(self.branches.merge_branch(&req)?))
            }
            BranchRpcReq::DeleteBranch(req) => {
                self.branches.delete_branch(&req)?;
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::ListBlockVolumes => {
                let vols = match &self.block_router {
                    Some(router) => router.list_volumes(None, 1024)?,
                    None => pool::block::list_block_volumes(self.branches.store(), None, 1024)?,
                };
                Ok(BranchRpcResp::BlockVolumes(vols))
            }
            BranchRpcReq::GetBlockVolume(vol_id) => {
                let vol = match &self.block_router {
                    Some(router) => router.get_volume(None, vol_id)?,
                    None => pool::block::get_block_volume(self.branches.store(), None, vol_id)?,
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
                let store = match &self.block_router {
                    Some(router) => router.store_for_volume(req.source_volume)?,
                    None => Arc::clone(self.branches.store()),
                };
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
                let store = match &self.block_router {
                    Some(router) => router.store_for_volume(volume)?,
                    None => Arc::clone(self.branches.store()),
                };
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
