#![forbid(unsafe_code)]
//! Typed `:7000` `BranchRpcHandler` exposing shard-aware [`MicroStoreBranchRouter`],
//! `pool::block`, and `TableRuntime` branch operations over `/v1/branch/call` and `/v1/branch/table`.

use super::{MicroStoreBranchRouter, StackBranchService};
use crate::{
    runtime::microstore_routing::{MicroStoreBlockRouter, MicroStoreTableRouter},
    table_runtime::{AgentAutoRagRpc, AutoRagBranchReader, BranchGeneration, TableRuntime},
};
use contracts::{
    auto_rag::GenerationRetirement,
    block::{BlockBranchCloneResp, VolumeId},
    branch::{AsOfPoint, BranchFrameFormat, BranchId, BranchRef, BranchStatus},
    branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
    branch_stack::StackBranchPort,
    slab::SlabPort,
    table::{
        BranchRpcError, BranchTableRpcReq, BranchTableRpcResp, TableBranchContext, TableGeneration,
        TableId, TableSchema,
    },
};
use model::{Error, Result};
use std::sync::Arc;
use transport::BranchRpcHandler;

/// Typed `:7000` handler routing COW branch lifecycle and table-branch RPCs across
/// all mounted [`MicroStoreShard`]s via [`MicroStoreBranchRouter`].
pub struct AgentBranchRpc {
    branch_router: Arc<MicroStoreBranchRouter>,
    slab: Arc<dyn SlabPort>,
    table_router: Arc<MicroStoreTableRouter>,
    auto_rag_rpc: Arc<AgentAutoRagRpc>,
    block_router: Option<Arc<MicroStoreBlockRouter>>,
    stack_service: Arc<StackBranchService>,
}

impl AgentBranchRpc {
    pub fn new(
        branch_router: Arc<MicroStoreBranchRouter>,
        slab: Arc<dyn SlabPort>,
        table_router: Arc<MicroStoreTableRouter>,
        auto_rag_rpc: Arc<AgentAutoRagRpc>,
        block_router: Option<Arc<MicroStoreBlockRouter>>,
        stack_service: Arc<StackBranchService>,
    ) -> Self {
        Self {
            branch_router,
            slab,
            table_router,
            auto_rag_rpc,
            block_router,
            stack_service,
        }
    }

    fn table_runtime_for(&self, table_id: contracts::table::TableId) -> Result<Arc<TableRuntime>> {
        self.table_router.engine_for_table(table_id)
    }

    fn all_shards_healthy(&self) -> bool {
        self.branch_router
            .router()
            .shards()
            .iter()
            .all(|shard| !shard.is_fenced())
    }

    fn resolve_branch_fork(
        &self,
        ctx: &TableBranchContext,
    ) -> Result<Option<(u64, Option<BranchRef>)>> {
        let branch = ctx
            .branch_name
            .as_deref()
            .map(BranchId::parse)
            .transpose()?;
        if let Some(branch) = branch.filter(|id| !id.is_main()) {
            let branch_ref = self.branch_router.get_branch(&branch)?.ok_or_else(|| {
                if self.all_shards_healthy() {
                    Error::NotFound
                } else {
                    Error::ResourceExhausted(
                        format!("fork record for branch '{branch}' unavailable").into(),
                    )
                }
            })?;
            if branch_ref.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            return Ok(Some((branch_ref.base_timestamp_ms, Some(branch_ref))));
        }
        Ok(ctx.as_of_ms.map(|timestamp| (timestamp, None)))
    }

    fn auto_index_generation_binding(
        &self,
        ctx: &TableBranchContext,
        name: Option<&str>,
        id: Option<TableId>,
    ) -> Result<Option<BranchGeneration>> {
        let Some((fork_as_of, _)) = self.resolve_branch_fork(ctx)? else {
            return Ok(None);
        };
        self.auto_rag_rpc
            .authority_engine()?
            .auto_rag()
            .branch_generation_binding(name, id, fork_as_of)
    }

    fn auto_index_generation(
        &self,
        ctx: &TableBranchContext,
        name: Option<&str>,
        id: Option<TableId>,
    ) -> Result<Option<BranchGeneration>> {
        let Some((fork_as_of, branch)) = self.resolve_branch_fork(ctx)? else {
            return Ok(None);
        };
        self.auto_rag_rpc
            .authority_engine()?
            .auto_rag()
            .branch_generation(name, id, fork_as_of, |table, pending| {
                self.fork_generation_evidence(branch.as_ref()?, table, pending)
            })
    }

    fn fork_generation_evidence(
        &self,
        branch: &BranchRef,
        table: &str,
        pending: TableId,
    ) -> Option<(Box<TableSchema>, TableGeneration)> {
        let binding = self.table_router.inspect_generation_binding(pending)?;
        let ctx = TableBranchContext {
            branch_name: Some(branch.branch_id.as_str().to_owned()),
            as_of_ms: None,
        };
        match self.branch_router.describe_table(&ctx, table) {
            BranchTableRpcResp::TableSchema(schema) => Some((schema, binding)),
            _ => None,
        }
    }

    // Schema pinning at the gateway means execution can also arrive with a cached TableId.
    fn branch_vector_target<T>(
        &self,
        ctx: &TableBranchContext,
        id: TableId,
        execute: impl FnOnce(&TableRuntime, TableId, &TableBranchContext) -> Result<T>,
    ) -> Result<T> {
        let fork = self.resolve_branch_fork(ctx)?;
        let binding = match &fork {
            Some((fork_as_of, branch)) => self
                .auto_rag_rpc
                .authority_engine()?
                .auto_rag()
                .branch_generation(None, Some(id), *fork_as_of, |table, pending| {
                    self.fork_generation_evidence(branch.as_ref()?, table, pending)
                })?,
            None => None,
        };
        let table_id = binding.as_ref().map_or(id, |binding| binding.id);
        let runtime = self.table_runtime_for(table_id)?;
        let effective_ctx = match (&binding, &fork) {
            (Some(_), Some((fork_as_of, Some(branch)))) => {
                match runtime.get_branch(&branch.branch_id) {
                    Ok(_) => ctx.clone(),
                    Err(Error::NotFound) => TableBranchContext {
                        branch_name: None,
                        as_of_ms: Some(ctx.as_of_ms.unwrap_or(*fork_as_of)),
                    },
                    Err(err) => return Err(err),
                }
            }
            _ => ctx.clone(),
        };
        execute(&runtime, table_id, &effective_ctx).map_err(|error| {
            if let Some(binding) = &binding
                && matches!(error, Error::NotFound)
                && matches!(runtime.get_table_schema(table_id), Err(Error::NotFound))
            {
                return binding.map_schema_error(error);
            }
            error
        })
    }

    fn describe_auto_index_generation(
        &self,
        ctx: &TableBranchContext,
        table: &str,
    ) -> Result<Option<TableSchema>> {
        let Some(binding) = self.auto_index_generation(ctx, Some(table), None)? else {
            return Ok(None);
        };
        if let Some(schema) = binding.fork_schema {
            return Ok(Some(*schema));
        }
        self.table_router
            .get_table_schema(binding.id)
            .map(Some)
            .map_err(|err| binding.map_schema_error(err))
    }

    fn shard_for_volume(&self, volume: VolumeId) -> Result<Arc<pool::MicroStoreShard>> {
        match &self.block_router {
            Some(router) => router.shard_for_volume(volume),
            None => self.branch_router.router().shard_for_key_healthy(&volume.0),
        }
    }

    fn require_branch_create_active(&self) -> Result<()> {
        match self.branch_router.branch_frame_format() {
            BranchFrameFormat::Gjbr01 => Err(Error::FeatureNotActive),
            BranchFrameFormat::Gjbr02 => Ok(()),
        }
    }
}

impl AutoRagBranchReader for AgentBranchRpc {
    fn list_branches(&self) -> Result<Vec<BranchRef>> {
        if self.all_shards_healthy() {
            let branches = self.branch_router.list_branches(None)?;
            if self.all_shards_healthy() {
                return Ok(branches);
            }
        }
        Err(Error::backend_message(
            "cannot read branches from every shard",
        ))
    }

    fn describe_binding(&self, branch: &BranchId, table: &str) -> Result<Option<TableId>> {
        let ctx = TableBranchContext {
            branch_name: Some(branch.as_str().to_owned()),
            as_of_ms: None,
        };
        match self.auto_index_generation_binding(&ctx, Some(table), None) {
            Ok(Some(binding)) => {
                return Ok((binding.state != GenerationRetirement::Dropped).then_some(binding.id));
            }
            Ok(None) => {}
            Err(Error::NotFound) if self.all_shards_healthy() => return Ok(None),
            Err(err) => return Err(err),
        }
        match self.branch_router.describe_table(&ctx, table) {
            BranchTableRpcResp::TableSchema(schema) => Ok(Some(schema.id)),
            BranchTableRpcResp::Err(error) => match error.into_model() {
                Error::NotFound if self.all_shards_healthy() => Ok(None),
                error => Err(error),
            },
            _ => Err(Error::corruption(
                "unexpected branch DescribeTable response",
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
            BranchRpcReq::CreateBranch(req) => {
                self.require_branch_create_active()?;
                Ok(BranchRpcResp::CreatedBranch(
                    self.branch_router.create_branch(&req)?,
                ))
            }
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
            BranchRpcReq::AdoptLegacyOwner { branch_id, owner } => {
                self.branch_router.adopt_legacy_owner(&branch_id, &owner)?;
                Ok(BranchRpcResp::Unit)
            }
            BranchRpcReq::GetFrameFormat => Ok(BranchRpcResp::FrameFormat(
                self.branch_router.branch_frame_format(),
            )),
            BranchRpcReq::ListBlockVolumes => {
                let vols = match &self.block_router {
                    Some(router) => router.list_volumes(None, 1024)?,
                    None => {
                        let mut out = Vec::new();
                        for shard in self.branch_router.router().healthy_shards() {
                            out.extend(shard.list_block_volumes(None, 1024)?);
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
                        let shard = self.shard_for_volume(vol_id)?;
                        shard.get_block_volume(None, vol_id)?
                    }
                };
                Ok(BranchRpcResp::BlockVolume(vol))
            }
            BranchRpcReq::CreateBlockSnapshot(req) => {
                self.require_branch_create_active()?;
                req.source_volume.validate()?;
                let branch_name = req
                    .branch_name
                    .as_deref()
                    .ok_or_else(|| Error::InvalidArgument("missing snapshot branch_name".into()))?;
                let branch_id = BranchId::parse(branch_name)?;
                let as_of = req.as_of_ms.map(AsOfPoint::TimestampMs);
                let shard = self.shard_for_volume(req.source_volume)?;
                let cloned = shard.clone_volume_cow_branch(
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
                let shard = self.shard_for_volume(volume)?;
                let resp = shard.restore_volume_cow_branch(req.shard, volume, &branch_id)?;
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
            BranchTableRpcReq::VectorQuery { mut req, ctx } => {
                match self.branch_vector_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.vector_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::VectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::HybridQuery { mut req, ctx } => {
                match self.branch_vector_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.hybrid_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::HybridQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::MultiVectorQuery { mut req, ctx } => {
                match self.branch_vector_target(&ctx, req.table_id, |rt, table_id, target_ctx| {
                    req.table_id = table_id;
                    rt.multi_vector_query_branch(&req, Some(target_ctx))
                }) {
                    Ok(r) => BranchTableRpcResp::MultiVectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::DescribeTable { ctx, table_name } => {
                match self.describe_auto_index_generation(&ctx, &table_name) {
                    Ok(Some(schema)) => BranchTableRpcResp::TableSchema(Box::new(schema)),
                    Ok(None) => self.branch_router.describe_table(&ctx, &table_name),
                    Err(err) => BranchTableRpcResp::Err(BranchRpcError::from_model(&err)),
                }
            }
        })
    }

    fn handle_stack_branch(&self, req: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        Ok(match req {
            StackBranchRpcReq::Create { ctx, req } => {
                StackBranchRpcResp::Stack(self.stack_service.create(&ctx, req))
            }
            StackBranchRpcReq::Get { ctx, name } => {
                StackBranchRpcResp::Stack(self.stack_service.get(&ctx, &name))
            }
            StackBranchRpcReq::List { ctx, req } => {
                StackBranchRpcResp::Page(self.stack_service.list(&ctx, req))
            }
            StackBranchRpcReq::Delete { ctx, name } => {
                StackBranchRpcResp::Unit(self.stack_service.delete(&ctx, &name))
            }
        })
    }
}
