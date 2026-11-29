//! Agent `TableRuntime` branch catalog (`BranchStore`), branch query/mutation methods,
//! and `__gamja_table_branch` `StateStore` RPC dispatcher for remote `gamja-gw-table` routing.

use super::TableRuntime;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchScope, BranchSelector,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    state::RecordVisit,
    table::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::{Error, Result};
use pool::branch::BranchStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

/// State namespace exposing branch-qualified table & vector operations over `:7000`.
pub const BRANCH_TABLE_STATE_NS: &str = "__gamja_table_branch";
const BRANCH_STAGING_PREFIX: &str = "__br_stage/";
const MAX_STAGED_REQUESTS: usize = 512;

impl TableRuntime {
    /// Returns Wave 1's [`BranchStore`] backed by the agent's [`volume::Store`].
    pub fn branch_store(&self) -> BranchStore {
        BranchStore::new(Arc::clone(&self.store))
    }

    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        self.branch_store().create_branch(req)
    }

    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.branch_store().get_branch(branch_id)
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        self.branch_store().list_branches(scope)
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>> {
        self.branch_store().diff_branches(req)
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        self.branch_store().merge_branch(req)
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        self.branch_store().delete_branch(req)
    }

    pub fn resolve_branch_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.branch_store().resolve_as_of(as_of)
    }

    pub fn record_branch_timestamp(&self, ts_ms: u64) -> Result<u64> {
        self.engine.record_branch_timestamp(ts_ms)
    }

    pub fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<PutItemResp> {
        self.timed_write(|| self.engine.put_item_branch(req, ctx))
    }

    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        self.timed_read(|| self.engine.get_item_branch(req, ctx))
    }

    pub fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<UpdateItemResp> {
        self.timed_write(|| self.engine.update_item_branch(req, ctx))
    }

    pub fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<DeleteItemResp> {
        self.timed_write(|| self.engine.delete_item_branch(req, ctx))
    }

    pub fn query_branch(
        &self,
        req: &QueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<QueryResp> {
        self.timed_read(|| self.engine.query_branch(req, ctx))
    }

    pub fn scan_branch(&self, req: &ScanReq, ctx: Option<&TableBranchContext>) -> Result<ScanResp> {
        self.timed_read(|| self.engine.scan_branch(req, ctx))
    }

    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        self.engine.vector_query_branch(req, ctx)
    }

    pub fn vector_query_selector(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<VectorQueryResp> {
        self.engine.vector_query_selector(req, selector)
    }

    pub fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<HybridQueryResp> {
        self.engine.hybrid_query_branch(req, ctx)
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        self.engine.multi_vector_query_branch(req, ctx)
    }
}

#[derive(Clone, Debug, Deserialize)]
enum BranchTableRpcReq {
    PutItem {
        req: PutItemReq,
        ctx: TableBranchContext,
    },
    GetItem {
        req: GetItemReq,
        ctx: TableBranchContext,
    },
    UpdateItem {
        req: UpdateItemReq,
        ctx: TableBranchContext,
    },
    DeleteItem {
        req: DeleteItemReq,
        ctx: TableBranchContext,
    },
    Query {
        req: QueryReq,
        ctx: TableBranchContext,
    },
    Scan {
        req: ScanReq,
        ctx: TableBranchContext,
    },
    VectorQuery {
        req: VectorQueryReq,
        ctx: TableBranchContext,
    },
    HybridQuery {
        req: HybridQueryReq,
        ctx: TableBranchContext,
    },
    MultiVectorQuery {
        req: MultiVectorQueryReq,
        ctx: TableBranchContext,
    },
}

#[derive(Clone, Debug, Serialize)]
struct BranchRpcError {
    kind: String,
    message: String,
}

impl BranchRpcError {
    fn from_model(err: &Error) -> Self {
        let kind = match err {
            Error::InvalidArgument(_) => "invalid_argument",
            Error::NotFound => "not_found",
            Error::Conflict(_) => "conflict",
            Error::Unauthorized => "unauthorized",
            Error::ResourceExhausted(_) => "resource_exhausted",
            Error::Corruption(_) => "corruption",
            Error::OutcomeUnknown(_) => "outcome_unknown",
            _ => "internal",
        };
        Self {
            kind: kind.to_owned(),
            message: err.to_string(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
enum BranchTableRpcResp {
    PutItem(PutItemResp),
    GetItem(GetItemResp),
    UpdateItem(UpdateItemResp),
    DeleteItem(DeleteItemResp),
    Query(QueryResp),
    Scan(ScanResp),
    VectorQuery(VectorQueryResp),
    HybridQuery(HybridQueryResp),
    MultiVectorQuery(MultiVectorQueryResp),
    Err(BranchRpcError),
}

/// [`StateStore`] adapter dispatching `__gamja_table_branch` requests to [`TableRuntime`].
pub struct BranchTableStateHandler {
    runtime: Arc<TableRuntime>,
    staged: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl BranchTableStateHandler {
    pub fn new(runtime: Arc<TableRuntime>) -> Self {
        Self {
            runtime,
            staged: Mutex::new(BTreeMap::new()),
        }
    }

    fn take_staged(&self, stage_key: &str) -> Result<Vec<u8>> {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(stage_key)
            .ok_or(Error::NotFound)
    }

    fn load_with_executor(
        &self,
        key: &str,
        exec: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<Option<StateValue>> {
        let payload = if let Some(stage_key) = key.strip_prefix("staged:") {
            let bytes = self.take_staged(stage_key)?;
            exec(&bytes)?
        } else {
            exec(key.as_bytes())?
        };
        Ok(Some(StateValue::from(payload)))
    }

    fn execute(&self, raw_json: &[u8]) -> Result<Vec<u8>> {
        let req: BranchTableRpcReq = serde_json::from_slice(raw_json)
            .map_err(|_| Error::InvalidArgument("invalid branch table RPC JSON request"))?;
        let resp = match req {
            BranchTableRpcReq::PutItem { req, ctx } => {
                match self.runtime.put_item_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::PutItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::GetItem { req, ctx } => {
                match self.runtime.get_item_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::GetItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::UpdateItem { req, ctx } => {
                match self.runtime.update_item_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::UpdateItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::DeleteItem { req, ctx } => {
                match self.runtime.delete_item_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::DeleteItem(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Query { req, ctx } => {
                match self.runtime.query_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::Query(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::Scan { req, ctx } => {
                match self.runtime.scan_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::Scan(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::VectorQuery { req, ctx } => {
                match self.runtime.vector_query_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::VectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::HybridQuery { req, ctx } => {
                match self.runtime.hybrid_query_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::HybridQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
            BranchTableRpcReq::MultiVectorQuery { req, ctx } => {
                match self.runtime.multi_vector_query_branch(&req, Some(&ctx)) {
                    Ok(r) => BranchTableRpcResp::MultiVectorQuery(r),
                    Err(e) => BranchTableRpcResp::Err(BranchRpcError::from_model(&e)),
                }
            }
        };
        serde_json::to_vec(&resp).map_err(|e| Error::Backend(Box::new(e)))
    }
}

impl StateStore for BranchTableStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        self.load_with_executor(key, |bytes| self.execute(bytes))
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if !key.starts_with(BRANCH_STAGING_PREFIX) {
            return Err(Error::InvalidArgument("unsupported branch state save key"));
        }
        let mut guard = self.staged.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_STAGED_REQUESTS
            && let Some(oldest) = guard.keys().next().cloned()
        {
            guard.remove(&oldest);
        }
        guard.insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.staged
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
        Ok(())
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: Vec::new(),
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_table_branch",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table_runtime::TableRuntimeConfig;
    use std::{
        sync::{Barrier, mpsc},
        time::Duration,
    };

    fn test_handler() -> Result<(tempfile::TempDir, Arc<BranchTableStateHandler>)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("branch-handler.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let rt =
            pool::approval::Runtime::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let tbl = TableRuntime::open(
            rt.pool().raw_store(),
            rt.clone(),
            TableRuntimeConfig::default(),
        )?;
        Ok((dir, Arc::new(BranchTableStateHandler::new(tbl))))
    }

    #[test]
    fn staged_load_releases_mutex_before_execute() -> Result<()> {
        let (_dir, handler) = test_handler()?;
        handler.save("__br_stage/slow-1", br#"{"op":"slow"}"#)?;

        let entered = Arc::new(Barrier::new(2));
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let handler_bg = Arc::clone(&handler);
        let entered_bg = Arc::clone(&entered);

        let handle = std::thread::spawn(move || {
            handler_bg.load_with_executor("staged:__br_stage/slow-1", |bytes| {
                assert_eq!(bytes, br#"{"op":"slow"}"#);
                entered_bg.wait();
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("test thread should release blocked execute");
                Ok(br#"{"status":"slow-ok"}"#.to_vec())
            })
        });

        // Wait until the background thread is inside `exec`, then prove `self.staged` is unlocked
        // and concurrent `save` / `load` calls make immediate progress without serializing.
        entered.wait();
        assert!(
            handler.staged.try_lock().is_ok(),
            "self.staged mutex must not be held while execute() runs"
        );

        handler.save("__br_stage/fast-2", br#"{"op":"fast"}"#)?;
        let fast_val = handler
            .load_with_executor("staged:__br_stage/fast-2", |bytes| {
                assert_eq!(bytes, br#"{"op":"fast"}"#);
                Ok(br#"{"status":"fast-ok"}"#.to_vec())
            })?
            .expect("fast staged load value");
        assert_eq!(fast_val.as_ref(), br#"{"status":"fast-ok"}"#);

        release_tx.send(()).expect("send release");
        let slow_val = handle
            .join()
            .expect("background load thread")?
            .expect("slow staged load value");
        assert_eq!(slow_val.as_ref(), br#"{"status":"slow-ok"}"#);

        // Staged entry was removed before execute(); a subsequent load returns NotFound.
        assert!(matches!(
            handler.load("staged:__br_stage/slow-1"),
            Err(Error::NotFound)
        ));
        Ok(())
    }
}
