//! Agent `TableRuntime` branch catalog (`BranchStore`), branch query/mutation methods,
//! and `__gamja_table_branch` `StateStore` RPC dispatcher for remote `gamja-gw-table` routing.

use super::TableRuntime;
pub use contracts::table::BRANCH_TABLE_STATE_NS;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    branch::{
        BranchDiffEntry, BranchId, BranchRef, BranchScope, BranchSelector, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    state::RecordVisit,
    table::{
        BRANCH_STAGING_PREFIX, BranchRpcError, BranchTableRpcReq, BranchTableRpcResp,
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use pool::branch::BranchStore;
use std::{collections::BTreeMap, sync::Arc};

const MAX_STAGED_REQUESTS: usize = 512;

impl TableRuntime {
    /// Returns [`BranchStore`] wired to the agent's Tier 1 `pool::approval::Runtime`.
    pub fn branch_store(&self) -> BranchStore {
        BranchStore::with_runtime(Arc::clone(&self.store), Arc::clone(&self.runtime))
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
        self.staged.lock().remove(stage_key).ok_or(Error::NotFound)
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
            .map_err(|_| Error::InvalidArgument("invalid branch table RPC JSON request".into()))?;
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
        serde_json::to_vec(&resp).map_err(Error::backend)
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
            return Err(Error::InvalidArgument(
                "unsupported branch state save key".into(),
            ));
        }
        let mut guard = self.staged.lock();
        if guard.len() >= MAX_STAGED_REQUESTS
            && let Some(oldest) = guard.keys().next().cloned()
        {
            guard.remove(&oldest);
        }
        guard.insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.staged.lock().remove(key);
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
            "apply is not supported on __gamja_table_branch".into(),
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

    #[test]
    fn staged_load_releases_mutex_before_execute() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("branch-handler.img");
        drop(pool::Pool::create_image(
            &img,
            32 << 20,
            volume::Limits::default(),
        )?);
        let rt =
            pool::approval::Runtime::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let handler = Arc::new(BranchTableStateHandler::new(TableRuntime::open(
            rt.pool().raw_store(),
            rt.clone(),
            TableRuntimeConfig::default(),
        )?));
        handler.save("__br_stage/slow-1", br#"{"op":"slow"}"#)?;

        let (entered, (tx, rx)) = (Arc::new(Barrier::new(2)), mpsc::channel::<()>());
        let (h_bg, e_bg) = (Arc::clone(&handler), Arc::clone(&entered));
        let bg = std::thread::spawn(move || {
            h_bg.load_with_executor("staged:__br_stage/slow-1", |b| {
                assert_eq!(b, br#"{"op":"slow"}"#);
                e_bg.wait();
                rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Ok(br#"{"status":"slow-ok"}"#.to_vec())
            })
        });
        entered.wait();
        assert!(handler.staged.try_lock().is_some());
        handler.save("__br_stage/fast-2", br#"{"op":"fast"}"#)?;
        assert_eq!(
            handler
                .load_with_executor("staged:__br_stage/fast-2", |_| Ok(br#"ok"#.to_vec()))?
                .unwrap()
                .as_ref(),
            b"ok"
        );
        tx.send(()).unwrap();
        assert_eq!(
            bg.join().unwrap()?.unwrap().as_ref(),
            br#"{"status":"slow-ok"}"#
        );
        assert!(matches!(
            handler.load("staged:__br_stage/slow-1"),
            Err(Error::NotFound)
        ));
        Ok(())
    }

    #[test]
    fn table_runtime_follower_fences_branch_catalog_overlay_and_auto_rag_writes() -> Result<()> {
        use contracts::{
            auto_rag::CreateAutoRagPolicyReq,
            table::{
                AttributeType, AttributeValue, KeyAttribute, KeySchema, ProvisionedThroughput,
                PutItemReq, ReturnValues, TableId, TableSchema,
            },
        };

        let dir = tempfile::tempdir()?;
        let img = dir.path().join("tr-follower.img");
        drop(pool::Pool::create_image(
            &img,
            64 << 20,
            volume::Limits::default(),
        )?);
        let rt =
            pool::approval::Runtime::open(std::slice::from_ref(&img), volume::Limits::default())?;
        let tr = TableRuntime::open(
            rt.pool().raw_store(),
            rt.clone(),
            TableRuntimeConfig::default(),
        )?;

        let tid = TableId(55);
        tr.create_table(&TableSchema {
            id: tid,
            name: "docs".into(),
            ownership: contracts::table::TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
        })?;
        tr.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse("feat-agent")?,
            parent_branch: None,
            scope: BranchScope::Table("docs".into()),
            as_of: None,
        })?;
        let pol = CreateAutoRagPolicyReq {
            policy_id: "rag-agent-1".into(),
            source_bucket: "corpus".into(),
            prefix_filter: "docs/".into(),
            target_table: "docs".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 64,
            chunk_overlap: 8,
            sparse_bm25: true,
            dense_embed: None,
            max_object_bytes: 1024 * 1024,
            enabled: true,
        }
        .into_policy(1_700_000_000_000)?;
        tr.upsert_auto_rag_policy(&pol)?;

        // Demote runtime to Tier-1 Follower: every branch & Auto-RAG mutation must fail closed.
        rt.set_follower_mode();
        assert!(matches!(
            tr.create_branch(&CreateBranchReq {
                branch_id: BranchId::parse("feat-blocked")?,
                parent_branch: None,
                scope: BranchScope::Table("docs".into()),
                as_of: None,
            }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            tr.record_branch_timestamp(5_000),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            tr.put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item: BTreeMap::from([("pk".into(), AttributeValue::S("k1".into()))]),
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&TableBranchContext {
                    branch_name: Some("feat-agent".into()),
                    as_of_ms: None,
                }),
            ),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            tr.upsert_auto_rag_policy(&pol),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            tr.auto_rag().delete_policy(&pol.policy_id),
            Err(Error::Conflict(_))
        ));
        assert!(tr.auto_rag().get_policy(&pol.policy_id)?.is_some());
        Ok(())
    }
}
