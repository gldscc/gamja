//! `BranchName`/`AsOfMs` request parsing and `StateStore`-tunneled RPC adapter for `gamja-gw-table`.

use crate::{
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    gateway::gateway_backend::LiveTableBackend,
};
pub use contracts::table::{
    BRANCH_STAGING_PREFIX, BRANCH_TABLE_STATE_NS, BranchRpcError, BranchTableRpcReq,
    BranchTableRpcResp,
};
use contracts::{
    StateStore,
    branch::BranchId,
    table::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::Error;
use serde_json::Value;
use std::sync::atomic::{AtomicU64, Ordering};
use transport::AgentPool;

const INLINE_KEY_LIMIT: usize = 6 * 1024;
static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parse optional `BranchName`/`branch_name` and `AsOfMs`/`as_of_ms` fields from JSON body.
pub fn parse_table_branch_context(
    body: &Value,
    is_write: bool,
) -> Result<Option<TableBranchContext>, DynamoError> {
    let Some(obj) = body.as_object() else {
        return Ok(None);
    };

    let raw_branch = extract_dual_field(obj, "BranchName", "branch_name")?;
    let branch_name = match raw_branch {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            let bid =
                BranchId::parse(trimmed).map_err(|e| DynamoError::validation(e.to_string()))?;
            if bid.is_main() {
                None
            } else {
                Some(bid.as_str().to_owned())
            }
        }
        Some(_) => {
            return Err(DynamoError::validation("BranchName must be a string"));
        }
    };

    let raw_as_of = extract_dual_field(obj, "AsOfMs", "as_of_ms")?;
    let as_of_ms = match raw_as_of {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            let ts = n.as_u64().ok_or_else(|| {
                DynamoError::validation(
                    "AsOfMs must be a non-negative integer millisecond timestamp",
                )
            })?;
            Some(ts)
        }
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("latest") {
                None
            } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let ts = trimmed.parse::<u64>().map_err(|_| {
                    DynamoError::validation("AsOfMs string must fit in u64 milliseconds")
                })?;
                Some(ts)
            } else {
                return Err(DynamoError::validation(
                    "AsOfMs must be a Unix millisecond integer or 'latest'",
                ));
            }
        }
        Some(_) => {
            return Err(DynamoError::validation(
                "AsOfMs must be an integer millisecond timestamp or 'latest'",
            ));
        }
    };

    if branch_name.is_none() && as_of_ms.is_none() {
        return Ok(None);
    }
    if is_write && as_of_ms.is_some() {
        return Err(DynamoError::validation(
            "cannot mutate historical AsOfMs branch view",
        ));
    }
    Ok(Some(TableBranchContext {
        branch_name,
        as_of_ms,
    }))
}

fn extract_dual_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    pascal: &str,
    snake: &str,
) -> Result<Option<&'a Value>, DynamoError> {
    match (obj.get(pascal), obj.get(snake)) {
        (Some(a), Some(b)) if a != b => Err(DynamoError::validation(format!(
            "conflicting {pascal} and {snake} fields"
        ))),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

/// Extension port for executing branch-qualified table & vector operations.
pub trait TableBranchPort: Send + Sync {
    fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError>;

    fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError>;

    fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError>;

    fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError>;

    fn query_branch(
        &self,
        req: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError>;

    fn scan_branch(&self, req: &ScanReq, ctx: &TableBranchContext)
    -> Result<ScanResp, DynamoError>;

    fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError>;

    fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError>;

    fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError>;
}

fn branch_rpc_error_to_dynamo(err: BranchRpcError) -> DynamoError {
    match err.kind.as_str() {
        "invalid_argument" => DynamoError::validation(err.message),
        "not_found" => DynamoError::not_found(err.message),
        "conflict" => DynamoErrorMapper::from_model_error(Error::Conflict(err.message)),
        "unauthorized" => DynamoErrorMapper::from_model_error(Error::Unauthorized),
        "resource_exhausted" => {
            DynamoErrorMapper::from_model_error(Error::ResourceExhausted(err.message))
        }
        "corruption" => DynamoErrorMapper::from_model_error(Error::Corruption(err.message)),
        "outcome_unknown" => {
            DynamoErrorMapper::from_model_error(Error::OutcomeUnknown(err.message))
        }
        _ => internal_err(err.message),
    }
}

fn internal_err(msg: impl Into<String>) -> DynamoError {
    DynamoError::new(DynamoErrorCode::InternalServerError, msg)
}

pub(crate) fn send_branch_rpc(
    pool: &AgentPool,
    rpc_req: &BranchTableRpcReq,
) -> Result<BranchTableRpcResp, DynamoError> {
    let client = pool
        .state_client(BRANCH_TABLE_STATE_NS)
        .map_err(DynamoErrorMapper::from_model_error)?;
    let encoded = serde_json::to_string(rpc_req).map_err(|e| internal_err(e.to_string()))?;

    let raw_bytes = if encoded.len() <= INLINE_KEY_LIMIT {
        client
            .load(&encoded)
            .map_err(DynamoErrorMapper::from_model_error)?
    } else {
        let stage_key = format!(
            "{BRANCH_STAGING_PREFIX}{}",
            STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        client
            .save(&stage_key, encoded.as_bytes())
            .map_err(DynamoErrorMapper::from_model_error)?;
        let exec_key = format!("staged:{stage_key}");
        client
            .load(&exec_key)
            .map_err(DynamoErrorMapper::from_model_error)?
    };

    let bytes =
        raw_bytes.ok_or_else(|| internal_err("empty response from branch table state handler"))?;
    let resp: BranchTableRpcResp =
        serde_json::from_slice(&bytes).map_err(|e| internal_err(e.to_string()))?;
    if let BranchTableRpcResp::Err(err) = resp {
        return Err(branch_rpc_error_to_dynamo(err));
    }
    Ok(resp)
}

pub(crate) fn ensure_branch_port(
    port: Option<&dyn TableBranchPort>,
) -> Result<&dyn TableBranchPort, DynamoError> {
    port.ok_or_else(|| {
        DynamoError::validation("branch selector requested, but backend does not support branching")
    })
}

impl TableBranchPort for LiveTableBackend {
    fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::PutItem {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::PutItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch PutItem response")),
        }
    }

    fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::GetItem {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::GetItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch GetItem response")),
        }
    }

    fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::UpdateItem {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::UpdateItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch UpdateItem response")),
        }
    }

    fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::DeleteItem {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::DeleteItem(r) => Ok(r),
            _ => Err(internal_err("unexpected branch DeleteItem response")),
        }
    }

    fn query_branch(
        &self,
        req: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::Query {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Query(r) => Ok(r),
            _ => Err(internal_err("unexpected branch Query response")),
        }
    }

    fn scan_branch(
        &self,
        req: &ScanReq,
        ctx: &TableBranchContext,
    ) -> Result<ScanResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::Scan {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Scan(r) => Ok(r),
            _ => Err(internal_err("unexpected branch Scan response")),
        }
    }

    fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::VectorQuery {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::VectorQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch VectorQuery response")),
        }
    }

    fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::HybridQuery {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::HybridQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch HybridQuery response")),
        }
    }

    fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError> {
        match send_branch_rpc(
            &self.pool,
            &BranchTableRpcReq::MultiVectorQuery {
                req: req.clone(),
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::MultiVectorQuery(r) => Ok(r),
            _ => Err(internal_err("unexpected branch MultiVectorQuery response")),
        }
    }
}
