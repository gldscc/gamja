#![forbid(unsafe_code)]
//! Shared `StateStore`-tunneled RPC wire contract for branch-qualified table & vector operations
//! exchanged between `gamja-gw-table` and `gamja-agent`.

use super::{
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
    MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
    ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
    VectorQueryResp,
};
use model::Error;
use serde::{Deserialize, Serialize};

/// State namespace registered on `gamja-agent` for branch-qualified table & vector operations.
pub const BRANCH_TABLE_STATE_NS: &str = "__gamja_table_branch";

/// State key prefix used when staging payloads exceeding `MAX_STATE_KEY_BYTES`.
pub const BRANCH_STAGING_PREFIX: &str = "__br_stage/";

/// Wire request tunneled over [`BRANCH_TABLE_STATE_NS`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchTableRpcReq {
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

/// Structured wire error preserving [`model::Error`] classification across the state channel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRpcError {
    pub kind: String,
    pub message: String,
}

impl BranchRpcError {
    /// Classify a domain [`model::Error`] into a wire-safe [`BranchRpcError`].
    pub fn from_model(err: &Error) -> Self {
        let kind = match err {
            Error::InvalidArgument(_) | Error::InvalidInput(_) => "invalid_argument",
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

/// Wire response tunneled over [`BRANCH_TABLE_STATE_NS`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchTableRpcResp {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_rpc_error_classifies_model_errors_and_roundtrips_json() -> model::Result<()> {
        let cases = [
            (Error::InvalidArgument("bad"), "invalid_argument"),
            (Error::InvalidInput("parse".into()), "invalid_argument"),
            (Error::NotFound, "not_found"),
            (Error::Conflict("epoch".into()), "conflict"),
            (Error::Unauthorized, "unauthorized"),
            (
                Error::ResourceExhausted("full".into()),
                "resource_exhausted",
            ),
            (Error::Corruption("crc".into()), "corruption"),
            (Error::OutcomeUnknown("timeout".into()), "outcome_unknown"),
            (Error::Io(std::io::Error::other("io")), "internal"),
        ];
        for (err, expected_kind) in cases {
            let wire = BranchRpcError::from_model(&err);
            assert_eq!(wire.kind, expected_kind);
            let resp = BranchTableRpcResp::Err(wire.clone());
            let json =
                serde_json::to_vec(&resp).map_err(|e| Error::OutcomeUnknown(e.to_string()))?;
            let decoded: BranchTableRpcResp =
                serde_json::from_slice(&json).map_err(|e| Error::OutcomeUnknown(e.to_string()))?;
            assert_eq!(decoded, BranchTableRpcResp::Err(wire));
        }
        Ok(())
    }
}
