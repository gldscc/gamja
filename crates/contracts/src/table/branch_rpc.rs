#![forbid(unsafe_code)]
//! Binary `:7000` RPC wire contract for branch-qualified table & vector operations
//! exchanged between `gamja-gw-table` / `gamja-console` / `gamja-controller` and `gamja-agent`.

use super::{
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
    MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
    ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
    VectorQueryResp,
};
use crate::rpc_wire::{decode_rpc_wire, encode_rpc_wire};
use model::{Error, ErrorKind, Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Canonical `:7000` multiplexed RPC path for branch-qualified Table & Vector operations.
pub const PATH_BRANCH_TABLE_CALL: &str = "/v1/branch/table";

/// Wire request routed to [`PATH_BRANCH_TABLE_CALL`].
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
///
/// `kind` is [`ErrorKind::code`] and `message` is the bare detail ([`Error::message`], or the Display
/// text for kinds without one).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRpcError {
    pub kind: String,
    pub message: String,
}

impl BranchRpcError {
    /// Encode a domain [`model::Error`] for the wire.
    pub fn from_model(err: &Error) -> Self {
        Self {
            kind: err.kind().code().to_owned(),
            message: err.message().map_or_else(|| err.to_string(), str::to_owned),
        }
    }

    /// Decode back into the domain error. Unknown kinds decode as [`ErrorKind::Backend`].
    pub fn into_model(self) -> Error {
        let kind = ErrorKind::from_code(&self.kind).unwrap_or(ErrorKind::Backend);
        Error::from_kind(kind, self.message)
    }
}

/// Wire response tunneled over `/v1/branch/table`.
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

pub fn encode_branch_table_rpc_req(req: &BranchTableRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchTableRpcWire, req)
}

pub fn decode_branch_table_rpc_req(bytes: &[u8]) -> Result<BranchTableRpcReq> {
    decode_rpc_wire(Magic::BranchTableRpcWire, bytes)
}

pub fn encode_branch_table_rpc_resp(resp: &BranchTableRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchTableRpcWire, resp)
}

pub fn decode_branch_table_rpc_resp(bytes: &[u8]) -> Result<BranchTableRpcResp> {
    decode_rpc_wire(Magic::BranchTableRpcWire, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(wire: &BranchRpcError) -> model::Result<BranchRpcError> {
        let json = serde_json::to_vec(&BranchTableRpcResp::Err(wire.clone()))
            .map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
        match serde_json::from_slice(&json)
            .map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?
        {
            BranchTableRpcResp::Err(decoded) => Ok(decoded),
            other => Err(Error::corruption(format!("unexpected {other:?}"))),
        }
    }

    #[test]
    fn branch_rpc_error_uses_the_error_kind_table_and_round_trips() -> model::Result<()> {
        let cases = [
            Error::InvalidArgument("bad".into()),
            Error::invalid_input("parse", "bad"),
            Error::NotFound,
            Error::Conflict("conditional put check failed".into()),
            Error::Unauthorized,
            Error::ResourceExhausted("full".into()),
            Error::Corruption("crc".into()),
            Error::OutcomeUnknown("timeout".into()),
            Error::Io(std::io::Error::other("io")),
            Error::backend_message("boom"),
        ];
        for err in cases {
            let wire = BranchRpcError::from_model(&err);
            assert_eq!(wire.kind, err.kind().code());
            assert_eq!(
                wire.message,
                err.message().map_or_else(|| err.to_string(), str::to_owned)
            );
            let decoded = round_trip(&wire)?;
            assert_eq!(decoded, wire);
            let back = decoded.into_model();
            assert_eq!(back.kind(), err.kind(), "{err:?}");
            assert_eq!(back.to_string(), err.to_string(), "{err:?}");
        }
        for kind in ErrorKind::ALL {
            let wire = BranchRpcError::from_model(&Error::from_kind(kind, "m"));
            assert_eq!(wire.into_model().kind(), kind);
        }
        Ok(())
    }

    #[test]
    fn canonical_payload_preserves_kind_and_detail() -> model::Result<()> {
        let wire =
            BranchRpcError::from_model(&Error::Conflict("conditional put check failed".into()));
        let value =
            serde_json::to_value(&wire).map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
        assert_eq!(value["kind"], "conflict");
        assert_eq!(value["message"], "conditional put check failed");
        Ok(())
    }
}
