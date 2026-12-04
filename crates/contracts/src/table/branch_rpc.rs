#![forbid(unsafe_code)]
//! Shared `StateStore`-tunneled RPC wire contract for branch-qualified table & vector operations
//! exchanged between `gamja-gw-table` and `gamja-agent`.

use super::{
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
    MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
    ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
    VectorQueryResp,
};
use model::{Error, ErrorKind};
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
///
/// `kind` is [`ErrorKind::code`] and `message` the bare detail ([`Error::message`], or the Display
/// text for kinds without one). Senders older than `message_is_detail` put the Display text (with
/// its kind prefix) in `message` and spelled `Io` as `"internal"`; [`Self::into_model`] still
/// decodes that format exactly as before.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchRpcError {
    pub kind: String,
    pub message: String,
    /// `true` when `message` is the bare detail; absent (`false`) from older senders.
    #[serde(default)]
    pub message_is_detail: bool,
}

impl BranchRpcError {
    /// Encode a domain [`model::Error`] for the wire.
    pub fn from_model(err: &Error) -> Self {
        Self {
            kind: err.kind().code().to_owned(),
            message: err.message().map_or_else(|| err.to_string(), str::to_owned),
            message_is_detail: true,
        }
    }

    /// Decode back into the domain error. Unknown kinds decode as [`ErrorKind::Backend`].
    pub fn into_model(self) -> Error {
        let kind = ErrorKind::from_code(&self.kind).unwrap_or(ErrorKind::Backend);
        let message = if self.message_is_detail {
            self.message
        } else {
            legacy_detail(kind, self.message)
        };
        Error::from_kind(kind, message)
    }
}

/// Strip the Display prefix (`"conflict: "`, ...) an older sender put in front of the detail.
fn legacy_detail(kind: ErrorKind, message: String) -> String {
    let empty = Error::from_kind(kind, "");
    if empty.message().is_none() {
        return message;
    }
    let prefix = empty.to_string();
    match message.strip_prefix(prefix.as_str()) {
        Some(detail) => detail.to_owned(),
        None => message,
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

    /// Payloads from senders that predate `message_is_detail` decode as before.
    #[test]
    fn legacy_sender_payloads_decode_to_the_same_error() -> model::Result<()> {
        for (json, expected) in [
            (
                r#"{"Err":{"kind":"conflict","message":"conflict: conditional put check failed"}}"#,
                Error::Conflict("conditional put check failed".into()),
            ),
            (
                r#"{"Err":{"kind":"invalid_argument","message":"invalid argument: bad"}}"#,
                Error::InvalidArgument("bad".into()),
            ),
            (
                r#"{"Err":{"kind":"not_found","message":"not found"}}"#,
                Error::NotFound,
            ),
            (
                r#"{"Err":{"kind":"internal","message":"disk gone"}}"#,
                Error::backend_message("disk gone"),
            ),
            (
                r#"{"Err":{"kind":"some_future_kind","message":"x"}}"#,
                Error::backend_message("x"),
            ),
        ] {
            let resp: BranchTableRpcResp = serde_json::from_str(json)
                .map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
            let BranchTableRpcResp::Err(wire) = resp else {
                return Err(Error::corruption("expected Err"));
            };
            assert!(!wire.message_is_detail);
            let decoded = wire.into_model();
            assert_eq!(decoded.kind(), expected.kind(), "{json}");
            assert_eq!(decoded.message(), expected.message(), "{json}");
            assert_eq!(decoded.to_string(), expected.to_string(), "{json}");
        }
        Ok(())
    }

    /// An old receiver reads `kind`/`message` only; the new field is ignored.
    #[test]
    fn new_payload_keeps_the_legacy_fields() -> model::Result<()> {
        let wire =
            BranchRpcError::from_model(&Error::Conflict("conditional put check failed".into()));
        let value =
            serde_json::to_value(&wire).map_err(|e| Error::OutcomeUnknown(e.to_string().into()))?;
        assert_eq!(value["kind"], "conflict");
        assert_eq!(value["message"], "conditional put check failed");
        Ok(())
    }
}
