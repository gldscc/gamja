//! Typed BLAKE3-sealed binary `:7000` extension RPC clients and Shield wire DTOs
//! for branch, table-branch, projection, AutoRAG, and Shield services.

pub mod handlers;
pub mod rdb;

use crate::{
    client::Connection,
    control::{RestoreWormRequest, SealWormRequest},
};
use contracts::{
    auto_rag::rpc::{
        AutoRagRpcReq, AutoRagRpcResp, decode_autorag_rpc_resp, encode_autorag_rpc_req,
    },
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_resp,
        encode_branch_rpc_req,
    },
    events::CloudEvent,
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        decode_projection_rpc_resp, encode_projection_rpc_req,
    },
    rpc_wire::{MAX_EXT_RPC_WIRE_BYTES, decode_rpc_wire, encode_rpc_wire},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply},
    table::{
        BranchTableRpcReq, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL,
        decode_branch_table_rpc_resp, encode_branch_table_rpc_req,
    },
};
use model::{Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};

pub const PATH_AUTORAG_READ: &str = "/v1/autorag/read";
pub const PATH_AUTORAG_EVENT: &str = "/v1/autorag/event";
pub const PATH_AUTORAG_ADMIN: &str = "/v1/autorag/admin";

pub const PATH_SHIELD_READ: &str = "/v1/shield/read";
pub const PATH_SHIELD_EVENT: &str = "/v1/shield/event";
pub const PATH_SHIELD_ADMIN: &str = "/v1/shield/admin";

/// Typed binary-framed request routed to `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcReq {
    Status,
    GetPolicy,
    ListQuarantine,
    ListEvents,
    RecordEvent(CloudEvent),
    UpdatePolicy(ShieldPolicy),
    Quarantine(QuarantinedPrincipal),
    Unquarantine { principal_id: String },
    ReplaceQuarantineList(Vec<QuarantinedPrincipal>),
    WormSeal(SealWormRequest),
    WormRestore(RestoreWormRequest),
    WormDelete { lock_id: String },
}

/// Typed binary-framed reply returned by `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcResp {
    Status(ShieldStatusReply),
    Policy(ShieldPolicy),
    QuarantineList(Vec<QuarantinedPrincipal>),
    Events(Vec<CloudEvent>),
    Unit,
}

pub fn encode_shield_rpc_req(req: &ShieldRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ShieldRpcWire, req)
}

pub fn decode_shield_rpc_req(bytes: &[u8]) -> Result<ShieldRpcReq> {
    decode_rpc_wire(Magic::ShieldRpcWire, bytes)
}

pub fn encode_shield_rpc_resp(resp: &ShieldRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ShieldRpcWire, resp)
}

pub fn decode_shield_rpc_resp(bytes: &[u8]) -> Result<ShieldRpcResp> {
    decode_rpc_wire(Magic::ShieldRpcWire, bytes)
}

#[derive(Clone)]
enum RpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

impl RpcTarget {
    fn connection(&self) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.primary_connection(),
        }
    }

    fn shares_connection(&self, other: &Self) -> bool {
        match (self.connection(), other.connection()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }
}

fn binary_call<Req, Resp>(
    target: &RpcTarget,
    path: &str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let body = encode(req)?;
    let connection = target.connection()?;
    let reply = connection.raw_binary(path, body, MAX_EXT_RPC_WIRE_BYTES)?;
    decode(&reply)
}

/// Keep-alive binary RPC client for `/v1/branch/call`.
#[derive(Clone)]
pub struct BranchClient {
    target: RpcTarget,
}

impl BranchClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }

    pub fn call(&self, req: &BranchRpcReq) -> Result<BranchRpcResp> {
        binary_call(
            &self.target,
            PATH_BRANCH_CALL,
            req,
            encode_branch_rpc_req,
            decode_branch_rpc_resp,
        )
    }
}

/// Keep-alive binary RPC client for `/v1/branch/table`.
#[derive(Clone)]
pub struct BranchTableClient {
    target: RpcTarget,
}

impl BranchTableClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        binary_call(
            &self.target,
            PATH_BRANCH_TABLE_CALL,
            req,
            encode_branch_table_rpc_req,
            decode_branch_table_rpc_resp,
        )
    }
}

/// Keep-alive binary RPC client for `/v1/projection/{read,write}`.
#[derive(Clone)]
pub struct ProjectionClient {
    target: RpcTarget,
}

impl ProjectionClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        let path = match req {
            ProjectionRpcReq::List | ProjectionRpcReq::Get(_) => PATH_PROJECTION_READ,
            ProjectionRpcReq::Create(_) | ProjectionRpcReq::Delete(_) => PATH_PROJECTION_WRITE,
        };
        binary_call(
            &self.target,
            path,
            req,
            encode_projection_rpc_req,
            decode_projection_rpc_resp,
        )
    }
}

/// Keep-alive binary RPC client for `/v1/autorag/{read,event,admin}`.
#[derive(Clone)]
pub struct AutoRagClient {
    target: RpcTarget,
}

impl AutoRagClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        let path = match req {
            AutoRagRpcReq::ListPolicies
            | AutoRagRpcReq::GetStatus { .. }
            | AutoRagRpcReq::ListDlq { .. }
            | AutoRagRpcReq::QueueStats => PATH_AUTORAG_READ,
            AutoRagRpcReq::EnqueueEvent { .. } => PATH_AUTORAG_EVENT,
            AutoRagRpcReq::UpsertPolicy(_)
            | AutoRagRpcReq::EnsureTableAndUpsertPolicy { .. }
            | AutoRagRpcReq::DeletePolicy { .. }
            | AutoRagRpcReq::ReplayDlq { .. }
            | AutoRagRpcReq::DrainNow => PATH_AUTORAG_ADMIN,
        };
        binary_call(
            &self.target,
            path,
            req,
            encode_autorag_rpc_req,
            decode_autorag_rpc_resp,
        )
    }
}

/// Keep-alive binary RPC client for `/v1/shield/{read,event,admin}`.
#[derive(Clone)]
pub struct ShieldClient {
    target: RpcTarget,
}

impl ShieldClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &ShieldRpcReq) -> Result<ShieldRpcResp> {
        let path = match req {
            ShieldRpcReq::Status
            | ShieldRpcReq::GetPolicy
            | ShieldRpcReq::ListQuarantine
            | ShieldRpcReq::ListEvents => PATH_SHIELD_READ,
            ShieldRpcReq::RecordEvent(_) => PATH_SHIELD_EVENT,
            ShieldRpcReq::UpdatePolicy(_)
            | ShieldRpcReq::Quarantine(_)
            | ShieldRpcReq::Unquarantine { .. }
            | ShieldRpcReq::ReplaceQuarantineList(_)
            | ShieldRpcReq::WormSeal(_)
            | ShieldRpcReq::WormRestore(_)
            | ShieldRpcReq::WormDelete { .. } => PATH_SHIELD_ADMIN,
        };
        binary_call(
            &self.target,
            path,
            req,
            encode_shield_rpc_req,
            decode_shield_rpc_resp,
        )
    }
}

pub fn unexpected_rpc_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected RPC reply variant: expected {expected}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn shield_rpc_wire_codec_contract() {
        assert_codec_contract(
            &ShieldRpcReq::Status,
            encode_shield_rpc_req,
            decode_shield_rpc_req,
        );
        assert_codec_contract(
            &ShieldRpcResp::Unit,
            encode_shield_rpc_resp,
            decode_shield_rpc_resp,
        );
    }
}
