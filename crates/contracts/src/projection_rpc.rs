//! Typed `:7000` RPC wire contract for `/v1/projection/*` (promoting `__gamja_projection`).

use crate::{
    rpc_wire::{decode_rpc_wire, encode_rpc_wire},
    unified_view::{CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionRef},
};
use model::{Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Canonical `:7000` RPC paths for read-only and read-write unified projection operations.
pub const PATH_PROJECTION_READ: &str = "/v1/projection/read";
pub const PATH_PROJECTION_WRITE: &str = "/v1/projection/write";

/// Typed binary-framed request routed to `/v1/projection/read` or `/v1/projection/write`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ProjectionRpcReq {
    List,
    Get(ProjectionId),
    Create(Box<CreateProjectionReq>),
    Delete(DeleteProjectionReq),
}

/// Typed binary-framed reply returned by `/v1/projection/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ProjectionRpcResp {
    List(Vec<ProjectionRef>),
    Get(Option<ProjectionRef>),
    Create(ProjectionRef),
    Unit,
}

pub fn encode_projection_rpc_req(req: &ProjectionRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ProjectionRpcWire, req)
}

pub fn decode_projection_rpc_req(bytes: &[u8]) -> Result<ProjectionRpcReq> {
    decode_rpc_wire(Magic::ProjectionRpcWire, bytes)
}

pub fn encode_projection_rpc_resp(resp: &ProjectionRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ProjectionRpcWire, resp)
}

pub fn decode_projection_rpc_resp(bytes: &[u8]) -> Result<ProjectionRpcResp> {
    decode_rpc_wire(Magic::ProjectionRpcWire, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn projection_rpc_wire_codec_contract() {
        let req = ProjectionRpcReq::List;
        let resp = ProjectionRpcResp::Unit;
        assert_codec_contract(&req, encode_projection_rpc_req, decode_projection_rpc_req);
        assert_codec_contract(
            &resp,
            encode_projection_rpc_resp,
            decode_projection_rpc_resp,
        );
    }
}
