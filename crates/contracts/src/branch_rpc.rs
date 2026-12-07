//! Typed `:7000` RPC wire contract for `/v1/branch/call` (promoting `__gamja_branch`).

use crate::{
    block::{
        BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
        BlockVolumeRestoreResp, VolumeId,
    },
    branch::{
        AsOfPoint, BranchDiffEntry, BranchId, BranchRef, BranchScope, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    rpc_wire::{decode_rpc_wire, encode_rpc_wire},
};
use model::{Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Canonical `:7000` multiplexed RPC path for store & block branch operations.
pub const PATH_BRANCH_CALL: &str = "/v1/branch/call";

/// Typed binary-framed request routed to `/v1/branch/call`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchRpcReq {
    ListBranches { scope: Option<BranchScope> },
    GetBranch(BranchId),
    ResolveAsOf(AsOfPoint),
    CreateBranch(CreateBranchReq),
    DiffBranches(DiffBranchReq),
    MergeBranch(MergeBranchReq),
    DeleteBranch(DeleteBranchReq),
    ListBlockVolumes,
    GetBlockVolume(VolumeId),
    CreateBlockSnapshot(BlockBranchCloneReq),
    RestoreBlockSnapshot(BlockVolumeRestoreReq),
}

/// Typed binary-framed reply returned by `/v1/branch/call`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchRpcResp {
    Branches(Vec<BranchRef>),
    Branch(Option<BranchRef>),
    ResolvedGen(u64),
    CreatedBranch(BranchRef),
    Diff(Vec<BranchDiffEntry>),
    Merge(MergeReport),
    Unit,
    BlockVolumes(Vec<BlockVolumeInfo>),
    BlockVolume(Option<BlockVolumeInfo>),
    BlockSnapshot(BlockBranchCloneResp),
    BlockRestore(BlockVolumeRestoreResp),
}

pub fn encode_branch_rpc_req(req: &BranchRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchRpcWire, req)
}

pub fn decode_branch_rpc_req(bytes: &[u8]) -> Result<BranchRpcReq> {
    decode_rpc_wire(Magic::BranchRpcWire, bytes)
}

pub fn encode_branch_rpc_resp(resp: &BranchRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchRpcWire, resp)
}

pub fn decode_branch_rpc_resp(bytes: &[u8]) -> Result<BranchRpcResp> {
    decode_rpc_wire(Magic::BranchRpcWire, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn branch_rpc_wire_codec_contract() {
        let req = BranchRpcReq::ListBranches { scope: None };
        let resp = BranchRpcResp::ResolvedGen(42);
        assert_codec_contract(&req, encode_branch_rpc_req, decode_branch_rpc_req);
        assert_codec_contract(&resp, encode_branch_rpc_resp, decode_branch_rpc_resp);
    }
}
