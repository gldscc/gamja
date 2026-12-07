//! Multi-`ReplicaGroup` sharded binary RPC clients for Branch, Projection, and Auto-RAG.

use super::{
    PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ, RpcTarget, binary_call,
    binary_call_keyed, fanout_binary_call, keyed_bytes, unexpected_rpc_reply,
};
use crate::client::Connection;
use contracts::{
    auto_rag::rpc::{
        AutoRagDlqReplayReport, AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp,
        decode_autorag_rpc_resp, encode_autorag_rpc_req,
    },
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, decode_branch_rpc_resp,
        encode_branch_rpc_req,
    },
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        decode_projection_rpc_resp, encode_projection_rpc_req,
    },
};
use model::Result;
use std::collections::BTreeMap;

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
        match req {
            BranchRpcReq::ListBranches { .. } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        BranchRpcResp::Branches(items) => {
                            for item in items {
                                by_id.entry(item.branch_id.clone()).or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("Branches")),
                    }
                }
                Ok(BranchRpcResp::Branches(by_id.into_values().collect()))
            }
            BranchRpcReq::ListBlockVolumes => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )?;
                let mut by_key = BTreeMap::new();
                for page in pages {
                    match page {
                        BranchRpcResp::BlockVolumes(items) => {
                            for item in items {
                                by_key
                                    .entry((item.volume_id.clone(), item.shard.0))
                                    .or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("BlockVolumes")),
                    }
                }
                Ok(BranchRpcResp::BlockVolumes(by_key.into_values().collect()))
            }
            BranchRpcReq::ResolveAsOf(_) => binary_call(
                &self.target,
                PATH_BRANCH_CALL,
                req,
                encode_branch_rpc_req,
                decode_branch_rpc_resp,
            ),
            other => {
                let key = branch_shard_key(other);
                binary_call_keyed(
                    &self.target,
                    &key,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )
            }
        }
    }
}

fn branch_shard_key(req: &BranchRpcReq) -> Vec<u8> {
    match req {
        BranchRpcReq::GetBranch(id) => keyed_bytes(b"branch\0", id.as_bytes()),
        BranchRpcReq::CreateBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::DiffBranches(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::MergeBranch(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::DeleteBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::GetBlockVolume(vol) => keyed_bytes(b"block\0", vol.to_hex().as_bytes()),
        BranchRpcReq::CreateBlockSnapshot(r) => {
            keyed_bytes(b"block\0", r.source_volume.to_hex().as_bytes())
        }
        BranchRpcReq::RestoreBlockSnapshot(r) => keyed_bytes(b"block\0", r.volume_id.as_bytes()),
        BranchRpcReq::ListBranches { .. }
        | BranchRpcReq::ListBlockVolumes
        | BranchRpcReq::ResolveAsOf(_) => Vec::new(),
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
        match req {
            ProjectionRpcReq::List => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_PROJECTION_READ,
                    req,
                    encode_projection_rpc_req,
                    decode_projection_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        ProjectionRpcResp::List(items) => {
                            for item in items {
                                by_id.entry(item.projection_id.clone()).or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("ProjectionList")),
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Get(id) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", id.as_str().as_bytes()),
                PATH_PROJECTION_READ,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
            ProjectionRpcReq::Create(r) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.spec.projection_id.as_str().as_bytes()),
                PATH_PROJECTION_WRITE,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
            ProjectionRpcReq::Delete(r) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.projection_id.as_str().as_bytes()),
                PATH_PROJECTION_WRITE,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
        }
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
        match req {
            AutoRagRpcReq::ListPolicies => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        AutoRagRpcResp::Policies(items) => {
                            for item in items {
                                by_id.entry(item.policy_id.clone()).or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("Policies")),
                    }
                }
                Ok(AutoRagRpcResp::Policies(by_id.into_values().collect()))
            }
            AutoRagRpcReq::ListDlq { policy_id: None } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        AutoRagRpcResp::Dlq(items) => {
                            for item in items {
                                by_id.entry(item.entry_id.clone()).or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("Dlq")),
                    }
                }
                Ok(AutoRagRpcResp::Dlq(by_id.into_values().collect()))
            }
            AutoRagRpcReq::QueueStats => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut total = AutoRagQueueStats::default();
                for page in pages {
                    match page {
                        AutoRagRpcResp::QueueStats(s) => {
                            total.enqueued_total =
                                total.enqueued_total.saturating_add(s.enqueued_total);
                            total.dropped_full_total = total
                                .dropped_full_total
                                .saturating_add(s.dropped_full_total);
                            total.processed_events_total = total
                                .processed_events_total
                                .saturating_add(s.processed_events_total);
                            total.failed_events_total = total
                                .failed_events_total
                                .saturating_add(s.failed_events_total);
                            total.queue_len = total.queue_len.saturating_add(s.queue_len);
                        }
                        _ => return Err(unexpected_rpc_reply("QueueStats")),
                    }
                }
                Ok(AutoRagRpcResp::QueueStats(total))
            }
            AutoRagRpcReq::DrainNow => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_ADMIN,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut drained = 0usize;
                for page in pages {
                    match page {
                        AutoRagRpcResp::Drained(n) => drained = drained.saturating_add(n),
                        _ => return Err(unexpected_rpc_reply("Drained")),
                    }
                }
                Ok(AutoRagRpcResp::Drained(drained))
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id: None, ..
            } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_ADMIN,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut report = AutoRagDlqReplayReport::default();
                for page in pages {
                    match page {
                        AutoRagRpcResp::ReplayReport(r) => {
                            report.attempted = report.attempted.saturating_add(r.attempted);
                            report.recovered = report.recovered.saturating_add(r.recovered);
                            report.still_failing =
                                report.still_failing.saturating_add(r.still_failing);
                            report.replayed_ids.extend(r.replayed_ids);
                        }
                        _ => return Err(unexpected_rpc_reply("ReplayReport")),
                    }
                }
                Ok(AutoRagRpcResp::ReplayReport(report))
            }
            other => {
                let (path, key) = autorag_route(other);
                binary_call_keyed(
                    &self.target,
                    &key,
                    path,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )
            }
        }
    }
}

fn autorag_route(req: &AutoRagRpcReq) -> (&'static str, Vec<u8>) {
    match req {
        AutoRagRpcReq::GetStatus { policy_id }
        | AutoRagRpcReq::ListDlq {
            policy_id: Some(policy_id),
        } => (
            PATH_AUTORAG_READ,
            keyed_bytes(b"autorag\0", policy_id.as_bytes()),
        ),
        AutoRagRpcReq::UpsertPolicy(p) => (
            PATH_AUTORAG_ADMIN,
            keyed_bytes(b"autorag\0", p.policy_id.as_bytes()),
        ),
        AutoRagRpcReq::EnsureTableAndUpsertPolicy { policy, .. } => (
            PATH_AUTORAG_ADMIN,
            keyed_bytes(b"autorag\0", policy.policy_id.as_bytes()),
        ),
        AutoRagRpcReq::DeletePolicy { policy_id }
        | AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id),
            ..
        } => (
            PATH_AUTORAG_ADMIN,
            keyed_bytes(b"autorag\0", policy_id.as_bytes()),
        ),
        AutoRagRpcReq::EnqueueEvent {
            event,
            dataset_hint_id,
        } => {
            let key = match dataset_hint_id {
                Some(ds) => ds.to_be_bytes().to_vec(),
                None => keyed_bytes(
                    b"autorag-event\0",
                    if event.subject.is_empty() {
                        event.source.as_bytes()
                    } else {
                        event.subject.as_bytes()
                    },
                ),
            };
            (PATH_AUTORAG_EVENT, key)
        }
        AutoRagRpcReq::ListPolicies
        | AutoRagRpcReq::ListDlq { policy_id: None }
        | AutoRagRpcReq::QueueStats => (PATH_AUTORAG_READ, Vec::new()),
        AutoRagRpcReq::ReplayDlq {
            policy_id: None, ..
        }
        | AutoRagRpcReq::DrainNow => (PATH_AUTORAG_ADMIN, Vec::new()),
    }
}
