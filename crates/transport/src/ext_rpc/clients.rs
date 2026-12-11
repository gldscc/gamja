//! Multi-`ReplicaGroup` sharded binary RPC clients for Branch, Projection, and Auto-RAG.

use super::{
    PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ, RpcTarget, binary_call,
    binary_call_keyed, binary_call_on, fanout_binary_call, keyed_bytes, unexpected_rpc_reply,
};
use crate::client::Connection;
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagStatusReply, DLQ_PAGE_SIZE,
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp,
            MAX_AUTORAG_STATUS_BATCH, decode_autorag_rpc_resp, encode_autorag_rpc_req,
        },
        validate_policy_id,
    },
    branch::BranchFrameFormat,
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, PATH_BRANCH_STACK, StackBranchRpcReq,
        StackBranchRpcResp, decode_branch_rpc_resp, decode_stack_branch_rpc_resp,
        encode_branch_rpc_req, encode_stack_branch_rpc_req,
    },
    branch_stack::{
        CreateStackReq, ListStackReq, Page, StackAuthContext, StackBranchError, StackBranchPort,
        StackBranchResult, StackRef,
    },
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        decode_projection_rpc_resp, encode_projection_rpc_req,
    },
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeMap};

fn probe_branch_frame_format(connection: &Connection, body: Vec<u8>) -> Result<BranchFrameFormat> {
    let reply = match connection.raw_binary(PATH_BRANCH_CALL, body, MAX_EXT_RPC_WIRE_BYTES) {
        Ok(reply) => reply,
        Err(err) if is_legacy_frame_probe_rejection(&err) => return Ok(BranchFrameFormat::Gjbr01),
        Err(err) => return Err(err),
    };
    match decode_branch_rpc_resp(&reply)? {
        BranchRpcResp::FrameFormat(format) => Ok(format),
        _ => Err(unexpected_rpc_reply("FrameFormat")),
    }
}

fn is_legacy_frame_probe_rejection(err: &Error) -> bool {
    let message = match err {
        // Released agents reject the unknown request enum variant during wire deserialization.
        Error::Corruption(message) => return message == "invalid RPC wire payload",
        Error::InvalidArgument(message) => Cow::Borrowed(message.as_ref()),
        Error::Backend(cause) => Cow::Owned(cause.to_string()),
        _ => return false,
    };
    message.eq_ignore_ascii_case("unimplemented") || message.eq_ignore_ascii_case("unknown method")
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
            BranchRpcReq::GetFrameFormat => self.frame_format().map(BranchRpcResp::FrameFormat),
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

    fn frame_format(&self) -> Result<BranchFrameFormat> {
        let mut connections = self.target.all_connections()?;
        let body = encode_branch_rpc_req(&BranchRpcReq::GetFrameFormat)?;
        if connections.len() <= 1 {
            let connection = connections.pop().ok_or_else(|| {
                Error::ResourceExhausted("no gamja-agent endpoints available".into())
            })?;
            return probe_branch_frame_format(&connection, body);
        }
        let formats = model::exec::global_fanout_pool().map(connections, move |connection| {
            probe_branch_frame_format(&connection, body.clone())
        })?;
        let mut fleet_format = BranchFrameFormat::Gjbr02;
        for format in formats {
            if format? == BranchFrameFormat::Gjbr01 {
                fleet_format = BranchFrameFormat::Gjbr01;
            }
        }
        Ok(fleet_format)
    }

    pub fn stack_call(&self, req: &StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        binary_call(
            &self.target,
            PATH_BRANCH_STACK,
            req,
            encode_stack_branch_rpc_req,
            decode_stack_branch_rpc_resp,
        )
    }
}

impl StackBranchPort for BranchClient {
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef> {
        let wire = StackBranchRpcReq::Create {
            ctx: ctx.clone(),
            req,
        };
        match self.stack_call(&wire) {
            Ok(StackBranchRpcResp::Stack(res)) => res,
            Ok(_) => Err(StackBranchError::Internal(
                "unexpected stack branch RPC reply variant".into(),
            )),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
        }
    }

    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef> {
        let wire = StackBranchRpcReq::Get {
            ctx: ctx.clone(),
            name: name.to_owned(),
        };
        match self.stack_call(&wire) {
            Ok(StackBranchRpcResp::Stack(res)) => res,
            Ok(_) => Err(StackBranchError::Internal(
                "unexpected stack branch RPC reply variant".into(),
            )),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
        }
    }

    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>> {
        let wire = StackBranchRpcReq::List {
            ctx: ctx.clone(),
            req,
        };
        match self.stack_call(&wire) {
            Ok(StackBranchRpcResp::Page(res)) => res,
            Ok(_) => Err(StackBranchError::Internal(
                "unexpected stack branch RPC reply variant".into(),
            )),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
        }
    }

    fn delete(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<()> {
        let wire = StackBranchRpcReq::Delete {
            ctx: ctx.clone(),
            name: name.to_owned(),
        };
        match self.stack_call(&wire) {
            Ok(StackBranchRpcResp::Unit(res)) => res,
            Ok(_) => Err(StackBranchError::Internal(
                "unexpected stack branch RPC reply variant".into(),
            )),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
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
        BranchRpcReq::AdoptLegacyOwner { branch_id, .. } => {
            keyed_bytes(b"branch\0", branch_id.as_bytes())
        }
        BranchRpcReq::GetBlockVolume(vol) => keyed_bytes(b"block\0", vol.to_hex().as_bytes()),
        BranchRpcReq::CreateBlockSnapshot(r) => {
            keyed_bytes(b"block\0", r.source_volume.to_hex().as_bytes())
        }
        BranchRpcReq::RestoreBlockSnapshot(r) => keyed_bytes(b"block\0", r.volume_id.as_bytes()),
        BranchRpcReq::ListBranches { .. }
        | BranchRpcReq::ListBlockVolumes
        | BranchRpcReq::ResolveAsOf(_)
        | BranchRpcReq::GetFrameFormat => Vec::new(),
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
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                self.get_statuses(policy_ids).map(AutoRagRpcResp::Statuses)
            }
            AutoRagRpcReq::ListAllDlq { limit, .. } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let limit = limit.unwrap_or(DLQ_PAGE_SIZE);
                let mut by_cursor = BTreeMap::new();
                let mut has_more = false;
                for page in pages {
                    let AutoRagRpcResp::Dlq(page) = page else {
                        return Err(unexpected_rpc_reply("Dlq"));
                    };
                    has_more |= page.next_cursor.is_some();
                    for item in page.entries {
                        by_cursor.entry(item.cursor()).or_insert(item);
                        if by_cursor.len() > limit {
                            by_cursor.pop_last();
                            has_more = true;
                        }
                    }
                }
                // Every group resumes after the last entry emitted by the merged page.
                let next_cursor = by_cursor
                    .last_key_value()
                    .filter(|_| has_more)
                    .map(|(key, _)| key.clone());
                Ok(AutoRagRpcResp::Dlq(AutoRagDlqPage {
                    entries: by_cursor.into_values().collect(),
                    next_cursor,
                }))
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

    fn get_statuses(&self, policy_ids: &[String]) -> Result<Vec<Option<Box<AutoRagStatusReply>>>> {
        for id in policy_ids {
            validate_policy_id(id)?;
        }
        let mut statuses = vec![None; policy_ids.len()];
        match &self.target {
            RpcTarget::Direct(connection) => {
                let reads: Vec<_> = policy_ids.iter().map(String::as_str).enumerate().collect();
                read_statuses_on(connection, &reads, &mut statuses)?;
            }
            RpcTarget::Pooled(pool) => {
                let mut by_address = BTreeMap::new();
                for (index, id) in policy_ids.iter().enumerate() {
                    let (address, connection) =
                        pool.connection_and_addr_for_key(&autorag_policy_key(id))?;
                    let (_, reads) = by_address
                        .entry(address)
                        .or_insert_with(|| (connection, Vec::new()));
                    reads.push((index, id.as_str()));
                }
                for (connection, reads) in by_address.into_values() {
                    read_statuses_on(&connection, &reads, &mut statuses)?;
                }
            }
        }
        Ok(statuses)
    }
}

fn read_statuses_on(
    connection: &Connection,
    mut reads: &[(usize, &str)],
    statuses: &mut [Option<Box<AutoRagStatusReply>>],
) -> Result<()> {
    while !reads.is_empty() {
        let batch = &reads[..reads.len().min(MAX_AUTORAG_STATUS_BATCH)];
        let req = AutoRagRpcReq::GetStatuses {
            policy_ids: batch.iter().map(|(_, id)| (*id).to_owned()).collect(),
        };
        let reply = binary_call_on(
            connection,
            PATH_AUTORAG_READ,
            encode_autorag_rpc_req(&req)?,
            decode_autorag_rpc_resp,
        )?;
        let page = match reply {
            AutoRagRpcResp::Statuses(page) if !page.is_empty() && page.len() <= batch.len() => page,
            AutoRagRpcResp::Status(Some(status)) => vec![Some(status)],
            _ => return Err(unexpected_rpc_reply("AutoRag status batch")),
        };
        let processed = page.len();
        for (&(index, id), status) in batch.iter().zip(page) {
            if status
                .as_ref()
                .is_some_and(|reply| reply.policy.policy_id != id)
            {
                return Err(unexpected_rpc_reply("status for requested AutoRag policy"));
            }
            statuses[index] = status;
        }
        reads = &reads[processed..];
    }
    Ok(())
}

fn autorag_policy_key(policy_id: &str) -> Vec<u8> {
    keyed_bytes(b"autorag\0", policy_id.as_bytes())
}

fn autorag_route(req: &AutoRagRpcReq) -> (&'static str, Vec<u8>) {
    match req {
        AutoRagRpcReq::GetStatus { policy_id } | AutoRagRpcReq::ListPolicyDlq { policy_id, .. } => {
            (PATH_AUTORAG_READ, autorag_policy_key(policy_id))
        }
        AutoRagRpcReq::UpsertPolicy(p) => (PATH_AUTORAG_ADMIN, autorag_policy_key(&p.policy_id)),
        AutoRagRpcReq::EnsureTableAndUpsertPolicy { policy, .. } => {
            (PATH_AUTORAG_ADMIN, autorag_policy_key(&policy.policy_id))
        }
        AutoRagRpcReq::DeletePolicy { policy_id }
        | AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id),
            ..
        } => (PATH_AUTORAG_ADMIN, autorag_policy_key(policy_id)),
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
        | AutoRagRpcReq::GetStatuses { .. }
        | AutoRagRpcReq::ListAllDlq { .. }
        | AutoRagRpcReq::QueueStats => (PATH_AUTORAG_READ, Vec::new()),
        AutoRagRpcReq::ReplayDlq {
            policy_id: None, ..
        }
        | AutoRagRpcReq::DrainNow => (PATH_AUTORAG_ADMIN, Vec::new()),
        AutoRagRpcReq::GetBucketAutoIndex { bucket } => (
            PATH_AUTORAG_READ,
            autorag_policy_key(&format!(
                "{}{bucket}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX
            )),
        ),
        AutoRagRpcReq::PutBucketAutoIndex(req) => (
            PATH_AUTORAG_ADMIN,
            autorag_policy_key(&format!(
                "{}{}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX,
                req.bucket
            )),
        ),
        AutoRagRpcReq::ReconcileBucketAutoIndex { bucket }
        | AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => (
            PATH_AUTORAG_ADMIN,
            autorag_policy_key(&format!(
                "{}{bucket}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX
            )),
        ),
    }
}
