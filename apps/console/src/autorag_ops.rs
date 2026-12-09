#![forbid(unsafe_code)]
//! Admin & tenant-scoped Auto-RAG policy catalog, stats, and DLQ service for `gamja-console`.
//!
//! Forwards all Auto-RAG operations directly to `gamja-agent`'s live `AutoRagRuntime`
//! over typed binary `:7000` `/v1/autorag/*` RPCs, or fails closed
//! via [`UnavailableAutoRagBackend`] when no agent client is configured.
//! All read/status replies ALWAYS return `.masked()` policies so `api_key` never leaks.

use crate::shared::{controller_unavailable, now_ms};
use contracts::auto_rag::{
    AutoRagDlqEntry, AutoRagPolicy, AutoRagStatusReply, CreateAutoRagPolicyReq,
    rpc::{AutoRagRpcReq, AutoRagRpcResp},
    validate_policy_id,
};
use model::{Error, Result};
use serde::Serialize;
use std::sync::Arc;
use transport::{AutoRagClient, unexpected_rpc_reply};

const MAX_AUTORAG_POLICIES: usize = 1024;
const DEFAULT_REPLAY_LIMIT: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct AutoRagReplayReply {
    pub policy_id: String,
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
    pub replayed_ids: Vec<String>,
    pub status: AutoRagStatusReply,
}

pub(crate) fn parse_upsert_autorag_payload(body_bytes: &[u8]) -> Result<CreateAutoRagPolicyReq> {
    let req: CreateAutoRagPolicyReq = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid Auto-RAG policy JSON payload".into()))?;
    req.validate()?;
    Ok(req)
}

/// Persistence port for [`AutoRagCatalogService`].
pub(crate) trait AutoRagBackend: Send + Sync {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>>;
    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply>;
    fn get_statuses(&self, policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>>;
    fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>>;
    fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagStatusReply>;
    fn delete_policy(&self, policy_id: &str) -> Result<()>;
    fn replay_dlq(&self, policy_id: &str, entry_id: Option<&str>) -> Result<AutoRagReplayReply>;
}

/// Typed `:7000` `/v1/autorag/*` RPC backend forwarding to `gamja-agent`.
pub(crate) struct RpcAutoRagBackend {
    client: AutoRagClient,
}

impl RpcAutoRagBackend {
    pub(crate) fn new(client: AutoRagClient) -> Self {
        Self { client }
    }
}

impl AutoRagBackend for RpcAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        match self.client.call(&AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(policies) => {
                Ok(policies.into_iter().map(|p| p.masked()).collect())
            }
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Policies")),
        }
    }

    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        validate_policy_id(policy_id)?;
        match self.client.call(&AutoRagRpcReq::GetStatus {
            policy_id: policy_id.to_owned(),
        })? {
            AutoRagRpcResp::Status(Some(mut status)) => {
                status.policy = status.policy.masked();
                Ok(*status)
            }
            AutoRagRpcResp::Status(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Status")),
        }
    }

    fn get_statuses(&self, policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>> {
        match self
            .client
            .call(&AutoRagRpcReq::GetStatuses { policy_ids })?
        {
            AutoRagRpcResp::Statuses(statuses) => Ok(statuses
                .into_iter()
                .flatten()
                .map(|mut status| {
                    status.policy = status.policy.masked();
                    *status
                })
                .collect()),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Statuses")),
        }
    }

    fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        if let Some(pid) = policy_id {
            validate_policy_id(pid)?;
        }
        match self.client.call(&AutoRagRpcReq::ListDlq {
            policy_id: policy_id.map(str::to_owned),
        })? {
            AutoRagRpcResp::Dlq(entries) => Ok(entries),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Dlq")),
        }
    }

    fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagStatusReply> {
        policy.validate()?;
        match self
            .client
            .call(&AutoRagRpcReq::UpsertPolicy(policy.clone()))?
        {
            AutoRagRpcResp::Unit => self.get_status(&policy.policy_id),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Unit")),
        }
    }

    fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        match self.client.call(&AutoRagRpcReq::DeletePolicy {
            policy_id: policy_id.to_owned(),
        })? {
            AutoRagRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Unit")),
        }
    }

    fn replay_dlq(&self, policy_id: &str, entry_id: Option<&str>) -> Result<AutoRagReplayReply> {
        validate_policy_id(policy_id)?;
        if let Some(eid) = entry_id {
            validate_policy_id(eid)?;
        }
        let before = self.get_status(policy_id)?;
        if let Some(eid) = entry_id
            && !before.dlq_entries.iter().any(|e| e.entry_id == eid)
        {
            return Err(Error::NotFound);
        }
        let report = match self.client.call(&AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id.to_owned()),
            entry_id: entry_id.map(str::to_owned),
            limit: DEFAULT_REPLAY_LIMIT,
        })? {
            AutoRagRpcResp::ReplayReport(report) => report,
            _ => return Err(unexpected_rpc_reply("AutoRagRpcResp::ReplayReport")),
        };
        let status = self.get_status(policy_id)?;
        Ok(AutoRagReplayReply {
            policy_id: policy_id.to_owned(),
            attempted: report.attempted,
            recovered: report.recovered,
            still_failing: report.still_failing,
            replayed_ids: report.replayed_ids,
            status,
        })
    }
}

/// Fail-closed Auto-RAG backend used when no agent RPC client is configured.
#[derive(Default)]
pub(crate) struct UnavailableAutoRagBackend;

impl AutoRagBackend for UnavailableAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        Err(controller_unavailable())
    }

    fn get_status(&self, _policy_id: &str) -> Result<AutoRagStatusReply> {
        Err(controller_unavailable())
    }

    fn get_statuses(&self, _policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>> {
        Err(controller_unavailable())
    }

    fn list_dlq(&self, _policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        Err(controller_unavailable())
    }

    fn upsert_policy(&self, _policy: &AutoRagPolicy) -> Result<AutoRagStatusReply> {
        Err(controller_unavailable())
    }

    fn delete_policy(&self, _policy_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn replay_dlq(&self, _policy_id: &str, _entry_id: Option<&str>) -> Result<AutoRagReplayReply> {
        Err(controller_unavailable())
    }
}

/// Test-only in-memory Auto-RAG policy catalog backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryAutoRagBackend {
    records: parking_lot::Mutex<std::collections::BTreeMap<String, AutoRagStatusReply>>,
}

#[cfg(test)]
impl AutoRagBackend for InMemoryAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        Ok(self
            .records
            .lock()
            .values()
            .map(|r| r.policy.masked())
            .collect())
    }

    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        validate_policy_id(policy_id)?;
        let guard = self.records.lock();
        let rec = guard.get(policy_id).ok_or(Error::NotFound)?;
        Ok(AutoRagStatusReply {
            policy: rec.policy.masked(),
            stats: rec.stats.clone(),
            dlq_entries: rec.dlq_entries.clone(),
        })
    }

    fn get_statuses(&self, policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>> {
        let records = self.records.lock();
        Ok(policy_ids
            .iter()
            .filter_map(|id| records.get(id))
            .cloned()
            .map(|mut status| {
                status.policy = status.policy.masked();
                status
            })
            .collect())
    }

    fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        if let Some(pid) = policy_id {
            validate_policy_id(pid)?;
        }
        let guard = self.records.lock();
        let mut out = Vec::new();
        for rec in guard.values() {
            if policy_id.is_none_or(|pid| rec.policy.policy_id == pid) {
                out.extend(rec.dlq_entries.clone());
            }
        }
        Ok(out)
    }

    fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagStatusReply> {
        let mut next = policy.clone();
        let mut guard = self.records.lock();
        let (stats, dlq_entries) = if let Some(prev) = guard.get(&next.policy_id) {
            next.created_at_ms = prev.policy.created_at_ms;
            next.preserve_secrets_from(&prev.policy);
            (prev.stats.clone(), prev.dlq_entries.clone())
        } else {
            (
                contracts::auto_rag::AutoRagStats {
                    policy_id: next.policy_id.clone(),
                    ..Default::default()
                },
                Vec::new(),
            )
        };
        next.validate()?;
        let stored = AutoRagStatusReply {
            policy: next,
            stats,
            dlq_entries,
        };
        let masked = AutoRagStatusReply {
            policy: stored.policy.masked(),
            stats: stored.stats.clone(),
            dlq_entries: stored.dlq_entries.clone(),
        };
        guard.insert(stored.policy.policy_id.clone(), stored);
        Ok(masked)
    }

    fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        self.records
            .lock()
            .remove(policy_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn replay_dlq(&self, policy_id: &str, entry_id: Option<&str>) -> Result<AutoRagReplayReply> {
        validate_policy_id(policy_id)?;
        let mut guard = self.records.lock();
        let rec = guard.get_mut(policy_id).ok_or(Error::NotFound)?;
        if let Some(eid) = entry_id {
            validate_policy_id(eid)?;
            if !rec.dlq_entries.iter().any(|e| e.entry_id == eid) {
                return Err(Error::NotFound);
            }
        }
        let mut replayed_ids = Vec::new();
        rec.dlq_entries.retain(|entry| {
            let matched = entry_id.is_none_or(|eid| entry.entry_id == eid);
            if matched {
                replayed_ids.push(entry.entry_id.clone());
                false
            } else {
                true
            }
        });
        let count = replayed_ids.len();
        rec.stats.dlq_count = rec.dlq_entries.len() as u64;
        rec.stats.last_sync_ms = now_ms();
        if rec.dlq_entries.is_empty() {
            rec.stats.last_error = None;
        }
        let status = AutoRagStatusReply {
            policy: rec.policy.masked(),
            stats: rec.stats.clone(),
            dlq_entries: rec.dlq_entries.clone(),
        };
        Ok(AutoRagReplayReply {
            policy_id: policy_id.to_owned(),
            attempted: count,
            recovered: count,
            still_failing: 0,
            replayed_ids,
            status,
        })
    }
}

pub struct AutoRagCatalogService {
    backend: Arc<dyn AutoRagBackend>,
}

impl AutoRagCatalogService {
    pub fn new(client: Option<AutoRagClient>) -> Self {
        let backend: Arc<dyn AutoRagBackend> = match client {
            Some(c) => Arc::new(RpcAutoRagBackend::new(c)),
            None => Arc::new(UnavailableAutoRagBackend),
        };
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn AutoRagBackend>) -> Self {
        Self { backend }
    }

    pub fn list_statuses(
        &self,
        bucket: Option<&str>,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagStatusReply>> {
        if let Some(pid) = policy_id {
            validate_policy_id(pid)?;
            return match self.backend.get_status(pid) {
                Ok(status) => {
                    if bucket.is_none_or(|b| status.policy.source_bucket == b) {
                        Ok(vec![status])
                    } else {
                        Ok(Vec::new())
                    }
                }
                Err(Error::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            };
        }
        let policy_ids = self
            .backend
            .list_policies()?
            .into_iter()
            .filter(|policy| bucket.is_none_or(|b| policy.source_bucket == b))
            .map(|policy| policy.policy_id)
            .collect();
        self.backend.get_statuses(policy_ids)
    }

    pub fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.backend.get_status(policy_id)
    }

    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        self.backend.list_dlq(policy_id)
    }

    pub fn upsert_policy(&self, req: &CreateAutoRagPolicyReq) -> Result<AutoRagStatusReply> {
        let policy = req.clone().into_policy(now_ms())?;
        let existing = self.backend.list_policies()?;
        if !existing.iter().any(|p| p.policy_id == policy.policy_id)
            && existing.len() >= MAX_AUTORAG_POLICIES
        {
            return Err(Error::ResourceExhausted(
                "Auto-RAG policy catalog limit reached".into(),
            ));
        }
        self.backend.upsert_policy(&policy)
    }

    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        self.backend.delete_policy(policy_id)
    }

    pub fn replay_dlq(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> Result<AutoRagReplayReply> {
        self.backend.replay_dlq(policy_id, entry_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::error_mapper::ConsoleErrorMapper;
    use http::StatusCode;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    #[test]
    fn autorag_catalog_masks_secrets_and_fails_closed() -> Result<()> {
        let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(dead),
            crate::test_mtls::get().pool_cfg(),
        )?;
        let failing = AutoRagCatalogService::new(pool.autorag_client().ok());
        assert!(failing.list_statuses(None, None).is_err());
        assert!(failing.delete_policy("rag-fail-1").is_err());

        let create_req: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"rag-1","source_bucket":"bucket-a","target_table":"docs_tbl","dense_embed":{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"sk-secret-9988","dimensions":1536}}"#,
        )
        .unwrap();

        let svc = AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));
        let created = svc.upsert_policy(&create_req)?;
        assert_eq!(
            created
                .policy
                .dense_embed
                .as_ref()
                .and_then(|d| d.api_key.as_ref())
                .map(|k| k.expose_secret()),
            Some("****9988")
        );
        let listed = svc.list_statuses(Some("bucket-a"), None)?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].policy, created.policy);
        let replay = svc.replay_dlq("rag-1", None)?;
        assert_eq!(replay.attempted, 0);
        svc.delete_policy("rag-1")?;
        assert!(svc.list_statuses(None, None)?.is_empty());

        let unavail = AutoRagCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(unavail.list_statuses(None, None).unwrap_err()));
        assert!(is_503(unavail.upsert_policy(&create_req).unwrap_err()));
        assert!(is_503(unavail.delete_policy("rag-1").unwrap_err()));
        assert!(is_503(unavail.replay_dlq("rag-1", None).unwrap_err()));
        Ok(())
    }
}
