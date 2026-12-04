#![forbid(unsafe_code)]
//! Admin & tenant-scoped Auto-RAG policy catalog, stats, and DLQ service for `gamja-console`.
//!
//! Forwards all Auto-RAG operations directly to `gamja-agent`'s live `AutoRagRuntime`
//! over [`contracts::auto_rag::AUTO_RAG_STATE_NS`] (`__gamja_auto_rag`), or fails closed
//! via [`UnavailableAutoRagBackend`] when no agent state store is configured.
//! All read/status replies ALWAYS return `.masked()` policies so `api_key` never leaks.

use crate::shared::{controller_unavailable, now_ms};
use contracts::{
    StateStore,
    auto_rag::{
        AUTO_RAG_KEY_LIST_DLQ, AUTO_RAG_KEY_LIST_DLQ_PREFIX, AUTO_RAG_KEY_LIST_POLICIES,
        AUTO_RAG_KEY_POLICY_PREFIX, AUTO_RAG_KEY_REPLAY_DLQ_PREFIX, AUTO_RAG_KEY_STATUS_PREFIX,
        AutoRagDlqEntry, AutoRagPolicy, AutoRagStatusReply, CreateAutoRagPolicyReq,
        validate_policy_id,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc};
use transport::PooledStateClient;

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

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum UpsertAutoRagPayload {
    Create(CreateAutoRagPolicyReq),
    Policy(AutoRagPolicy),
}

pub(crate) fn parse_upsert_autorag_payload(body_bytes: &[u8]) -> Result<CreateAutoRagPolicyReq> {
    let payload: UpsertAutoRagPayload = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid Auto-RAG policy JSON payload".into()))?;
    let req = match payload {
        UpsertAutoRagPayload::Create(r) => r,
        UpsertAutoRagPayload::Policy(p) => CreateAutoRagPolicyReq {
            policy_id: p.policy_id,
            source_bucket: p.source_bucket,
            prefix_filter: p.prefix_filter,
            target_table: p.target_table,
            vector_index_name: p.vector_index_name,
            sparse_index_name: p.sparse_index_name,
            chunk_tokens: p.chunk_tokens,
            chunk_overlap: p.chunk_overlap,
            sparse_bm25: p.sparse_bm25,
            dense_embed: p.dense_embed,
            max_object_bytes: p.max_object_bytes,
            enabled: p.enabled,
        },
    };
    req.validate()?;
    Ok(req)
}

/// Persistence port for [`AutoRagCatalogService`].
pub(crate) trait AutoRagBackend: Send + Sync {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>>;
    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply>;
    fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>>;
    fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagStatusReply>;
    fn delete_policy(&self, policy_id: &str) -> Result<()>;
    fn replay_dlq(&self, policy_id: &str, entry_id: Option<&str>) -> Result<AutoRagReplayReply>;
}

/// Durable `StateStore`-backed client forwarding to `gamja-agent`'s `__gamja_auto_rag`.
pub(crate) struct StateStoreAutoRagBackend {
    state: Arc<dyn StateStore>,
}

impl StateStoreAutoRagBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }

    fn load_json_vec<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
        label: &str,
    ) -> Result<Vec<T>> {
        let raw = self.state.load(key)?.ok_or_else(|| {
            Error::backend_message(format!("empty response from __gamja_auto_rag {label}"))
        })?;
        serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption(format!("invalid __gamja_auto_rag {label} JSON").into()))
    }
}

impl AutoRagBackend for StateStoreAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        let policies: Vec<AutoRagPolicy> =
            self.load_json_vec(AUTO_RAG_KEY_LIST_POLICIES, "list_policies")?;
        Ok(policies.into_iter().map(|p| p.masked()).collect())
    }

    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        validate_policy_id(policy_id)?;
        let key = format!("{AUTO_RAG_KEY_STATUS_PREFIX}{policy_id}");
        let Some(raw) = self.state.load(&key)? else {
            return Err(Error::NotFound);
        };
        let mut status: AutoRagStatusReply = serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("invalid __gamja_auto_rag status JSON".into()))?;
        status.policy = status.policy.masked();
        Ok(status)
    }

    fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        let key = match policy_id {
            Some(pid) => {
                validate_policy_id(pid)?;
                format!("{AUTO_RAG_KEY_LIST_DLQ_PREFIX}{pid}")
            }
            None => AUTO_RAG_KEY_LIST_DLQ.to_owned(),
        };
        self.load_json_vec(&key, "list_dlq")
    }

    fn upsert_policy(&self, policy: &AutoRagPolicy) -> Result<AutoRagStatusReply> {
        policy.validate()?;
        let encoded = serde_json::to_vec(policy).map_err(Error::backend)?;
        self.state.save(
            &format!("{AUTO_RAG_KEY_POLICY_PREFIX}{}", policy.policy_id),
            &encoded,
        )?;
        self.get_status(&policy.policy_id)
    }

    fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        self.state
            .remove(&format!("{AUTO_RAG_KEY_POLICY_PREFIX}{policy_id}"))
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
        let target_ids: Vec<String> = before
            .dlq_entries
            .iter()
            .filter(|e| entry_id.is_none_or(|eid| e.entry_id == eid))
            .take(DEFAULT_REPLAY_LIMIT)
            .map(|e| e.entry_id.clone())
            .collect();

        let payload = serde_json::to_vec(&serde_json::json!({
            "entry_id": entry_id,
            "limit": DEFAULT_REPLAY_LIMIT,
        }))
        .map_err(Error::backend)?;
        self.state.save(
            &format!("{AUTO_RAG_KEY_REPLAY_DLQ_PREFIX}{policy_id}"),
            &payload,
        )?;

        let after = self.get_status(policy_id)?;
        let remaining: BTreeSet<&str> = after
            .dlq_entries
            .iter()
            .map(|e| e.entry_id.as_str())
            .collect();
        let replayed_ids: Vec<String> = target_ids
            .iter()
            .filter(|id| !remaining.contains(id.as_str()))
            .cloned()
            .collect();
        let attempted = target_ids.len();
        let recovered = replayed_ids.len();
        let still_failing = attempted.saturating_sub(recovered);

        Ok(AutoRagReplayReply {
            policy_id: policy_id.to_owned(),
            attempted,
            recovered,
            still_failing,
            replayed_ids,
            status: after,
        })
    }
}

/// Fail-closed Auto-RAG backend used when no durable `StateStore` is configured.
#[derive(Default)]
pub(crate) struct UnavailableAutoRagBackend;

impl AutoRagBackend for UnavailableAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        Err(controller_unavailable())
    }

    fn get_status(&self, _policy_id: &str) -> Result<AutoRagStatusReply> {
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
    pub fn new(state: Option<PooledStateClient>) -> Self {
        Self::with_store(state.map(|s| Arc::new(s) as Arc<dyn StateStore>))
    }

    pub fn with_store(state: Option<Arc<dyn StateStore>>) -> Self {
        let backend: Arc<dyn AutoRagBackend> = match state {
            Some(store) => Arc::new(StateStoreAutoRagBackend::new(store)),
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
        let policies = self.backend.list_policies()?;
        let mut out = Vec::with_capacity(policies.len());
        for policy in policies {
            if let Some(b) = bucket
                && policy.source_bucket != b
            {
                continue;
            }
            match self.backend.get_status(&policy.policy_id) {
                Ok(status) => out.push(status),
                Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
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
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
    use contracts::{StateMutation, StatePage, StateValue, state::RecordVisit};
    use http::StatusCode;

    struct RpcMockAutoRagState {
        inner: InMemoryAutoRagBackend,
    }

    impl StateStore for RpcMockAutoRagState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            fn enc<T: Serialize>(v: &T) -> Result<Option<StateValue>> {
                Ok(Some(StateValue::from(
                    serde_json::to_vec(v).map_err(Error::backend)?,
                )))
            }
            if key == AUTO_RAG_KEY_LIST_POLICIES {
                return enc(&self.inner.list_policies()?);
            }
            if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_STATUS_PREFIX) {
                return match self.inner.get_status(pid) {
                    Ok(s) => enc(&s),
                    Err(Error::NotFound) => Ok(None),
                    Err(e) => Err(e),
                };
            }
            if key == AUTO_RAG_KEY_LIST_DLQ {
                return enc(&self.inner.list_dlq(None)?);
            }
            if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_LIST_DLQ_PREFIX) {
                return enc(&self.inner.list_dlq(Some(pid))?);
            }
            Ok(None)
        }

        fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
            Ok(())
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX) {
                let pol: AutoRagPolicy = serde_json::from_slice(bytes).map_err(Error::backend)?;
                assert_eq!(pol.policy_id, pid);
                let _ = self.inner.upsert_policy(&pol)?;
                return Ok(());
            }
            if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_REPLAY_DLQ_PREFIX) {
                let body: serde_json::Value =
                    serde_json::from_slice(bytes).map_err(Error::backend)?;
                let eid = body.get("entry_id").and_then(|v| v.as_str());
                let _ = self.inner.replay_dlq(pid, eid)?;
                return Ok(());
            }
            Err(Error::InvalidArgument(
                "unsupported mock autorag key".into(),
            ))
        }

        fn remove(&self, key: &str) -> Result<()> {
            let pid = key
                .strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX)
                .ok_or(Error::InvalidArgument("bad remove key".into()))?;
            self.inner.delete_policy(pid)
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
            Err(Error::InvalidArgument("apply unsupported".into()))
        }
    }

    #[test]
    fn autorag_catalog_forwards_over_state_store_masks_secrets_and_fails_closed() -> Result<()> {
        let failing = AutoRagCatalogService::with_store(Some(Arc::new(TestStateStore::failing())));
        assert!(failing.list_statuses(None, None).is_err());
        assert!(failing.delete_policy("rag-fail-1").is_err());

        let create_req: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"rag-1","source_bucket":"bucket-a","target_table":"docs_tbl","dense_embed":{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","api_key":"sk-secret-9988","dimensions":1536}}"#,
        )
        .unwrap();

        for svc in [
            AutoRagCatalogService::with_store(Some(Arc::new(RpcMockAutoRagState {
                inner: InMemoryAutoRagBackend::default(),
            }))),
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default())),
        ] {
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
            let replay = svc.replay_dlq("rag-1", None)?;
            assert_eq!(replay.attempted, 0);
            svc.delete_policy("rag-1")?;
            assert!(svc.list_statuses(None, None)?.is_empty());
        }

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
