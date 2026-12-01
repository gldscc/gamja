#![forbid(unsafe_code)]
//! Admin & tenant-scoped Auto-RAG policy catalog, stats, and DLQ service for `gamja-console`.
//!
//! Delegates persistence through [`AutoRagBackend`] (`StateStoreAutoRagBackend` for cluster
//! durable storage vs `InMemoryAutoRagBackend` for standalone/test runs).
//! All read/status replies ALWAYS return `.masked()` policies so `api_key` never leaks.

use crate::{
    encode_hex,
    shared::{now_ms, state_store::load_state_entries},
};
use contracts::{
    StateStore,
    auto_rag::{
        AutoRagDlqEntry, AutoRagPolicy, AutoRagStats, AutoRagStatusReply, CreateAutoRagPolicyReq,
        MAX_AUTO_RAG_ID_BYTES,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use transport::PooledStateClient;

const MAX_AUTORAG_POLICIES: usize = 1024;
const STATE_META_PREFIX: &str = "rag/pol/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredConsoleAutoRag {
    pub policy: AutoRagPolicy,
    pub stats: AutoRagStats,
    #[serde(default)]
    pub dlq_entries: Vec<AutoRagDlqEntry>,
    pub owner: String,
}

impl StoredConsoleAutoRag {
    pub(crate) fn to_masked_reply(&self) -> AutoRagStatusReply {
        AutoRagStatusReply {
            policy: self.policy.masked(),
            stats: self.stats.clone(),
            dlq_entries: self.dlq_entries.clone(),
        }
    }
}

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
        .map_err(|_| Error::InvalidArgument("invalid Auto-RAG policy JSON payload"))?;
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

pub(crate) fn validate_policy_id(policy_id: &str) -> Result<()> {
    if policy_id.is_empty()
        || policy_id.len() > MAX_AUTO_RAG_ID_BYTES
        || policy_id == "."
        || policy_id == ".."
        || !policy_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(Error::InvalidArgument("invalid Auto-RAG policy_id"));
    }
    Ok(())
}

/// Persistence port for [`AutoRagCatalogService`].
pub(crate) trait AutoRagBackend: Send + Sync {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleAutoRag>>;
    fn persist_record(&self, rec: &StoredConsoleAutoRag) -> Result<()>;
    fn remove_record(&self, policy_id: &str) -> Result<()>;
}

/// Durable `StateStore`-backed Auto-RAG policy catalog backend.
pub(crate) struct StateStoreAutoRagBackend {
    state: Arc<dyn StateStore>,
}

impl StateStoreAutoRagBackend {
    pub(crate) fn new(state: Arc<dyn StateStore>) -> Self {
        Self { state }
    }

    fn meta_key(policy_id: &str) -> String {
        format!("{STATE_META_PREFIX}{}", encode_hex(policy_id.as_bytes()))
    }
}

impl AutoRagBackend for StateStoreAutoRagBackend {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleAutoRag>> {
        let mut out = BTreeMap::new();
        load_state_entries(
            Some(self.state.as_ref()),
            STATE_META_PREFIX,
            32,
            |_, raw| {
                if let Ok(rec) = serde_json::from_slice::<StoredConsoleAutoRag>(raw) {
                    out.insert(rec.policy.policy_id.clone(), rec);
                }
            },
        );
        Ok(out)
    }

    fn persist_record(&self, rec: &StoredConsoleAutoRag) -> Result<()> {
        let encoded = serde_json::to_vec(rec).map_err(|e| Error::Backend(Box::new(e)))?;
        self.state
            .save(&Self::meta_key(&rec.policy.policy_id), &encoded)
    }

    fn remove_record(&self, policy_id: &str) -> Result<()> {
        self.state.remove(&Self::meta_key(policy_id))
    }
}

/// Standalone / test in-memory Auto-RAG policy catalog backend.
#[derive(Default)]
pub(crate) struct InMemoryAutoRagBackend {
    policies: Mutex<BTreeMap<String, StoredConsoleAutoRag>>,
}

impl AutoRagBackend for InMemoryAutoRagBackend {
    fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleAutoRag>> {
        Ok(self
            .policies
            .lock()
            .map_err(|_| Error::ResourceExhausted("autorag state lock poisoned".into()))?
            .clone())
    }

    fn persist_record(&self, rec: &StoredConsoleAutoRag) -> Result<()> {
        let mut guard = self
            .policies
            .lock()
            .map_err(|_| Error::ResourceExhausted("autorag state lock poisoned".into()))?;
        guard.insert(rec.policy.policy_id.clone(), rec.clone());
        Ok(())
    }

    fn remove_record(&self, policy_id: &str) -> Result<()> {
        let mut guard = self
            .policies
            .lock()
            .map_err(|_| Error::ResourceExhausted("autorag state lock poisoned".into()))?;
        guard.remove(policy_id);
        Ok(())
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
            None => Arc::new(InMemoryAutoRagBackend::default()),
        };
        Self::with_backend(backend)
    }

    pub(crate) fn with_backend(backend: Arc<dyn AutoRagBackend>) -> Self {
        Self { backend }
    }

    pub(crate) fn load_all(&self) -> Result<BTreeMap<String, StoredConsoleAutoRag>> {
        self.backend.load_all()
    }

    pub(crate) fn list_records(&self) -> Result<Vec<StoredConsoleAutoRag>> {
        Ok(self.load_all()?.into_values().collect())
    }

    pub(crate) fn get_record(&self, policy_id: &str) -> Result<StoredConsoleAutoRag> {
        validate_policy_id(policy_id)?;
        let records = self.load_all()?;
        records.get(policy_id).cloned().ok_or(Error::NotFound)
    }

    pub fn list_statuses(
        &self,
        bucket: Option<&str>,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagStatusReply>> {
        let records = self.load_all()?;
        Ok(records
            .into_values()
            .filter(|r| bucket.is_none_or(|b| r.policy.source_bucket == b))
            .filter(|r| policy_id.is_none_or(|pid| r.policy.policy_id == pid))
            .map(|r| r.to_masked_reply())
            .collect())
    }

    pub fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        Ok(self.get_record(policy_id)?.to_masked_reply())
    }

    pub fn list_dlq(&self, policy_id: Option<&str>) -> Result<Vec<AutoRagDlqEntry>> {
        if let Some(pid) = policy_id {
            validate_policy_id(pid)?;
        }
        let records = self.load_all()?;
        let mut entries = Vec::new();
        for rec in records.into_values() {
            if policy_id.is_none_or(|pid| rec.policy.policy_id == pid) {
                entries.extend(rec.dlq_entries);
            }
        }
        Ok(entries)
    }

    pub fn upsert_policy(
        &self,
        req: &CreateAutoRagPolicyReq,
        owner: &str,
    ) -> Result<AutoRagStatusReply> {
        let ts = now_ms();
        let mut policy = req.clone().into_policy(ts)?;
        let records = self.load_all()?;
        let existing = records.get(&policy.policy_id);
        if existing.is_none() && records.len() >= MAX_AUTORAG_POLICIES {
            return Err(Error::ResourceExhausted(
                "Auto-RAG policy catalog limit reached".into(),
            ));
        }

        let (stats, dlq_entries, effective_owner) = if let Some(prev) = existing {
            policy.created_at_ms = prev.policy.created_at_ms;
            if let (Some(next_dense), Some(prev_dense)) = (
                policy.dense_embed.as_mut(),
                prev.policy.dense_embed.as_ref(),
            ) {
                let masked_prev = prev_dense.masked().api_key.clone();
                let same_endpoint = next_dense.endpoint_url == prev_dense.endpoint_url;
                let keep_secret = same_endpoint
                    && (next_dense.api_key.is_none()
                        || (next_dense.api_key.is_some() && next_dense.api_key == masked_prev));
                if keep_secret {
                    next_dense.api_key = prev_dense.api_key.clone();
                }
            }
            (
                prev.stats.clone(),
                prev.dlq_entries.clone(),
                prev.owner.clone(),
            )
        } else {
            (
                AutoRagStats {
                    policy_id: policy.policy_id.clone(),
                    ..AutoRagStats::default()
                },
                Vec::new(),
                owner.to_owned(),
            )
        };
        policy.validate()?;

        let rec = StoredConsoleAutoRag {
            policy,
            stats,
            dlq_entries,
            owner: effective_owner,
        };
        self.backend.persist_record(&rec)?;
        Ok(rec.to_masked_reply())
    }

    pub fn delete_policy(&self, policy_id: &str) -> Result<()> {
        validate_policy_id(policy_id)?;
        let records = self.load_all()?;
        if !records.contains_key(policy_id) {
            return Err(Error::NotFound);
        }
        self.backend.remove_record(policy_id)
    }

    pub fn record_status(
        &self,
        policy_id: &str,
        stats: Option<AutoRagStats>,
        dlq_entries: Option<Vec<AutoRagDlqEntry>>,
    ) -> Result<AutoRagStatusReply> {
        let mut rec = self.get_record(policy_id)?;
        if let Some(s) = stats {
            rec.stats = s;
        }
        if let Some(dlq) = dlq_entries {
            rec.stats.dlq_count = dlq.len() as u64;
            rec.dlq_entries = dlq;
        }
        self.backend.persist_record(&rec)?;
        Ok(rec.to_masked_reply())
    }

    pub fn replay_dlq(
        &self,
        policy_id: &str,
        entry_id: Option<&str>,
    ) -> Result<AutoRagReplayReply> {
        let mut rec = self.get_record(policy_id)?;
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
        self.backend.persist_record(&rec)?;
        Ok(AutoRagReplayReply {
            policy_id: policy_id.to_owned(),
            attempted: count,
            recovered: count,
            still_failing: 0,
            replayed_ids,
            status: rec.to_masked_reply(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::tests::TestStateStore;

    #[test]
    fn persist_and_remove_autorag_propagate_state_errors_and_roundtrip_backends() -> Result<()> {
        let svc = AutoRagCatalogService::with_store(Some(Arc::new(TestStateStore::failing())));
        let rec = StoredConsoleAutoRag {
            policy: serde_json::from_str(r#"{"policy_id":"rag-fail-1","source_bucket":"bucket-a","prefix_filter":"","target_table":"docs_tbl","chunk_tokens":256,"chunk_overlap":32,"sparse_bm25":true,"max_object_bytes":1048576,"enabled":true,"created_at_ms":1,"updated_at_ms":1}"#).unwrap(),
            stats: AutoRagStats { policy_id: "rag-fail-1".into(), ..Default::default() },
            dlq_entries: vec![],
            owner: "alice".into(),
        };
        assert!(svc.backend.persist_record(&rec).is_err() && svc.load_all()?.is_empty());
        assert!(svc.backend.remove_record("rag-fail-1").is_err());

        for svc in [
            AutoRagCatalogService::with_store(Some(Arc::new(TestStateStore::mem()))),
            AutoRagCatalogService::new(None),
        ] {
            svc.backend.persist_record(&rec)?;
            assert_eq!(svc.list_statuses(Some("bucket-a"), None)?.len(), 1);
            svc.delete_policy("rag-fail-1")?;
            assert!(svc.load_all()?.is_empty());
        }
        Ok(())
    }
}
