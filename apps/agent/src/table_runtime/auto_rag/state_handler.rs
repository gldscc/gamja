use super::runtime::AutoRagRuntime;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    auto_rag::{
        AUTO_RAG_KEY_DRAIN_NOW, AUTO_RAG_KEY_EVENT_PREFIX, AUTO_RAG_KEY_LIST_DLQ,
        AUTO_RAG_KEY_LIST_DLQ_PREFIX, AUTO_RAG_KEY_LIST_POLICIES, AUTO_RAG_KEY_POLICY_PREFIX,
        AUTO_RAG_KEY_QUEUE_STATS, AUTO_RAG_KEY_REPLAY_DLQ, AUTO_RAG_KEY_REPLAY_DLQ_PREFIX,
        AUTO_RAG_KEY_STATUS_PREFIX, AUTO_RAG_KEY_UPSERT_POLICY,
        AUTO_RAG_KEY_UPSERT_POLICY_WITH_TABLE, AutoRagPolicy, validate_policy_id,
    },
    events::CloudEvent,
    state::RecordVisit,
    table::TableId,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Deserialize)]
struct EnsureTablePolicyReq {
    table_id: TableId,
    policy: AutoRagPolicy,
}

#[derive(Deserialize)]
struct ReplayDlqReq {
    #[serde(default)]
    policy_id: Option<String>,
    #[serde(default = "default_replay_limit")]
    limit: usize,
}

#[derive(Deserialize)]
struct ReplayPolicyDlqReq {
    #[serde(default)]
    entry_id: Option<String>,
    #[serde(default = "default_replay_limit")]
    limit: usize,
}

impl Default for ReplayPolicyDlqReq {
    fn default() -> Self {
        Self {
            entry_id: None,
            limit: default_replay_limit(),
        }
    }
}

const fn default_replay_limit() -> usize {
    64
}

type ShieldEventHook = Arc<dyn Fn(CloudEvent) -> Result<()> + Send + Sync>;

/// [`StateStore`] adapter exposing `__gamja_auto_rag` over `:7000` for `gw-s3` outbox, Console & ops.
pub struct AutoRagStateHandler {
    runtime: Arc<AutoRagRuntime>,
    shield_hook: Option<ShieldEventHook>,
}

impl AutoRagStateHandler {
    pub fn new(runtime: Arc<AutoRagRuntime>) -> Self {
        Self {
            runtime,
            shield_hook: None,
        }
    }

    pub fn with_shield_hook(mut self, hook: ShieldEventHook) -> Self {
        self.shield_hook = Some(hook);
        self
    }

    fn save_cloud_event(&self, bytes: &[u8]) -> Result<()> {
        let event = CloudEvent::from_json_bytes(bytes)?;
        if event.event_type == contracts::security_shield::RANSOMWARE_EVENT {
            if let Some(hook) = &self.shield_hook {
                hook(event)?;
            }
            return Ok(());
        }
        let _ = self.runtime.enqueue_cloud_event(event, None)?;
        Ok(())
    }
}

fn encode_json_value<T: Serialize>(value: &T) -> Result<Option<StateValue>> {
    let raw = serde_json::to_vec(value).map_err(Error::backend)?;
    Ok(Some(StateValue::from(raw)))
}

impl StateStore for AutoRagStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        if key == AUTO_RAG_KEY_LIST_POLICIES {
            return encode_json_value(&self.runtime.list_policies_masked()?);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_STATUS_PREFIX) {
            validate_policy_id(pid)?;
            return match self.runtime.status(pid) {
                Ok(status) => encode_json_value(&status),
                Err(Error::NotFound) => Ok(None),
                Err(err) => Err(err),
            };
        }
        if key == AUTO_RAG_KEY_LIST_DLQ {
            return encode_json_value(&self.runtime.list_dlq(None)?);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_LIST_DLQ_PREFIX) {
            validate_policy_id(pid)?;
            return encode_json_value(&self.runtime.list_dlq(Some(pid))?);
        }
        if key == AUTO_RAG_KEY_QUEUE_STATS {
            return encode_json_value(&self.runtime.queue_stats());
        }
        Ok(None)
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if key.starts_with(AUTO_RAG_KEY_EVENT_PREFIX) {
            return self.save_cloud_event(bytes);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX) {
            validate_policy_id(pid)?;
            let policy: AutoRagPolicy = serde_json::from_slice(bytes)
                .map_err(|_| Error::InvalidArgument("invalid AutoRagPolicy JSON".into()))?;
            if policy.policy_id != pid {
                return Err(Error::InvalidArgument(
                    "AutoRagPolicy policy_id does not match key".into(),
                ));
            }
            return self.runtime.upsert_policy(&policy);
        }
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_REPLAY_DLQ_PREFIX) {
            validate_policy_id(pid)?;
            let req: ReplayPolicyDlqReq = if bytes.is_empty() {
                ReplayPolicyDlqReq::default()
            } else {
                serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ReplayPolicyDlqReq JSON".into()))?
            };
            if let Some(eid) = req.entry_id.as_deref() {
                validate_policy_id(eid)?;
            }
            let _ = self
                .runtime
                .replay_dlq_entry(pid, req.entry_id.as_deref(), req.limit)?;
            return Ok(());
        }
        match key {
            AUTO_RAG_KEY_UPSERT_POLICY => {
                let policy: AutoRagPolicy = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid AutoRagPolicy JSON".into()))?;
                self.runtime.upsert_policy(&policy)
            }
            AUTO_RAG_KEY_UPSERT_POLICY_WITH_TABLE => {
                let req: EnsureTablePolicyReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid EnsureTablePolicyReq JSON".into())
                })?;
                self.runtime.ensure_table(req.table_id, &req.policy)?;
                self.runtime.upsert_policy(&req.policy)
            }
            AUTO_RAG_KEY_REPLAY_DLQ => {
                let req: ReplayDlqReq = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ReplayDlqReq JSON".into()))?;
                let _ = self
                    .runtime
                    .replay_dlq(req.policy_id.as_deref(), req.limit)?;
                Ok(())
            }
            AUTO_RAG_KEY_DRAIN_NOW => {
                let _ = self.runtime.drain_pending()?;
                Ok(())
            }
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_auto_rag key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(pid) = key.strip_prefix(AUTO_RAG_KEY_POLICY_PREFIX) {
            validate_policy_id(pid)?;
            if self.runtime.get_policy(pid)?.is_none() {
                return Err(Error::NotFound);
            }
            return self.runtime.delete_policy(pid);
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_auto_rag remove key".into(),
        ))
    }

    fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
        let policies = self.runtime.list_policies_masked()?;
        Ok(StatePage {
            keys: policies.into_iter().map(|p| p.policy_id).collect(),
            next_cursor: None,
        })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_auto_rag".into(),
        ))
    }
}
