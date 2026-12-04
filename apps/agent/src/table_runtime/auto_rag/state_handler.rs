use super::runtime::AutoRagRuntime;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue, auto_rag::AutoRagPolicy, events::CloudEvent,
    state::RecordVisit, table::TableId,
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

const fn default_replay_limit() -> usize {
    64
}

type ShieldEventHook = Arc<dyn Fn(CloudEvent) -> Result<()> + Send + Sync>;

/// [`StateStore`] adapter exposing `__gamja_auto_rag` over `:7000` for `gw-s3` outbox & ops.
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
        if key == "list_policies" {
            return encode_json_value(&self.runtime.list_policies_masked()?);
        }
        if let Some(pid) = key.strip_prefix("status/") {
            return encode_json_value(&self.runtime.status(pid)?);
        }
        if key == "list_dlq" {
            return encode_json_value(&self.runtime.list_dlq(None)?);
        }
        if let Some(pid) = key.strip_prefix("list_dlq/") {
            return encode_json_value(&self.runtime.list_dlq(Some(pid))?);
        }
        if key == "queue_stats" {
            return encode_json_value(&self.runtime.queue_stats());
        }
        Ok(None)
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if key.starts_with("event/") {
            return self.save_cloud_event(bytes);
        }
        match key {
            "upsert_policy" => {
                let policy: AutoRagPolicy = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid AutoRagPolicy JSON".into()))?;
                self.runtime.upsert_policy(&policy)
            }
            "upsert_policy_with_table" => {
                let req: EnsureTablePolicyReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid EnsureTablePolicyReq JSON".into())
                })?;
                self.runtime.ensure_table(req.table_id, &req.policy)?;
                self.runtime.upsert_policy(&req.policy)
            }
            "replay_dlq" => {
                let req: ReplayDlqReq = serde_json::from_slice(bytes)
                    .map_err(|_| Error::InvalidArgument("invalid ReplayDlqReq JSON".into()))?;
                let _ = self
                    .runtime
                    .replay_dlq(req.policy_id.as_deref(), req.limit)?;
                Ok(())
            }
            "drain_now" => {
                let _ = self.runtime.drain_pending()?;
                Ok(())
            }
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_auto_rag key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        if let Some(pid) = key.strip_prefix("policy/") {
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
