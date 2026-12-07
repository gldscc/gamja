use super::runtime::AutoRagRuntime;
use contracts::{
    auto_rag::{
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats as WireQueueStats, AutoRagRpcReq,
            AutoRagRpcResp,
        },
        validate_policy_id,
    },
    events::CloudEvent,
};
use model::{Error, Result};
use std::sync::Arc;
use transport::AutoRagRpcHandler;

type ShieldEventHook = Arc<dyn Fn(CloudEvent) -> Result<()> + Send + Sync>;

/// Typed `:7000` `AutoRagRpcHandler` exposing `/v1/autorag/{read,event,admin}` without `StateStore`.
pub struct AgentAutoRagRpc {
    runtime: Arc<AutoRagRuntime>,
    shield_hook: Option<ShieldEventHook>,
}

impl AgentAutoRagRpc {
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

    fn handle_event(&self, event: CloudEvent) -> Result<()> {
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

impl AutoRagRpcHandler for AgentAutoRagRpc {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::ListPolicies => Ok(AutoRagRpcResp::Policies(
                self.runtime.list_policies_masked()?,
            )),
            AutoRagRpcReq::GetStatus { policy_id } => {
                validate_policy_id(&policy_id)?;
                match self.runtime.status(&policy_id) {
                    Ok(status) => Ok(AutoRagRpcResp::Status(Some(Box::new(status)))),
                    Err(Error::NotFound) => Ok(AutoRagRpcResp::Status(None)),
                    Err(err) => Err(err),
                }
            }
            AutoRagRpcReq::ListDlq { policy_id } => {
                if let Some(pid) = policy_id.as_deref() {
                    validate_policy_id(pid)?;
                }
                Ok(AutoRagRpcResp::Dlq(
                    self.runtime.list_dlq(policy_id.as_deref())?,
                ))
            }
            AutoRagRpcReq::QueueStats => {
                let s = self.runtime.queue_stats();
                Ok(AutoRagRpcResp::QueueStats(WireQueueStats {
                    enqueued_total: s.enqueued_total,
                    dropped_full_total: s.dropped_full_total,
                    processed_events_total: s.processed_events_total,
                    failed_events_total: s.failed_events_total,
                    queue_len: s.queue_len,
                }))
            }
            AutoRagRpcReq::UpsertPolicy(policy) => {
                self.runtime.upsert_policy(&policy)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::EnsureTableAndUpsertPolicy { table_id, policy } => {
                self.runtime.ensure_table(table_id, &policy)?;
                self.runtime.upsert_policy(&policy)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::DeletePolicy { policy_id } => {
                validate_policy_id(&policy_id)?;
                if self.runtime.get_policy(&policy_id)?.is_none() {
                    return Err(Error::NotFound);
                }
                self.runtime.delete_policy(&policy_id)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::EnqueueEvent {
                event,
                dataset_hint_id: _,
            } => {
                self.handle_event(event)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id,
                entry_id,
                limit,
            } => {
                if let Some(pid) = policy_id.as_deref() {
                    validate_policy_id(pid)?;
                }
                if let Some(eid) = entry_id.as_deref() {
                    validate_policy_id(eid)?;
                }
                let report = match policy_id.as_deref() {
                    Some(pid) => self
                        .runtime
                        .replay_dlq_entry(pid, entry_id.as_deref(), limit)?,
                    None => self.runtime.replay_dlq(None, limit)?,
                };
                Ok(AutoRagRpcResp::ReplayReport(AutoRagDlqReplayReport {
                    attempted: report.attempted,
                    recovered: report.recovered,
                    still_failing: report.still_failing,
                    replayed_ids: Vec::new(),
                }))
            }
            AutoRagRpcReq::DrainNow => {
                let drained = self.runtime.drain_pending()?;
                Ok(AutoRagRpcResp::Drained(drained))
            }
        }
    }
}
