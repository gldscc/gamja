use crate::{runtime::microstore_routing::MicroStoreTableRouter, table_runtime::TableRuntime};
use contracts::{
    auto_rag::{
        AutoRagPolicy,
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats as WireQueueStats, AutoRagRpcReq,
            AutoRagRpcResp,
        },
        validate_policy_id,
    },
    events::CloudEvent,
    table::TableName,
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use transport::AutoRagRpcHandler;

type ShieldEventHook = Arc<dyn Fn(CloudEvent) -> Result<()> + Send + Sync>;

/// Typed `:7000` `AutoRagRpcHandler` routing `/v1/autorag/{read,event,admin}` deterministically
/// across [`MicroStoreTableRouter`] shard [`TableRuntime`]s.
pub struct AgentAutoRagRpc {
    table_router: Arc<MicroStoreTableRouter>,
    shield_hook: Option<ShieldEventHook>,
}

impl AgentAutoRagRpc {
    pub fn new(table_router: Arc<MicroStoreTableRouter>) -> Self {
        Self {
            table_router,
            shield_hook: None,
        }
    }

    pub fn with_shield_hook(mut self, hook: ShieldEventHook) -> Self {
        self.shield_hook = Some(hook);
        self
    }

    fn shard_owning_policy(&self, policy_id: &str) -> Result<Option<Arc<TableRuntime>>> {
        for rt in self.table_router.all_shard_engines()? {
            if rt.auto_rag().get_policy(policy_id)?.is_some() {
                return Ok(Some(rt));
            }
        }
        Ok(None)
    }

    fn resolve_target_shard_for_policy(&self, policy: &AutoRagPolicy) -> Result<Arc<TableRuntime>> {
        if let Ok(name) = TableName::parse(&policy.target_table)
            && let Ok(schema) = self.table_router.get_table_schema_by_name(&name)
        {
            return self.table_router.engine_for_table(schema.id);
        }
        if let Some(existing) = self.shard_owning_policy(&policy.policy_id)? {
            return Ok(existing);
        }
        self.table_router
            .engine_for_key(policy.target_table.as_bytes())
    }

    fn handle_event(&self, event: CloudEvent) -> Result<()> {
        if event.event_type == contracts::security_shield::RANSOMWARE_EVENT {
            if let Some(hook) = &self.shield_hook {
                hook(event)?;
            }
            return Ok(());
        }
        let mut enqueued_any = false;
        for rt in self.table_router.all_shard_engines()? {
            if rt.auto_rag().list_policies_masked()?.is_empty() {
                continue;
            }
            if rt.auto_rag().enqueue_cloud_event(event.clone(), None)? {
                enqueued_any = true;
            }
        }
        if enqueued_any {
            self.table_router.wake_auto_rag();
        }
        Ok(())
    }
}

impl AutoRagRpcHandler for AgentAutoRagRpc {
    fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::ListPolicies => {
                let mut by_id = BTreeMap::new();
                for rt in self.table_router.all_shard_engines()? {
                    for p in rt.auto_rag().list_policies_masked()? {
                        by_id.insert(p.policy_id.clone(), p);
                    }
                }
                Ok(AutoRagRpcResp::Policies(by_id.into_values().collect()))
            }
            AutoRagRpcReq::GetStatus { policy_id } => {
                validate_policy_id(&policy_id)?;
                for rt in self.table_router.all_shard_engines()? {
                    match rt.auto_rag().status(&policy_id) {
                        Ok(status) => return Ok(AutoRagRpcResp::Status(Some(Box::new(status)))),
                        Err(Error::NotFound) => continue,
                        Err(err) => return Err(err),
                    }
                }
                Ok(AutoRagRpcResp::Status(None))
            }
            AutoRagRpcReq::ListDlq { policy_id } => {
                if let Some(pid) = policy_id.as_deref() {
                    validate_policy_id(pid)?;
                }
                let mut entries = Vec::new();
                for rt in self.table_router.all_shard_engines()? {
                    entries.extend(rt.auto_rag().list_dlq(policy_id.as_deref())?);
                }
                entries.sort_unstable_by(|a, b| {
                    a.policy_id
                        .cmp(&b.policy_id)
                        .then_with(|| a.entry_id.cmp(&b.entry_id))
                });
                Ok(AutoRagRpcResp::Dlq(entries))
            }
            AutoRagRpcReq::QueueStats => {
                let mut agg = WireQueueStats::default();
                for rt in self.table_router.all_shard_engines()? {
                    let s = rt.auto_rag().queue_stats();
                    agg.enqueued_total = agg.enqueued_total.saturating_add(s.enqueued_total);
                    agg.dropped_full_total =
                        agg.dropped_full_total.saturating_add(s.dropped_full_total);
                    agg.processed_events_total = agg
                        .processed_events_total
                        .saturating_add(s.processed_events_total);
                    agg.failed_events_total = agg
                        .failed_events_total
                        .saturating_add(s.failed_events_total);
                    agg.queue_len = agg.queue_len.saturating_add(s.queue_len);
                }
                Ok(AutoRagRpcResp::QueueStats(agg))
            }
            AutoRagRpcReq::UpsertPolicy(policy) => {
                let rt = self.resolve_target_shard_for_policy(&policy)?;
                rt.auto_rag().upsert_policy(&policy)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::EnsureTableAndUpsertPolicy { table_id, policy } => {
                let rt = self.table_router.engine_for_table(table_id)?;
                rt.ensure_auto_rag_table(table_id, &policy)?;
                rt.upsert_auto_rag_policy(&policy)?;
                Ok(AutoRagRpcResp::Unit)
            }
            AutoRagRpcReq::DeletePolicy { policy_id } => {
                validate_policy_id(&policy_id)?;
                let Some(rt) = self.shard_owning_policy(&policy_id)? else {
                    return Err(Error::NotFound);
                };
                rt.auto_rag().delete_policy(&policy_id)?;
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
                let mut report = AutoRagDlqReplayReport {
                    attempted: 0,
                    recovered: 0,
                    still_failing: 0,
                    replayed_ids: Vec::new(),
                };
                match policy_id.as_deref() {
                    Some(pid) => {
                        let Some(rt) = self.shard_owning_policy(pid)? else {
                            return Err(Error::NotFound);
                        };
                        let part =
                            rt.auto_rag()
                                .replay_dlq_entry(pid, entry_id.as_deref(), limit)?;
                        report.attempted = part.attempted;
                        report.recovered = part.recovered;
                        report.still_failing = part.still_failing;
                    }
                    None => {
                        for rt in self.table_router.all_shard_engines()? {
                            let remaining = limit.saturating_sub(report.attempted);
                            if remaining == 0 {
                                break;
                            }
                            let part = rt.auto_rag().replay_dlq(None, remaining)?;
                            report.attempted = report.attempted.saturating_add(part.attempted);
                            report.recovered = report.recovered.saturating_add(part.recovered);
                            report.still_failing =
                                report.still_failing.saturating_add(part.still_failing);
                        }
                    }
                }
                Ok(AutoRagRpcResp::ReplayReport(report))
            }
            AutoRagRpcReq::DrainNow => {
                let mut drained = 0usize;
                for rt in self.table_router.all_shard_engines()? {
                    drained = drained.saturating_add(rt.auto_rag().drain_pending()?);
                }
                Ok(AutoRagRpcResp::Drained(drained))
            }
        }
    }
}
