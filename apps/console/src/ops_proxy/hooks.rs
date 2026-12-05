//! Outbox event listing, webhook CRUD/testing, and DLQ replay proxies.

use super::{HookTestRequest, OpsProxyService, ports::OpsEventsBackend};
use crate::shared::now_ms;
use contracts::events::{
    CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDlqEntry, HookUpsertRequest,
    OutboxEventRecord,
};
use model::{Error, Result};

impl OpsProxyService {
    pub fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        self.backend.list_outbox(since_seq, limit.clamp(1, 512))
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.backend.list_hooks()
    }

    pub fn upsert_hook(&self, req: HookUpsertRequest) -> Result<HookConfig> {
        req.validate_with_loopback(self.allow_loopback_hooks)?;
        let saved = self.backend.upsert_hook(&req)?;
        let _ = self.hook_engine.upsert_hook(&req);
        Ok(saved)
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<serde_json::Value> {
        self.backend.delete_hook(hook_id)?;
        let _ = self.hook_engine.remove_hook(hook_id);
        Ok(serde_json::json!({ "deleted": true, "hook_id": hook_id }))
    }

    pub async fn test_hook(&self, req: HookTestRequest) -> Result<serde_json::Value> {
        let target_id = if let Some(hook) = req.hook {
            hook.validate_with_loopback(self.allow_loopback_hooks)?;
            let id = hook.id.clone();
            self.hook_engine.upsert_hook(&hook)?;
            id
        } else if let Some(id) = req.hook_id {
            if self.hook_engine.get_hook(&id).is_none()
                && let Some(upsert) = self.backend.resolve_hook_for_test(&id)?
            {
                let _ = self.hook_engine.upsert_hook(&upsert);
            }
            id
        } else {
            return Err(Error::InvalidArgument(
                "test_hook requires hook_id or hook".into(),
            ));
        };

        if self.hook_engine.get_hook(&target_id).is_none() {
            return Err(Error::NotFound);
        }
        let now = now_ms();
        let evt = CloudEvent::new(
            format!("test-hook-{now}"),
            "gamja-console",
            "io.gamja.hook.test",
            now,
            target_id.clone(),
            EventSeverity::Info,
            serde_json::json!({
                "summary": req.summary.unwrap_or_else(|| "Gamja Console synthetic webhook test".to_owned()),
                "hook_id": target_id,
            }),
        );
        self.backend.record_synthetic_event(evt.clone());
        let report = self.hook_engine.send_test_event(&target_id, &evt).await?;
        let ok = report
            .record
            .as_ref()
            .is_some_and(|r| r.status == contracts::events::HookDeliveryStatus::Delivered);
        Ok(serde_json::json!({
            "ok": ok,
            "hook_id": report.hook_id,
            "suppressed_dedup": report.suppressed_dedup,
            "skipped_filter": report.skipped_filter,
            "skipped_circuit_open": report.skipped_circuit_open,
            "record": report.record,
            "dlq_entry": report.dlq_entry,
        }))
    }

    pub fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        self.backend.list_hook_dlq()
    }

    pub async fn replay_hook_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        self.backend.replay_hook_dlq(entry_id).await
    }
}

impl OpsEventsBackend for OpsProxyService {
    fn list_outbox(&self, since_seq: u64, limit: usize) -> Result<Vec<OutboxEventRecord>> {
        OpsProxyService::list_outbox(self, since_seq, limit)
    }

    fn record_synthetic_event(&self, event: CloudEvent) {
        self.backend.record_synthetic_event(event);
    }
}
