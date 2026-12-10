//! Shared native webhook + DLQ client used by both `gamja-console-user` (tenant-scoped webhooks)
//! and `gamja-console-admin` (cluster-wide hooks), with zero dependency on the admin ops proxy.

use super::{controller_unavailable, now_ms, proxy_transport::ProxyTransport};
use ::hooks::{HookDispatcherConfig, HookEngine};
use contracts::events::{
    CloudEvent, EventSeverity, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry,
    HookUpsertRequest,
};
use model::{Error, Result};
use serde::Deserialize;
use std::{future::Future, pin::Pin, sync::Arc};
use transport::ControllerClient;

/// Boxed `Send` future returned by asynchronous hook-backend methods.
pub type HooksFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookTestRequest {
    #[serde(default)]
    pub hook_id: Option<String>,
    #[serde(default)]
    pub hook: Option<HookUpsertRequest>,
    #[serde(default)]
    pub summary: Option<String>,
}

/// Native webhook and dead-letter queue capability: CRUD, test lookup, synthetic test event
/// recording, and DLQ replay.
pub trait OpsHooksBackend: Send + Sync {
    fn list_hooks(&self) -> Result<Vec<HookConfig>>;
    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig>;
    fn delete_hook(&self, hook_id: &str) -> Result<()>;
    fn resolve_hook_upsert(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>>;
    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>>;
    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord>;
    fn record_synthetic_event(&self, event: CloudEvent);
}

/// Controller-backed hooks strategy.
struct ControllerHooksBackend {
    controller: ControllerClient,
    allow_loopback_hooks: bool,
}

impl OpsHooksBackend for ControllerHooksBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.controller.list_hooks()
    }

    fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        self.controller
            .upsert_hook_with_loopback(req, self.allow_loopback_hooks)
    }

    fn delete_hook(&self, hook_id: &str) -> Result<()> {
        self.controller.delete_hook(hook_id)
    }

    fn resolve_hook_upsert(&self, hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        let Ok(list) = self.controller.list_hooks() else {
            return Ok(None);
        };
        Ok(list
            .into_iter()
            .find(|h| h.id == hook_id)
            .map(|found| HookUpsertRequest {
                id: found.id,
                name: found.name,
                preset: found.preset,
                url: found.url,
                secret: None,
                enabled: found.enabled,
                dedup_window_secs: 0,
                filter: found.filter,
            }))
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        self.controller.list_hook_dlq()
    }

    fn replay_hook_dlq<'a>(&'a self, entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord> {
        let ctrl = self.controller.clone();
        let entry_id = entry_id.to_owned();
        Box::pin(async move {
            ProxyTransport::run_blocking("replay hook dlq worker failed", move || {
                ctrl.replay_hook_dlq(&entry_id)
            })
            .await
        })
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

/// Fail-closed hooks strategy used without a cluster controller (`503 Service Unavailable`).
struct UnavailableHooksBackend;

impl OpsHooksBackend for UnavailableHooksBackend {
    fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Err(controller_unavailable())
    }

    fn upsert_hook(&self, _req: &HookUpsertRequest) -> Result<HookConfig> {
        Err(controller_unavailable())
    }

    fn delete_hook(&self, _hook_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn resolve_hook_upsert(&self, _hook_id: &str) -> Result<Option<HookUpsertRequest>> {
        Err(controller_unavailable())
    }

    fn list_hook_dlq(&self) -> Result<Vec<HookDlqEntry>> {
        Err(controller_unavailable())
    }

    fn replay_hook_dlq<'a>(&'a self, _entry_id: &'a str) -> HooksFuture<'a, HookDeliveryRecord> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn record_synthetic_event(&self, _event: CloudEvent) {}
}

/// Single owner of webhook CRUD, synthetic test delivery, and DLQ replay for both binaries.
pub struct HooksClient {
    engine: Arc<HookEngine>,
    backend: Arc<dyn OpsHooksBackend>,
    allow_loopback_hooks: bool,
}

impl HooksClient {
    pub fn new(controller: Option<ControllerClient>, allow_loopback_hooks: bool) -> Result<Self> {
        let engine = Arc::new(HookEngine::new(HookDispatcherConfig {
            max_retries: 0,
            allow_loopback: allow_loopback_hooks,
            ..HookDispatcherConfig::default()
        })?);
        let backend: Arc<dyn OpsHooksBackend> = match controller {
            Some(controller) => Arc::new(ControllerHooksBackend {
                controller,
                allow_loopback_hooks,
            }),
            None => Arc::new(UnavailableHooksBackend),
        };
        Ok(Self::with_backend(engine, backend, allow_loopback_hooks))
    }

    pub fn with_backend(
        engine: Arc<HookEngine>,
        backend: Arc<dyn OpsHooksBackend>,
        allow_loopback_hooks: bool,
    ) -> Self {
        Self {
            engine,
            backend,
            allow_loopback_hooks,
        }
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        self.backend.list_hooks()
    }

    pub fn upsert_hook(&self, req: HookUpsertRequest) -> Result<HookConfig> {
        req.validate_with_loopback(self.allow_loopback_hooks)?;
        let saved = self.backend.upsert_hook(&req)?;
        let _ = self.engine.upsert_hook(&req);
        Ok(saved)
    }

    pub fn delete_hook(&self, hook_id: &str) -> Result<serde_json::Value> {
        self.backend.delete_hook(hook_id)?;
        let _ = self.engine.remove_hook(hook_id);
        Ok(serde_json::json!({ "deleted": true, "hook_id": hook_id }))
    }

    pub async fn test_hook(&self, req: HookTestRequest) -> Result<serde_json::Value> {
        let target_id = if let Some(hook) = req.hook {
            hook.validate_with_loopback(self.allow_loopback_hooks)?;
            let id = hook.id.clone();
            self.engine.upsert_hook(&hook)?;
            id
        } else if let Some(id) = req.hook_id {
            if self.engine.get_hook(&id).is_none()
                && let Some(upsert) = self.backend.resolve_hook_upsert(&id)?
            {
                let _ = self.engine.upsert_hook(&upsert);
            }
            id
        } else {
            return Err(Error::InvalidArgument(
                "test_hook requires hook_id or hook".into(),
            ));
        };

        if self.engine.get_hook(&target_id).is_none() {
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
        let report = self.engine.send_test_event(&target_id, &evt).await?;
        let ok = report
            .record
            .as_ref()
            .is_some_and(|r| r.status == HookDeliveryStatus::Delivered);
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
