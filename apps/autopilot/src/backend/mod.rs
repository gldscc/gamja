//! Read-only + bounded operational `ClusterBackend` over `transport::ControllerClient`.

mod snapshot;
mod tier0;

use crate::{
    backend_ops::{execute_tier1_blocking, execute_tier2_blocking},
    backend_shield::{
        quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
    },
};
use autopilot::{
    BoxFuture, ClusterBackend, MaintenanceConflictGuard, Tier0Tool, Tier1Action, Tier2Action,
};
use std::sync::{Arc, RwLock};
use transport::ControllerClient;

const DEFAULT_DECISION_AI_ACTOR: &str = "decision-ai:autopilot";

/// Narrow metadata-only + gated operational backend adapter over `ControllerClient`.
///
/// - Zero object/table/block data-body read methods exist.
/// - Checks `in_flight_maintenance` before suggesting or applying autonomous remediations.
/// - Executes Tier-1 safe actions and Decision AI / human-approved Tier-2 actions cleanly.
#[derive(Clone)]
pub struct AutopilotControllerBackend {
    controller: Option<ControllerClient>,
    active_actor: Arc<RwLock<String>>,
}

impl Default for AutopilotControllerBackend {
    fn default() -> Self {
        Self::new(None)
    }
}

impl AutopilotControllerBackend {
    pub fn new(controller: Option<ControllerClient>) -> Self {
        Self {
            controller,
            active_actor: Arc::new(RwLock::new(DEFAULT_DECISION_AI_ACTOR.to_owned())),
        }
    }

    pub fn controller(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
    }

    /// Set the active execution actor propagated into `AdminOpRequest.actor` for Tier-2 RPCs.
    pub fn set_active_actor(&self, actor: impl Into<String>) {
        let next = actor.into();
        let trimmed = next.trim();
        if !trimmed.is_empty()
            && let Ok(mut guard) = self.active_actor.write()
        {
            *guard = trimmed.to_owned();
        }
    }

    pub fn active_actor(&self) -> String {
        self.active_actor
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| DEFAULT_DECISION_AI_ACTOR.to_owned())
    }

    /// Capture scrubbed-ready cluster metadata snapshot (plus active `in_flight_maintenance` summary).
    pub fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
        snapshot::snapshot_metadata(self.controller.as_ref())
    }

    /// Capture a live `ClusterFeatureVector` & `Tier2EvidenceDossier`-compatible snapshot
    /// from `ControllerClient` (`cluster_snapshot`, `list_outbox_events(0, 16)`, `preflight_report`).
    pub fn live_decision_snapshot(&self) -> (String, serde_json::Value) {
        snapshot::live_decision_snapshot(self.controller.as_ref())
    }

    /// Synchronize live `in_flight_maintenance` flags from controller snapshot into
    /// `MaintenanceConflictGuard` so planned maintenance suppresses autonomous remediation.
    pub fn sync_maintenance_markers(
        &self,
        guard: &mut MaintenanceConflictGuard,
        cluster: &str,
        now_ms: u64,
    ) {
        snapshot::sync_maintenance_markers(self.controller.as_ref(), guard, cluster, now_ms);
    }

    fn run_blocking<'a, F>(
        &'a self,
        worker_label: &'static str,
        op: F,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>>
    where
        F: FnOnce(Option<&ControllerClient>) -> Result<serde_json::Value, String> + Send + 'static,
    {
        let controller = self.controller.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || op(controller.as_ref()))
                .await
                .map_err(|_| format!("autopilot {worker_label} worker failed"))?
        })
    }
}

impl ClusterBackend for AutopilotControllerBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let tool = tool.clone();
        self.run_blocking("tier0", move |ctrl| {
            tier0::execute_tier0_blocking(ctrl, &tool)
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        self.run_blocking("tier1", move |ctrl| execute_tier1_blocking(ctrl, &action))
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let actor = self.active_actor();
        let action = action.clone();
        self.run_blocking("tier2", move |ctrl| {
            execute_tier2_blocking(ctrl, &actor, &action)
        })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        self.run_blocking("seal_worm_snapshot", move |ctrl| {
            seal_worm_snapshot_blocking(ctrl, &action)
        })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        self.run_blocking("quarantine_principal", move |ctrl| {
            quarantine_principal_blocking(ctrl, &action)
        })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        self.run_blocking("restore_worm_snapshot", move |ctrl| {
            restore_worm_snapshot_blocking(ctrl, &action)
        })
    }
}
