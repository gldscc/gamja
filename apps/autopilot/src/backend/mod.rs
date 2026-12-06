//! Read-only + bounded operational `ClusterBackend` over `transport::ControllerClient`.

mod ops;
mod shield;
mod snapshot;
mod tier0;

use self::{
    ops::{execute_tier1_blocking, execute_tier2_blocking},
    shield::{
        quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
    },
};
use autopilot::{
    BoxFuture, ClusterBackend, ExecutionContext, MaintenanceConflictGuard, Tier0Tool, Tier1Action,
    Tier2Action,
};
use transport::ControllerClient;

/// Narrow metadata-only + gated operational backend adapter over `ControllerClient`.
///
/// - Zero object/table/block data-body read methods exist.
/// - Checks `in_flight_maintenance` before suggesting or applying autonomous remediations.
/// - Propagates explicit immutable [`ExecutionContext`] per call with zero ambient mutable actor state.
#[derive(Clone, Default)]
pub struct ControllerBackend {
    controller: Option<ControllerClient>,
}

impl ControllerBackend {
    pub fn new(controller: Option<ControllerClient>) -> Self {
        Self { controller }
    }

    pub fn controller(&self) -> Option<&ControllerClient> {
        self.controller.as_ref()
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

impl ClusterBackend for ControllerBackend {
    fn is_configured(&self) -> bool {
        self.controller.is_some()
    }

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
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("tier1", move |ctrl| {
            execute_tier1_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let exec_ctx = exec_ctx.clone();
        let action = action.clone();
        self.run_blocking("tier2", move |ctrl| {
            execute_tier2_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn seal_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("seal_worm_snapshot", move |ctrl| {
            seal_worm_snapshot_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn quarantine_principal<'a>(
        &'a self,
        action: &'a Tier1Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("quarantine_principal", move |ctrl| {
            quarantine_principal_blocking(ctrl, &action, &exec_ctx)
        })
    }

    fn restore_worm_snapshot<'a>(
        &'a self,
        action: &'a Tier2Action,
        exec_ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        let action = action.clone();
        let exec_ctx = exec_ctx.clone();
        self.run_blocking("restore_worm_snapshot", move |ctrl| {
            restore_worm_snapshot_blocking(ctrl, &action, &exec_ctx)
        })
    }
}
