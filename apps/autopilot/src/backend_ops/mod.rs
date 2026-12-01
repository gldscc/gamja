//! Real Tier-1 and Tier-2 controller/agent RPC execution via Open/Closed Command handlers.

mod promote;
#[cfg(test)]
mod tests;
mod tier1_commands;
mod tier2_commands;

use crate::backend_shield::{
    quarantine_principal_blocking, restore_worm_snapshot_blocking, seal_worm_snapshot_blocking,
};
use autopilot::{Tier1Action, Tier2Action};
use contracts::controller::{
    AdminOpKind, AdminOpReply, AdminOpRequest, ClusterSnapshot, PlacementPolicyRecord,
};
use transport::ControllerClient;

pub(crate) use promote::find_maintenance_conflict;

const TIER1_DEFAULT_ACTOR: &str = "decision-ai:native";

/// Execute a Tier-1 autonomous action via its registered [`ActionCommand`] handler.
pub(crate) fn execute_tier1_blocking(
    controller: Option<&ControllerClient>,
    action: &Tier1Action,
) -> Result<serde_json::Value, String> {
    let port = controller.map(|c| c as &dyn ControllerOpsPort);
    let ctx = CommandContext::new(port, TIER1_DEFAULT_ACTOR);
    tier1_commands::dispatch_tier1_action(action, &ctx)
}

/// Execute an approved Tier-2 action via its registered [`ActionCommand`] handler.
pub(crate) fn execute_tier2_blocking(
    controller: Option<&ControllerClient>,
    actor: &str,
    action: &Tier2Action,
) -> Result<serde_json::Value, String> {
    let port = controller.map(|c| c as &dyn ControllerOpsPort);
    let ctx = CommandContext::new(port, actor);
    tier2_commands::dispatch_tier2_action(action, &ctx)
}

/// Internal controller RPC port isolating command handlers from concrete transport clients.
pub(super) trait ControllerOpsPort: Sync {
    fn cluster_snapshot(&self) -> Result<ClusterSnapshot, String>;
    fn admin_execute(&self, req: &AdminOpRequest) -> Result<AdminOpReply, String>;
    fn upsert_placement_policy(
        &self,
        record: &PlacementPolicyRecord,
    ) -> Result<PlacementPolicyRecord, String>;
    fn seal_worm_snapshot(&self, action: &Tier1Action) -> Result<serde_json::Value, String>;
    fn quarantine_principal(&self, action: &Tier1Action) -> Result<serde_json::Value, String>;
    fn restore_worm_snapshot(&self, action: &Tier2Action) -> Result<serde_json::Value, String>;
}

impl ControllerOpsPort for ControllerClient {
    fn cluster_snapshot(&self) -> Result<ClusterSnapshot, String> {
        ControllerClient::cluster_snapshot(self).map_err(|e| e.to_string())
    }

    fn admin_execute(&self, req: &AdminOpRequest) -> Result<AdminOpReply, String> {
        ControllerClient::admin_execute(self, req).map_err(|e| e.to_string())
    }

    fn upsert_placement_policy(
        &self,
        record: &PlacementPolicyRecord,
    ) -> Result<PlacementPolicyRecord, String> {
        ControllerClient::upsert_placement_policy(self, record).map_err(|e| e.to_string())
    }

    fn seal_worm_snapshot(&self, action: &Tier1Action) -> Result<serde_json::Value, String> {
        seal_worm_snapshot_blocking(Some(self), action)
    }

    fn quarantine_principal(&self, action: &Tier1Action) -> Result<serde_json::Value, String> {
        quarantine_principal_blocking(Some(self), action)
    }

    fn restore_worm_snapshot(&self, action: &Tier2Action) -> Result<serde_json::Value, String> {
        restore_worm_snapshot_blocking(Some(self), action)
    }
}

/// Scope of `in_flight_maintenance` conflict validation performed before command execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MaintenanceCheck<'a> {
    None,
    ClusterWide,
    Node(&'a str),
}

/// Shared execution context passed to every [`ActionCommand`] handler.
pub(super) struct CommandContext<'a> {
    controller: Option<&'a dyn ControllerOpsPort>,
    actor: &'a str,
}

impl<'a> CommandContext<'a> {
    pub(super) const fn new(controller: Option<&'a dyn ControllerOpsPort>, actor: &'a str) -> Self {
        Self { controller, actor }
    }

    pub(super) const fn controller(&self) -> Option<&'a dyn ControllerOpsPort> {
        self.controller
    }

    pub(super) const fn actor(&self) -> &'a str {
        self.actor
    }

    /// Submit a controller `AdminOpRequest` and fail explicitly when `reply.ok` is false.
    pub(super) fn execute_admin_op(
        &self,
        ctrl: &dyn ControllerOpsPort,
        action_name: &str,
        confirmation_digest: String,
        op: AdminOpKind,
    ) -> Result<AdminOpReply, String> {
        let req = AdminOpRequest {
            actor: self.actor.to_owned(),
            confirmation_digest,
            op,
        };
        let reply = ctrl.admin_execute(&req)?;
        if !reply.ok {
            return Err(format!("controller {action_name} failed: {}", reply.detail));
        }
        Ok(reply)
    }
}

/// Open/Closed command interface for individual Tier-1 and Tier-2 operational actions.
pub(super) trait ActionCommand {
    fn action_name(&self) -> &str;

    fn maintenance_scope(&self) -> MaintenanceCheck<'_> {
        MaintenanceCheck::None
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String>;
}

/// Shared command dispatch pipeline: pre-flight maintenance conflict guard -> command execution.
pub(super) fn dispatch_command<C: ActionCommand + ?Sized>(
    cmd: &C,
    ctx: &CommandContext<'_>,
) -> Result<serde_json::Value, String> {
    check_maintenance_conflict(cmd.maintenance_scope(), ctx)?;
    cmd.execute(ctx)
}

fn check_maintenance_conflict(
    scope: MaintenanceCheck<'_>,
    ctx: &CommandContext<'_>,
) -> Result<(), String> {
    let target_node = match scope {
        MaintenanceCheck::None => return Ok(()),
        MaintenanceCheck::ClusterWide => None,
        MaintenanceCheck::Node(node_id) => Some(node_id),
    };
    let Some(ctrl) = ctx.controller() else {
        return Ok(());
    };
    if let Ok(snap) = ctrl.cluster_snapshot()
        && let Some(conflict) = find_maintenance_conflict(&snap, target_node)
    {
        return Err(format!(
            "suppressed by controller in_flight_maintenance: {conflict}"
        ));
    }
    Ok(())
}

pub(super) fn tier1_applied_response(
    action: &str,
    fields: serde_json::Value,
    reply: &AdminOpReply,
) -> serde_json::Value {
    let base = serde_json::json!({
        "applied": true,
        "action": action,
        "audit_seq": reply.audit_seq,
        "audit_hash": model::hex::encode(&reply.audit_hash),
        "detail": reply.detail,
    });
    merge_json_fields(base, fields)
}

pub(super) fn tier1_standalone_response(
    action: &str,
    fields: serde_json::Value,
) -> serde_json::Value {
    let base = serde_json::json!({
        "applied": true,
        "recorded_standalone": true,
        "action": action,
    });
    merge_json_fields(base, fields)
}

pub(super) fn tier2_executed_response(
    action: &str,
    actor: &str,
    fields: serde_json::Value,
    reply: &AdminOpReply,
) -> serde_json::Value {
    let base = serde_json::json!({
        "executed": true,
        "action": action,
        "actor": actor,
        "audit_seq": reply.audit_seq,
        "audit_hash": model::hex::encode(&reply.audit_hash),
        "detail": reply.detail,
    });
    merge_json_fields(base, fields)
}

pub(super) fn tier2_standalone_response(
    action: &str,
    fields: serde_json::Value,
) -> serde_json::Value {
    let base = serde_json::json!({
        "executed": true,
        "recorded_approval": true,
        "action": action,
    });
    merge_json_fields(base, fields)
}

fn merge_json_fields(mut base: serde_json::Value, extra: serde_json::Value) -> serde_json::Value {
    if let (serde_json::Value::Object(dst), serde_json::Value::Object(src)) = (&mut base, extra) {
        for (k, v) in src {
            dst.insert(k, v);
        }
    }
    base
}
