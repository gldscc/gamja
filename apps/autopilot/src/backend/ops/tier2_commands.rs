//! Per-action Tier-2 [`ActionCommand`] implementations and dispatcher.

use super::{
    ActionCommand, CommandContext, dispatch_command,
    promote::{parse_erasure_policy, resolve_promote_term_request},
    tier2_executed_response, tier2_standalone_response,
};
use crate::backend::shield::restore_worm_snapshot_blocking;
use autopilot::{Tier2Action, unix_now_ms};
use contracts::{
    agent::{NodeState, NodeStateRequest},
    controller::{AdminOpKind, PlacementPolicyRecord},
};

/// Resolve an approved [`Tier2Action`] to its dedicated [`ActionCommand`] and execute it.
pub(super) fn dispatch_tier2_action(
    action: &Tier2Action,
    ctx: &CommandContext<'_>,
) -> Result<serde_json::Value, String> {
    match action {
        Tier2Action::DecommissionNode { node_id, reason } => {
            dispatch_command(&DecommissionNodeCommand { node_id, reason }, ctx)
        }
        Tier2Action::ForceFailover {
            group_id,
            target_replica_id,
            reason,
        } => dispatch_command(
            &ForceFailoverCommand {
                group_id,
                target_replica_id,
                reason,
            },
            ctx,
        ),
        Tier2Action::DrainRack { rack_id, reason } => {
            dispatch_command(&DrainRackCommand { rack_id, reason }, ctx)
        }
        Tier2Action::ChangeErasurePolicy {
            target,
            policy,
            reason,
        } => dispatch_command(
            &ChangeErasurePolicyCommand {
                target,
                policy,
                reason,
            },
            ctx,
        ),
        Tier2Action::RestoreWormSnapshot { .. } => {
            dispatch_command(&RestoreWormSnapshotCommand { action }, ctx)
        }
        Tier2Action::DeleteBucketOrVolume { .. }
        | Tier2Action::UpgradeCommit { .. }
        | Tier2Action::UnrecognizedAction { .. } => {
            dispatch_command(&RecordedApprovalCommand { action }, ctx)
        }
    }
}

struct DecommissionNodeCommand<'a> {
    node_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for DecommissionNodeCommand<'_> {
    fn action_name(&self) -> &str {
        "DecommissionNode"
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let Some(ctrl) = ctx.controller() else {
            return Ok(tier2_standalone_response(
                self.action_name(),
                serde_json::json!({
                    "node_id": self.node_id,
                    "reason": self.reason,
                }),
            ));
        };
        let digest = format!("tier2:decommission:{}", self.node_id);
        let op = AdminOpKind::SetNodeState {
            target_node_id: self.node_id.to_owned(),
            request: NodeStateRequest {
                state: NodeState::Draining,
                reason: self.reason.to_owned(),
            },
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            serde_json::json!({ "node_id": self.node_id }),
            &reply,
        ))
    }
}

struct ForceFailoverCommand<'a> {
    group_id: &'a str,
    target_replica_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for ForceFailoverCommand<'_> {
    fn action_name(&self) -> &str {
        "ForceFailover"
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let Some(ctrl) = ctx.controller() else {
            return Ok(tier2_standalone_response(
                self.action_name(),
                serde_json::json!({
                    "group_id": self.group_id,
                    "target_replica_id": self.target_replica_id,
                    "reason": self.reason,
                }),
            ));
        };
        let snap = ctrl.cluster_snapshot()?;
        let (target_node_id, request) =
            resolve_promote_term_request(&snap, self.group_id, self.target_replica_id, true)?;
        let digest = format!("tier2:force_failover:{}:{target_node_id}", request.group);
        let op = AdminOpKind::PromoteTerm {
            target_node_id: target_node_id.clone(),
            request,
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            serde_json::json!({
                "group_id": self.group_id,
                "target_replica_id": self.target_replica_id,
                "target_node_id": target_node_id,
                "reason": self.reason,
            }),
            &reply,
        ))
    }
}

struct DrainRackCommand<'a> {
    rack_id: &'a str,
    reason: &'a str,
}

impl ActionCommand for DrainRackCommand<'_> {
    fn action_name(&self) -> &str {
        "DrainRack"
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let fields = serde_json::json!({
            "rack_id": self.rack_id,
            "reason": self.reason,
        });
        let Some(ctrl) = ctx.controller() else {
            return Ok(tier2_standalone_response(self.action_name(), fields));
        };
        let digest = format!("tier2:drain_rack:{}", self.rack_id);
        let op = AdminOpKind::DrainRack {
            rack_id: self.rack_id.to_owned(),
            reason: self.reason.to_owned(),
        };
        let reply = ctx.execute_admin_op(ctrl, self.action_name(), digest, op)?;
        Ok(tier2_executed_response(
            self.action_name(),
            ctx.actor(),
            fields,
            &reply,
        ))
    }
}

struct ChangeErasurePolicyCommand<'a> {
    target: &'a str,
    policy: &'a str,
    reason: &'a str,
}

impl ActionCommand for ChangeErasurePolicyCommand<'_> {
    fn action_name(&self) -> &str {
        "ChangeErasurePolicy"
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        let Some(ctrl) = ctx.controller() else {
            return Ok(tier2_standalone_response(
                self.action_name(),
                serde_json::json!({
                    "target": self.target,
                    "policy": self.policy,
                    "reason": self.reason,
                }),
            ));
        };
        let record = PlacementPolicyRecord {
            policy_id: self.target.to_owned(),
            erasure_policy: parse_erasure_policy(self.policy),
            tier1_replicas: None,
            failure_domain: None,
            required_zone: None,
            preferred_media_class: None,
            single_node_disk_ec: false,
            updated_at_ms: unix_now_ms(),
        };
        let saved = ctrl.upsert_placement_policy(&record)?;
        Ok(serde_json::json!({
            "executed": true,
            "action": self.action_name(),
            "policy": saved,
        }))
    }
}

struct RestoreWormSnapshotCommand<'a> {
    action: &'a Tier2Action,
}

impl ActionCommand for RestoreWormSnapshotCommand<'_> {
    fn action_name(&self) -> &str {
        "RestoreWormSnapshot"
    }

    fn execute(&self, ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        match ctx.controller() {
            Some(ctrl) => ctrl.restore_worm_snapshot(self.action),
            None => restore_worm_snapshot_blocking(None, self.action),
        }
    }
}

struct RecordedApprovalCommand<'a> {
    action: &'a Tier2Action,
}

impl ActionCommand for RecordedApprovalCommand<'_> {
    fn action_name(&self) -> &str {
        self.action.name()
    }

    fn execute(&self, _ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
        Ok(tier2_standalone_response(
            self.action_name(),
            serde_json::json!({
                "blast_radius": self.action.blast_radius(),
                "rollback_hint": self.action.rollback_hint(),
            }),
        ))
    }
}
