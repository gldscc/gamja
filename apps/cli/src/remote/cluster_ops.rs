use super::{ConnectionFlags, RemoteTarget, admin_op_request};
use crate::{ArgCursor, decode_hex, number, output::OutputFormat, text};
use contracts::{
    agent::{
        AgentAdmin, NodeState, NodeStateRequest, OnlineGcRequest, PromoteTermRequest,
        StepDownRequest,
    },
    controller::{AdminOpKind, ForceRecoverRequest, validate_node_id},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use std::ffi::OsString;

pub(super) fn cmd_node(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let [action_os, node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja node <cordon|uncordon|drain|maintenance> <node-id> [reason]",
        ));
    };
    let action = text(action_os)?;
    let target_node_id = text(node_os)?.to_owned();
    validate_node_id(&target_node_id)?;
    let reason = if rest.is_empty() {
        String::new()
    } else {
        rest.iter().map(text).collect::<Result<Vec<_>>>()?.join(" ")
    };
    let state = match action {
        "cordon" => NodeState::Cordoned,
        "uncordon" => NodeState::Active,
        "drain" => NodeState::Draining,
        "maintenance" => NodeState::Maintenance,
        _ => {
            return Err(Error::InvalidArgument(
                "node action must be cordon, uncordon, drain, or maintenance",
            ));
        }
    };
    let request = NodeStateRequest { state, reason };
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let reply = ctrl.admin_execute(&admin_op_request(
                conn,
                AdminOpKind::SetNodeState {
                    target_node_id,
                    request,
                },
            )?)?;
            format.present(&reply)
        }
        RemoteTarget::Agent(agent) => {
            let next = agent.set_node_state(request)?;
            format.present(&serde_json::json!({
                "node_id": target_node_id,
                "node_state": next,
            }))
        }
    }
}

pub(super) fn cmd_repl(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "status" && rest.len() <= 1 => match conn.connect_target()? {
            RemoteTarget::Controller(ctrl) => {
                let snap = ctrl.cluster_snapshot()?;
                if let Some(node_os) = rest.first() {
                    let target = text(node_os)?;
                    let agent = snap
                        .agents
                        .into_iter()
                        .find(|a| a.node_id == target)
                        .ok_or(Error::NotFound)?;
                    format.present(&serde_json::json!({
                        "node_id": agent.node_id,
                        "role": agent.role,
                        "replication": agent.last_status.and_then(|s| s.replication),
                    }))
                } else {
                    format.present(&serde_json::json!({
                        "replica_groups": snap.replica_groups,
                        "agents": snap.agents.into_iter().map(|a| serde_json::json!({
                            "node_id": a.node_id,
                            "role": a.role,
                            "replication": a.last_status.and_then(|s| s.replication),
                        })).collect::<Vec<_>>(),
                    }))
                }
            }
            RemoteTarget::Agent(agent) => format.present(&agent.replication_status()?),
        },
        [sub, node_os] if sub == "reconcile" => {
            let target_node_id = text(node_os)?.to_owned();
            validate_node_id(&target_node_id)?;
            if conn.has_controller() {
                let ctrl = conn.connect_controller()?;
                let reply = ctrl.admin_execute(&admin_op_request(
                    conn,
                    AdminOpKind::TriggerReconcile { target_node_id },
                )?)?;
                format.present(&reply)
            } else {
                format.present(&conn.connect_agent()?.trigger_reconcile()?)
            }
        }
        [sub, node_os, group_os, term_os, rest @ ..] if sub == "step-down" => {
            let target_node_id = text(node_os)?.to_owned();
            validate_node_id(&target_node_id)?;
            let group = ReplicaGroupId(decode_hex::<16>(
                text(group_os)?,
                "invalid 32-hex replica group ID",
            )?);
            let expected_term = AuthorityTerm(number(term_os)?);
            let mut drain_timeout_ms: u64 = 10_000;
            if let [flag, ms] = rest {
                if text(flag)? != "--timeout-ms" {
                    return Err(Error::InvalidArgument("expected --timeout-ms <ms>"));
                }
                drain_timeout_ms = number(ms)?;
            } else if !rest.is_empty() {
                return Err(Error::InvalidArgument(
                    "usage: gamja repl step-down <node-id> <group-32hex> <expected-term> [--timeout-ms <ms>]",
                ));
            }
            let request = StepDownRequest {
                group,
                expected_term,
                drain_timeout_ms,
            };
            if conn.has_controller() {
                let ctrl = conn.connect_controller()?;
                let reply = ctrl.admin_execute(&admin_op_request(
                    conn,
                    AdminOpKind::PlannedStepDown {
                        target_node_id,
                        request,
                    },
                )?)?;
                format.present(&reply)
            } else {
                format.present(&conn.connect_agent()?.planned_step_down(request)?)
            }
        }
        [sub, node_os, group_os, term_os, min_order_os] if sub == "promote" => {
            let target_node_id = text(node_os)?.to_owned();
            validate_node_id(&target_node_id)?;
            let group = ReplicaGroupId(decode_hex::<16>(
                text(group_os)?,
                "invalid 32-hex replica group ID",
            )?);
            let request = PromoteTermRequest {
                group,
                new_term: AuthorityTerm(number(term_os)?),
                min_required_order: number(min_order_os)?,
                peers: Vec::new(),
                force_subquorum: false,
            };
            if conn.has_controller() {
                let ctrl = conn.connect_controller()?;
                let reply = ctrl.admin_execute(&admin_op_request(
                    conn,
                    AdminOpKind::PromoteTerm {
                        target_node_id,
                        request,
                    },
                )?)?;
                format.present(&reply)
            } else {
                format.present(&conn.connect_agent()?.promote_term(request)?)
            }
        }
        [sub, rest @ ..] if sub == "force-recover" => {
            let mut group: Option<ReplicaGroupId> = None;
            let mut target: Option<ReplicaId> = None;
            let mut confirm_subquorum_recovery = false;
            let mut reason = String::new();
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--group" => {
                        group = Some(ReplicaGroupId(
                            cursor.next_parsed("--group requires a 32-hex group ID", |s| {
                                decode_hex::<16>(s, "invalid 32-hex replica group ID")
                            })?,
                        ));
                    }
                    "--target" => {
                        target = Some(ReplicaId(
                            cursor.next_parsed("--target requires a 32-hex replica ID", |s| {
                                decode_hex::<16>(s, "invalid 32-hex replica ID")
                            })?,
                        ));
                    }
                    "--confirm-subquorum-recovery" => confirm_subquorum_recovery = true,
                    "--reason" => reason = cursor.next_string("--reason requires a value")?,
                    _ => {
                        return Err(Error::InvalidArgument(
                            "usage: gamja repl force-recover --group <id> --target <replica-id> --confirm-subquorum-recovery [--reason <text>]",
                        ));
                    }
                }
            }
            let group_id = group.ok_or(Error::InvalidArgument(
                "force-recover requires --group <32-hex-group-id>",
            ))?;
            let target_replica = target.ok_or(Error::InvalidArgument(
                "force-recover requires --target <32-hex-replica-id>",
            ))?;
            if !confirm_subquorum_recovery {
                return Err(Error::InvalidArgument(
                    "force-recover requires explicit --confirm-subquorum-recovery flag",
                ));
            }
            let ctrl = conn.connect_controller()?;
            let req = ForceRecoverRequest {
                group_id,
                target_replica,
                confirm_subquorum_recovery,
                actor: conn.operator_actor(),
                reason,
            };
            format.present(&ctrl.force_recover(&req)?)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja repl <status [node-id] | reconcile <node-id> | step-down <node-id> <group-32hex> <expected-term> | promote <node-id> <group-32hex> <new-term> <min-order> | force-recover --group <id> --target <replica-id> --confirm-subquorum-recovery>",
        )),
    }
}

pub(super) fn cmd_gc(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let [node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja gc <node-id> [--dry-run] [--timeout-ms <ms>]",
        ));
    };
    let target_node_id = text(node_os)?.to_owned();
    validate_node_id(&target_node_id)?;
    let mut request = OnlineGcRequest::default();
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--dry-run" => request.dry_run = true,
            "--timeout-ms" => {
                request.mark_timeout_ms = cursor.next_num("--timeout-ms requires milliseconds")?;
            }
            _ => return Err(Error::InvalidArgument("unknown gc flag")),
        }
    }
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let reply = ctrl.admin_execute(&admin_op_request(
            conn,
            AdminOpKind::TriggerOnlineGc {
                target_node_id,
                request,
            },
        )?)?;
        format.present(&reply)
    } else {
        format.present(&conn.connect_agent()?.trigger_online_gc(request)?)
    }
}
