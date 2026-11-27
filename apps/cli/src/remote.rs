//! Remote cluster and agent operator commands for the slim `gamja` CLI.
//!
//! Connects to either:
//! - `gamja-controller:7443` via `GAMJA_CONTROLLER` (or `--controller <url,...>`) + mTLS PKI
//!   directory (`GAMJA_PKI_DIR` or `--pki-dir <dir>`), OR
//! - Direct `gamja-agent:7000` via `GAMJA_AGENT` (or `--agent <host:port>`) + optional
//!   `GAMJA_TLS_DIR` (`--tls-dir`) / `GAMJA_AGENT_TOKEN` (`--token`).

use crate::{
    context::ContextsFile,
    decode_hex, encode_hex, number,
    output::{OutputFormat, print_output},
    text,
};
use contracts::{
    agent::{
        AgentAdmin, NodeState, NodeStateRequest, OnlineGcRequest, PromoteTermRequest,
        StepDownRequest,
    },
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, ForceRecoverRequest, JoinTokenSpec,
        PeerRole, validate_node_id,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use model::{Error, Result};
use std::{
    env,
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use transport::{AgentClient, ClientConfig, ControllerClient, DEFAULT_PKI_DIR};

#[derive(Clone, Debug, Default)]
pub struct ConnectionFlags {
    pub controller_seeds: Vec<String>,
    pub pki_dir: Option<PathBuf>,
    pub agent_addr: Option<SocketAddr>,
    pub tls_dir: Option<PathBuf>,
    pub token: Option<String>,
    pub console_url: Option<String>,
    pub operator: Option<String>,
}

impl ConnectionFlags {
    pub fn parse(args: &[OsString]) -> Result<(Self, Vec<OsString>)> {
        Self::parse_with_context(args, None)
    }

    pub fn parse_with_context(
        args: &[OsString],
        context_name: Option<&str>,
    ) -> Result<(Self, Vec<OsString>)> {
        let mut flags = Self::default();
        let mut positional = Vec::with_capacity(args.len());
        let mut i = 0;
        while i < args.len() {
            let arg = text(&args[i])?;
            match arg {
                "--controller" => {
                    let val = args.get(i + 1).ok_or(Error::InvalidArgument(
                        "--controller requires a comma-separated URL list",
                    ))?;
                    for seed in text(val)?
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        flags.controller_seeds.push(seed.to_owned());
                    }
                    i += 2;
                }
                "--pki-dir" => {
                    let val = args
                        .get(i + 1)
                        .ok_or(Error::InvalidArgument("--pki-dir requires a path"))?;
                    flags.pki_dir = Some(PathBuf::from(val));
                    i += 2;
                }
                "--agent" => {
                    let val = args
                        .get(i + 1)
                        .ok_or(Error::InvalidArgument("--agent requires host:port"))?;
                    let addr: SocketAddr = text(val)?
                        .parse()
                        .map_err(|_| Error::InvalidArgument("invalid --agent socket address"))?;
                    flags.agent_addr = Some(addr);
                    i += 2;
                }
                "--tls-dir" => {
                    let val = args
                        .get(i + 1)
                        .ok_or(Error::InvalidArgument("--tls-dir requires a path"))?;
                    flags.tls_dir = Some(PathBuf::from(val));
                    i += 2;
                }
                "--token" => {
                    let val = args
                        .get(i + 1)
                        .ok_or(Error::InvalidArgument("--token requires a bearer token"))?;
                    flags.token = Some(text(val)?.to_owned());
                    i += 2;
                }
                "--console" => {
                    let val = args
                        .get(i + 1)
                        .ok_or(Error::InvalidArgument("--console requires an HTTP URL"))?;
                    flags.console_url = Some(text(val)?.to_owned());
                    i += 2;
                }
                _ => {
                    positional.push(args[i].clone());
                    i += 1;
                }
            }
        }

        if flags.controller_seeds.is_empty()
            && flags.agent_addr.is_none()
            && let Ok(raw) = env::var("GAMJA_CONTROLLER")
        {
            for seed in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                flags.controller_seeds.push(seed.to_owned());
            }
        }
        if flags.pki_dir.is_none()
            && let Ok(raw) = env::var("GAMJA_PKI_DIR")
            && !raw.trim().is_empty()
        {
            flags.pki_dir = Some(PathBuf::from(raw.trim()));
        }
        if flags.agent_addr.is_none()
            && flags.controller_seeds.is_empty()
            && let Ok(raw) = env::var("GAMJA_AGENT")
            && !raw.trim().is_empty()
        {
            flags.agent_addr = Some(
                raw.trim()
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT socket address"))?,
            );
        }
        if flags.tls_dir.is_none()
            && let Ok(raw) = env::var("GAMJA_TLS_DIR")
            && !raw.trim().is_empty()
        {
            flags.tls_dir = Some(PathBuf::from(raw.trim()));
        }
        if flags.token.is_none()
            && let Ok(raw) = env::var("GAMJA_AGENT_TOKEN")
            && !raw.trim().is_empty()
        {
            flags.token = Some(raw.trim().to_owned());
        }
        if flags.console_url.is_none()
            && let Ok(raw) = env::var("GAMJA_CONSOLE")
            && !raw.trim().is_empty()
        {
            flags.console_url = Some(raw.trim().to_owned());
        }

        if let Some((_, prof)) = ContextsFile::load_default()?.resolve(context_name)? {
            if flags.controller_seeds.is_empty() && flags.agent_addr.is_none() {
                flags.controller_seeds = prof.controller;
            }
            if flags.pki_dir.is_none() {
                flags.pki_dir = prof.pki_dir;
            }
            if flags.agent_addr.is_none()
                && flags.controller_seeds.is_empty()
                && let Some(addr_str) = prof.agent
            {
                flags.agent_addr = Some(
                    addr_str
                        .parse()
                        .map_err(|_| Error::InvalidArgument("invalid context agent address"))?,
                );
            }
            if flags.tls_dir.is_none() {
                flags.tls_dir = prof.tls_dir;
            }
            if flags.token.is_none() {
                flags.token = prof.token;
            }
            if flags.console_url.is_none() {
                flags.console_url = prof.console;
            }
            if flags.operator.is_none() {
                flags.operator = prof.operator;
            }
        }
        Ok((flags, positional))
    }

    pub fn has_controller(&self) -> bool {
        !self.controller_seeds.is_empty()
    }

    pub fn has_agent(&self) -> bool {
        self.agent_addr.is_some()
    }

    pub fn connect_controller(&self) -> Result<ControllerClient> {
        if self.controller_seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "command requires GAMJA_CONTROLLER or --controller <https://host:7443>",
            ));
        }
        let pki_dir = self
            .pki_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_DIR));
        ControllerClient::connect_mtls_files(self.controller_seeds.clone(), &pki_dir)
    }

    pub fn connect_agent(&self) -> Result<AgentClient> {
        let addr = self.agent_addr.ok_or(Error::InvalidArgument(
            "direct agent mode requires GAMJA_AGENT or --agent <host:port>",
        ))?;
        let tls_dir = self.tls_dir.as_deref().or(self.pki_dir.as_deref());
        if let Some(dir) = tls_dir {
            let ca = std::fs::read(dir.join("ca.crt"))?;
            let cert = std::fs::read(dir.join("tls.crt"))?;
            let key = std::fs::read(dir.join("tls.key"))?;
            let cfg = if let Some(tok) = &self.token {
                ClientConfig::new(addr, tok)
            } else {
                ClientConfig::mtls(addr)
            };
            AgentClient::with_tls(cfg, &ca, &cert, &key)
        } else {
            let tok = self.token.as_deref().ok_or(Error::InvalidArgument(
                "plaintext loopback --agent requires GAMJA_AGENT_TOKEN or --token",
            ))?;
            AgentClient::with_config(ClientConfig::new(addr, tok))
        }
    }
}

pub fn run(command: &str, args: &[OsString]) -> Result<()> {
    run_with_options(command, args, None, OutputFormat::Json)
}

pub fn run_with_options(
    command: &str,
    args: &[OsString],
    context_name: Option<&str>,
    format: OutputFormat,
) -> Result<()> {
    let (conn, rest) = ConnectionFlags::parse_with_context(args, context_name)?;
    match command {
        "status" => cmd_status(&conn, format),
        "nodes" => cmd_nodes(&conn, format),
        "join-token" => cmd_join_token(&conn, &rest, format),
        "audit" => cmd_audit(&conn, &rest, format),
        "node" => cmd_node(&conn, &rest, format),
        "repl" => cmd_repl(&conn, &rest, format),
        "gc" => cmd_gc(&conn, &rest, format),
        "topology" => cmd_topology(&conn, &rest, format),
        "table" => crate::table_cmd::run_with_format(&conn, &rest, format),
        "preflight" => crate::diag::run_preflight(&conn, &rest, format),
        "doctor" => crate::diag::run_doctor(&conn, &rest, format),
        "diag" => crate::diag::run_diag(&conn, &rest, format),
        "top" => crate::ops_cmd::run_top(&conn, &rest, format),
        "events" => crate::ops_cmd::run_events(&conn, &rest, format),
        "hook" => crate::ops_cmd::run_hook(&conn, &rest, format),
        "placement" => crate::ops_cmd::run_placement(&conn, &rest, format),
        "backup" => crate::lifecycle_cmd::run_backup(&conn, &rest, format),
        "quota" => crate::lifecycle_cmd::run_quota(&conn, &rest, format),
        "ilm" => crate::lifecycle_cmd::run_ilm(&conn, &rest, format),
        "upgrade" => crate::lifecycle_cmd::run_upgrade(&conn, &rest, format),
        "ask" => crate::ops_cmd::run_ask(&conn, &rest, format),
        _ => Err(Error::InvalidArgument("unknown remote command")),
    }
}

fn cmd_status(conn: &ConnectionFlags, format: OutputFormat) -> Result<()> {
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let snap = ctrl.cluster_snapshot()?;
        print_output(format, &snap)
    } else if conn.has_agent() {
        let agent = conn.connect_agent()?;
        let status = agent.status()?;
        print_output(format, &status)
    } else {
        Err(Error::InvalidArgument(
            "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
        ))
    }
}

fn cmd_nodes(conn: &ConnectionFlags, format: OutputFormat) -> Result<()> {
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let snap = ctrl.cluster_snapshot()?;
        print_output(
            format,
            &serde_json::json!({
                "cluster_id": snap.cluster_id,
                "controllers": snap.controllers,
                "agents": snap.agents,
            }),
        )
    } else if conn.has_agent() {
        let agent = conn.connect_agent()?;
        let status = agent.status()?;
        print_output(
            format,
            &serde_json::json!({
                "mode": "direct",
                "agents": [status],
            }),
        )
    } else {
        Err(Error::InvalidArgument(
            "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
        ))
    }
}

fn parse_role(raw: &str) -> Result<PeerRole> {
    if let Some(role) = PeerRole::parse(raw) {
        return Ok(role);
    }
    match raw {
        "gw-s3" | "s3" => Ok(PeerRole::GatewayS3),
        "gw-nfs" | "nfs" => Ok(PeerRole::GatewayNfs),
        "gw-registry" | "registry" => Ok(PeerRole::GatewayRegistry),
        "gw-webdav" | "webdav" => Ok(PeerRole::GatewayWebdav),
        "cli" | "admin" => Ok(PeerRole::CliAdmin),
        _ => Err(Error::InvalidArgument(
            "unknown role (expected agent, gateway-s3, gateway-nfs, gateway-registry, gateway-webdav, console, csi-controller, csi-node, cli-admin)",
        )),
    }
}

fn cmd_join_token(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub, role_arg, rest @ ..] if sub == "issue" => {
            let role = parse_role(text(role_arg)?)?;
            let mut node_hint: Option<String> = None;
            let mut ttl_secs: u64 = 900;
            let mut max_uses: u32 = 1;
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--node-id" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--node-id requires a value"))?;
                        let id = text(v)?.to_owned();
                        validate_node_id(&id)?;
                        node_hint = Some(id);
                        i += 2;
                    }
                    "--ttl" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--ttl requires seconds"))?;
                        ttl_secs = number(v)?;
                        i += 2;
                    }
                    "--max-uses" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--max-uses requires a count"))?;
                        max_uses = number(v)?;
                        i += 2;
                    }
                    _ => return Err(Error::InvalidArgument("unknown join-token issue flag")),
                }
            }
            let spec = JoinTokenSpec {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            };
            let issued = ctrl.issue_join_token(&spec)?;
            print_output(format, &issued)
        }
        [sub] if sub == "list" => {
            let tokens = ctrl.list_join_tokens()?;
            print_output(format, &tokens)
        }
        [sub, token_id_hex] if sub == "revoke" => {
            let token_id = decode_hex::<16>(text(token_id_hex)?, "invalid 32-hex join token ID")?;
            ctrl.revoke_join_token(token_id)?;
            print_output(
                format,
                &serde_json::json!({
                    "revoked": true,
                    "token_id": text(token_id_hex)?,
                }),
            )
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja join-token <issue <role> [--node-id id] [--ttl s] [--max-uses n] | list | revoke <token-32hex>>",
        )),
    }
}

fn cmd_audit(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let mut after_seq: u64 = 0;
    let mut limit: usize = 64;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--after-seq" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--after-seq requires a number"))?;
                after_seq = number(v)?;
                i += 2;
            }
            "--limit" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--limit requires a number"))?;
                limit = number(v)?;
                i += 2;
            }
            _ => return Err(Error::InvalidArgument("unknown audit flag")),
        }
    }
    let reply = ctrl.list_audit(&AuditListRequest { after_seq, limit })?;
    print_output(format, &reply)
}

fn admin_op_request(conn: &ConnectionFlags, op: AdminOpKind) -> Result<AdminOpRequest> {
    let canonical = serde_json::to_vec(&op).map_err(|e| Error::Backend(Box::new(e)))?;
    let confirmation_digest = encode_hex(&model::ChunkId::from_bytes(&canonical).0);
    let actor = conn
        .operator
        .clone()
        .unwrap_or_else(|| "gamja-cli".to_owned());
    Ok(AdminOpRequest {
        actor,
        confirmation_digest,
        op,
    })
}

fn cmd_node(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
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
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let reply = ctrl.admin_execute(&admin_op_request(
            conn,
            AdminOpKind::SetNodeState {
                target_node_id,
                request,
            },
        )?)?;
        print_output(format, &reply)
    } else if conn.has_agent() {
        let agent = conn.connect_agent()?;
        let next = agent.set_node_state(request)?;
        print_output(
            format,
            &serde_json::json!({
                "node_id": target_node_id,
                "node_state": next,
            }),
        )
    } else {
        Err(Error::InvalidArgument(
            "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
        ))
    }
}

fn cmd_repl(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "status" && rest.len() <= 1 => {
            if conn.has_controller() {
                let ctrl = conn.connect_controller()?;
                let snap = ctrl.cluster_snapshot()?;
                if let Some(node_os) = rest.first() {
                    let target = text(node_os)?;
                    let agent = snap
                        .agents
                        .into_iter()
                        .find(|a| a.node_id == target)
                        .ok_or(Error::NotFound)?;
                    print_output(
                        format,
                        &serde_json::json!({
                            "node_id": agent.node_id,
                            "role": agent.role,
                            "replication": agent.last_status.and_then(|s| s.replication),
                        }),
                    )
                } else {
                    print_output(
                        format,
                        &serde_json::json!({
                            "replica_groups": snap.replica_groups,
                            "agents": snap.agents.into_iter().map(|a| serde_json::json!({
                                "node_id": a.node_id,
                                "role": a.role,
                                "replication": a.last_status.and_then(|s| s.replication),
                            })).collect::<Vec<_>>(),
                        }),
                    )
                }
            } else if conn.has_agent() {
                let agent = conn.connect_agent()?;
                let status = agent.replication_status()?;
                print_output(format, &status)
            } else {
                Err(Error::InvalidArgument(
                    "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
                ))
            }
        }
        [sub, node_os] if sub == "reconcile" => {
            let target_node_id = text(node_os)?.to_owned();
            validate_node_id(&target_node_id)?;
            if conn.has_controller() {
                let ctrl = conn.connect_controller()?;
                let reply = ctrl.admin_execute(&admin_op_request(
                    conn,
                    AdminOpKind::TriggerReconcile { target_node_id },
                )?)?;
                print_output(format, &reply)
            } else {
                let agent = conn.connect_agent()?;
                let report = agent.trigger_reconcile()?;
                print_output(format, &report)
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
                print_output(format, &reply)
            } else {
                let agent = conn.connect_agent()?;
                let reply = agent.planned_step_down(request)?;
                print_output(format, &reply)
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
                print_output(format, &reply)
            } else {
                let agent = conn.connect_agent()?;
                let reply = agent.promote_term(request)?;
                print_output(format, &reply)
            }
        }
        [sub, rest @ ..] if sub == "force-recover" => {
            let mut group: Option<ReplicaGroupId> = None;
            let mut target: Option<ReplicaId> = None;
            let mut confirm_subquorum_recovery = false;
            let mut reason = String::new();
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--group" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--group requires a 32-hex group ID"))?;
                        group = Some(ReplicaGroupId(decode_hex::<16>(
                            text(v)?,
                            "invalid 32-hex replica group ID",
                        )?));
                        i += 2;
                    }
                    "--target" => {
                        let v = rest.get(i + 1).ok_or(Error::InvalidArgument(
                            "--target requires a 32-hex replica ID",
                        ))?;
                        target = Some(ReplicaId(decode_hex::<16>(
                            text(v)?,
                            "invalid 32-hex replica ID",
                        )?));
                        i += 2;
                    }
                    "--confirm-subquorum-recovery" => {
                        confirm_subquorum_recovery = true;
                        i += 1;
                    }
                    "--reason" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--reason requires a value"))?;
                        reason = text(v)?.to_owned();
                        i += 2;
                    }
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
            let actor = conn
                .operator
                .clone()
                .unwrap_or_else(|| "gamja-cli".to_owned());
            let req = ForceRecoverRequest {
                group_id,
                target_replica,
                confirm_subquorum_recovery,
                actor,
                reason,
            };
            let reply = ctrl.force_recover(&req)?;
            print_output(format, &reply)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja repl <status [node-id] | reconcile <node-id> | step-down <node-id> <group-32hex> <expected-term> | promote <node-id> <group-32hex> <new-term> <min-order> | force-recover --group <id> --target <replica-id> --confirm-subquorum-recovery>",
        )),
    }
}

fn cmd_gc(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [node_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja gc <node-id> [--dry-run] [--timeout-ms <ms>]",
        ));
    };
    let target_node_id = text(node_os)?.to_owned();
    validate_node_id(&target_node_id)?;
    let mut request = OnlineGcRequest::default();
    let mut i = 0;
    while i < rest.len() {
        match text(&rest[i])? {
            "--dry-run" => {
                request.dry_run = true;
                i += 1;
            }
            "--timeout-ms" => {
                let v = rest
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--timeout-ms requires milliseconds"))?;
                request.mark_timeout_ms = number(v)?;
                i += 2;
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
        print_output(format, &reply)
    } else {
        let agent = conn.connect_agent()?;
        let report = agent.trigger_online_gc(request)?;
        print_output(format, &report)
    }
}

fn cmd_topology(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub] if (sub == "plan" || sub == "cluster") && conn.has_controller() => {
            let ctrl = conn.connect_controller()?;
            let plan = ctrl.topology_plan()?;
            print_output(format, &plan)
        }
        [sub, inventory] if sub == "plan" || sub == "plan-placement" => {
            let raw = placement::plan_json(Path::new(inventory))?;
            let val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| Error::Backend(Box::new(e)))?;
            print_output(format, &val)
        }
        [sub, inventory] if sub == "plan-quorum" => {
            let raw = placement::replication::plan_quorum_json(Path::new(inventory))?;
            let val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| Error::Backend(Box::new(e)))?;
            print_output(format, &val)
        }
        [sub, inventory] if sub == "plan-stripe" => {
            let raw = placement::replication::plan_stripe_json(Path::new(inventory))?;
            let val: serde_json::Value =
                serde_json::from_str(&raw).map_err(|e| Error::Backend(Box::new(e)))?;
            print_output(format, &val)
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja topology <plan|plan-quorum|plan-stripe> [inventory.json]",
        )),
    }
}
