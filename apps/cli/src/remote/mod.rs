//! Remote cluster and agent operator commands for the slim `gamja` CLI.
//!
//! Connects to either:
//! - `gamja-controller:7443` via `GAMJA_CONTROLLER` (or `--controller <url,...>`) + mTLS PKI
//!   directory (`GAMJA_PKI_DIR` or `--pki-dir <dir>`), OR
//! - Direct `gamja-agent:7000` via `GAMJA_AGENT` (or `--agent <host:port>`) + optional
//!   `GAMJA_TLS_DIR` (`--tls-dir`) / `GAMJA_AGENT_TOKEN` (`--token`).

mod cluster_ops;

use crate::{
    ArgCursor,
    context::ContextsFile,
    decode_hex, encode_hex,
    output::{OutputFormat, print_json_str, print_output},
    read_tls_dir, text,
};
use cluster_ops::{cmd_gc, cmd_node, cmd_repl};
use contracts::{
    agent::AgentAdmin,
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, JoinTokenSpec, PeerRole, validate_node_id,
    },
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
    pub autopilot_url: Option<String>,
    pub operator: Option<String>,
}

pub enum RemoteTarget {
    Controller(ControllerClient),
    Agent(Box<AgentClient>),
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
        let mut cursor = ArgCursor::new(args);
        while let Some(arg) = cursor.next_flag()? {
            match arg {
                "--controller" => {
                    let raw =
                        cursor.next_str("--controller requires a comma-separated URL list")?;
                    for seed in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        flags.controller_seeds.push(seed.to_owned());
                    }
                }
                "--pki-dir" => {
                    flags.pki_dir = Some(cursor.next_path("--pki-dir requires a path")?);
                }
                "--agent" => {
                    flags.agent_addr =
                        Some(cursor.next_parsed("--agent requires host:port", |s| {
                            s.parse().map_err(|_| {
                                Error::InvalidArgument("invalid --agent socket address")
                            })
                        })?);
                }
                "--tls-dir" => {
                    flags.tls_dir = Some(cursor.next_path("--tls-dir requires a path")?);
                }
                "--token" => {
                    flags.token = Some(cursor.next_string("--token requires a bearer token")?);
                }
                "--console" | "--console-url" => {
                    flags.console_url = Some(cursor.next_string("--console requires an HTTP URL")?);
                }
                "--autopilot-url" => {
                    flags.autopilot_url =
                        Some(cursor.next_string("--autopilot-url requires an HTTP URL")?);
                }
                _ => positional.push(OsString::from(arg)),
            }
        }

        if flags.controller_seeds.is_empty()
            && flags.agent_addr.is_none()
            && let Some(raw) = env_non_empty("GAMJA_CONTROLLER")
        {
            for seed in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                flags.controller_seeds.push(seed.to_owned());
            }
        }
        if flags.pki_dir.is_none() {
            flags.pki_dir = env_non_empty("GAMJA_PKI_DIR").map(PathBuf::from);
        }
        if flags.agent_addr.is_none()
            && flags.controller_seeds.is_empty()
            && let Some(raw) = env_non_empty("GAMJA_AGENT")
        {
            flags.agent_addr = Some(
                raw.parse()
                    .map_err(|_| Error::InvalidArgument("invalid GAMJA_AGENT socket address"))?,
            );
        }
        if flags.tls_dir.is_none() {
            flags.tls_dir = env_non_empty("GAMJA_TLS_DIR").map(PathBuf::from);
        }
        if flags.token.is_none() {
            flags.token = env_non_empty("GAMJA_AGENT_TOKEN");
        }
        if flags.console_url.is_none() {
            flags.console_url = env_non_empty("GAMJA_CONSOLE");
        }
        if flags.autopilot_url.is_none() {
            flags.autopilot_url = env_non_empty("GAMJA_AUTOPILOT_URL");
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
            if flags.autopilot_url.is_none() {
                flags.autopilot_url = prof.autopilot_url;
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

    pub fn operator_actor(&self) -> String {
        self.operator
            .clone()
            .unwrap_or_else(|| "gamja-cli".to_owned())
    }

    pub fn connect_target(&self) -> Result<RemoteTarget> {
        if self.has_controller() {
            Ok(RemoteTarget::Controller(self.connect_controller()?))
        } else if self.has_agent() {
            Ok(RemoteTarget::Agent(Box::new(self.connect_agent()?)))
        } else {
            Err(Error::InvalidArgument(
                "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
            ))
        }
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
            let (ca, cert, key) = read_tls_dir(dir)?;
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

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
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
        "branch" => crate::branch_cmd::run(&conn, &rest, format),
        "mount" => crate::mount_cmd::run(&conn, &rest, format),
        "rag" => crate::rag_cmd::run(&conn, &rest, format),
        "shield" => crate::shield_cmd::run(&conn, &rest, format),
        "upgrade" => crate::lifecycle_cmd::run_upgrade(&conn, &rest, format),
        "ask" => crate::ops_cmd::run_ask(&conn, &rest, format),
        _ => Err(Error::InvalidArgument("unknown remote command")),
    }
}

fn cmd_status(conn: &ConnectionFlags, format: OutputFormat) -> Result<()> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => format.present(&ctrl.cluster_snapshot()?),
        RemoteTarget::Agent(agent) => format.present(&agent.status()?),
    }
}

fn cmd_nodes(conn: &ConnectionFlags, format: OutputFormat) -> Result<()> {
    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let snap = ctrl.cluster_snapshot()?;
            format.present(&serde_json::json!({
                "cluster_id": snap.cluster_id,
                "controllers": snap.controllers,
                "agents": snap.agents,
            }))
        }
        RemoteTarget::Agent(agent) => {
            let status = agent.status()?;
            format.present(&serde_json::json!({
                "mode": "direct",
                "agents": [status],
            }))
        }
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
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--node-id" => {
                        let id = cursor.next_string("--node-id requires a value")?;
                        validate_node_id(&id)?;
                        node_hint = Some(id);
                    }
                    "--ttl" => ttl_secs = cursor.next_num("--ttl requires seconds")?,
                    "--max-uses" => max_uses = cursor.next_num("--max-uses requires a count")?,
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
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--after-seq" => after_seq = cursor.next_num("--after-seq requires a number")?,
            "--limit" => limit = cursor.next_num("--limit requires a number")?,
            _ => return Err(Error::InvalidArgument("unknown audit flag")),
        }
    }
    let reply = ctrl.list_audit(&AuditListRequest { after_seq, limit })?;
    format.present(&reply)
}

pub(super) fn admin_op_request(conn: &ConnectionFlags, op: AdminOpKind) -> Result<AdminOpRequest> {
    let canonical = serde_json::to_vec(&op).map_err(|e| Error::Backend(Box::new(e)))?;
    let confirmation_digest = encode_hex(&model::ChunkId::from_bytes(&canonical).0);
    Ok(AdminOpRequest {
        actor: conn.operator_actor(),
        confirmation_digest,
        op,
    })
}

fn cmd_topology(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub] if (sub == "plan" || sub == "cluster") && conn.has_controller() => {
            let ctrl = conn.connect_controller()?;
            format.present(&ctrl.topology_plan()?)
        }
        [sub, inventory] if sub == "plan" || sub == "plan-placement" => {
            print_json_str(format, &placement::plan_json(Path::new(inventory))?)
        }
        [sub, inventory] if sub == "plan-quorum" => print_json_str(
            format,
            &placement::replication::plan_quorum_json(Path::new(inventory))?,
        ),
        [sub, inventory] if sub == "plan-stripe" => print_json_str(
            format,
            &placement::replication::plan_stripe_json(Path::new(inventory))?,
        ),
        _ => Err(Error::InvalidArgument(
            "usage: gamja topology <plan|plan-quorum|plan-stripe> [inventory.json]",
        )),
    }
}
