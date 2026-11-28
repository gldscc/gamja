//! Guarded Admin Op pipeline: `Validate -> Preview -> Authorize -> Execute -> Audit/Event`.
//!
//! Centralizes HTTP admin request verification (Origin, session, admin role, constant-time CSRF),
//! 2-step HMAC confirmation signing/verification, bounded direct-agent execution, and BLAKE3
//! hash-chained audit recording.

use super::ops::{
    AdminOpExecuteRequest, AdminOpPreviewReply, CONFIRMATION_TTL_SECS, ConsoleAdminOp,
};
use crate::table_admin;
use auth::Authority;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    agent::AgentAdmin,
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AuditEntry, AuditListReply, PeerRole,
        validate_node_id,
    },
};
use hmac::{Hmac, Mac};
use http::{HeaderMap, Method};
use model::{Error, Result};
use serde::Serialize;
use sha2::Sha256;
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use transport::{AgentPool, ControllerClient};
use zeroize::Zeroizing;

const MAX_DIRECT_AUDIT_RING: usize = 1024;

/// Verified console administrator identity extracted from HTTP Origin + session + CSRF checks.
pub struct AdminHttpAuth {
    pub principal: String,
}

/// Shared HTTP admin gate for Console API routes:
/// enforces Origin (on `POST`), valid admin session, and constant-time CSRF verification.
pub async fn authorize_admin_http(
    authority: &Authority,
    method: &Method,
    headers: &HeaderMap,
    public_origin: &str,
) -> Result<AdminHttpAuth> {
    let is_mutation = !matches!(*method, Method::GET | Method::HEAD);
    if is_mutation {
        let origin = headers
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if origin != public_origin {
            return Err(Error::Unauthorized);
        }
    }

    let cookie = request_cookie(headers, "gamja_session").unwrap_or_default();
    let session = authority.console_session(&cookie).await?;
    if !session.is_admin {
        return Err(Error::Unauthorized);
    }

    if is_mutation {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq(csrf.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(Error::Unauthorized);
        }
    }

    Ok(AdminHttpAuth {
        principal: session.principal,
    })
}

pub(super) struct ConfirmationSigner {
    hmac_key: Zeroizing<[u8; 32]>,
}

impl ConfirmationSigner {
    pub(super) fn generate() -> Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|e| Error::Backend(Box::new(e)))?;
        Ok(Self {
            hmac_key: Zeroizing::new(key),
        })
    }

    fn build_mac(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        expires_at: u64,
    ) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_key.as_ref())
            .map_err(|_| Error::InvalidArgument("invalid admin confirmation HMAC key"))?;
        mac.update(b"gamja-admin-confirm-v1\0");
        mac.update(session_id.as_bytes());
        mac.update(b"\0");
        mac.update(actor.as_bytes());
        mac.update(b"\0");
        mac.update(cmd_hash.as_bytes());
        mac.update(b"\0");
        mac.update(&expires_at.to_be_bytes());
        Ok(mac)
    }

    pub(super) fn sign(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        expires_at: u64,
    ) -> Result<String> {
        let mac = self.build_mac(session_id, actor, cmd_hash, expires_at)?;
        let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("v1.{expires_at}.{cmd_hash}.{tag}"))
    }

    pub(super) fn verify(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        token: &str,
    ) -> Result<()> {
        if token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 || parts[0] != "v1" || parts[2] != cmd_hash {
            return Err(Error::Unauthorized);
        }
        let expires_at = parts[1].parse::<u64>().map_err(|_| Error::Unauthorized)?;
        let now = unix_now_secs();
        if expires_at < now || expires_at.saturating_sub(now) > CONFIRMATION_TTL_SECS {
            return Err(Error::Unauthorized);
        }
        let tag = URL_SAFE_NO_PAD
            .decode(parts[3])
            .map_err(|_| Error::Unauthorized)?;
        let mac = self.build_mac(session_id, actor, cmd_hash, expires_at)?;
        mac.verify_slice(&tag).map_err(|_| Error::Unauthorized)
    }
}

#[derive(Default)]
pub(super) struct DirectAuditRing {
    next_seq: u64,
    head_hash: [u8; 32],
    entries: VecDeque<AuditEntry>,
}

impl DirectAuditRing {
    pub(super) fn append(
        &mut self,
        actor: String,
        action: String,
        target: String,
        confirmation_digest: String,
        outcome: String,
        detail: String,
    ) -> AuditEntry {
        self.next_seq = self.next_seq.saturating_add(1);
        let mut entry = AuditEntry {
            seq: self.next_seq,
            timestamp_ms: unix_now_ms(),
            actor,
            actor_role: PeerRole::Console,
            action,
            target,
            confirmation_digest: Some(confirmation_digest),
            outcome,
            detail,
            prev_hash: self.head_hash,
            entry_hash: [0; 32],
        };
        entry.entry_hash = entry.compute_hash();
        self.head_hash = entry.entry_hash;
        if self.entries.len() >= MAX_DIRECT_AUDIT_RING {
            self.entries.pop_front();
        }
        self.entries.push_back(entry.clone());
        entry
    }

    pub(super) fn list(&self, after_seq: u64, limit: usize) -> AuditListReply {
        let mut matched: Vec<AuditEntry> = self
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        AuditListReply {
            entries: matched,
            head_seq: self.next_seq,
            head_hash: self.head_hash,
            has_more,
        }
    }
}

/// Stage 1 output: validated operation + canonical metadata.
struct ValidatedOp {
    op: ConsoleAdminOp,
    action: &'static str,
    target: String,
    cmd_hash: String,
}

/// Stage 4 output: unified execution result ready for audit recording.
enum ExecutionOutcome {
    ControllerRecorded(AdminOpReply),
    Direct {
        ok: bool,
        outcome: String,
        detail: String,
        payload_json: Option<String>,
        controller_audit_head: Option<(u64, [u8; 32])>,
    },
}

pub(super) struct GuardedOpPipeline<'a> {
    pub signer: &'a ConfirmationSigner,
    pub pool: &'a AgentPool,
    pub controller: Option<&'a ControllerClient>,
    pub allow_direct_admin: bool,
    pub direct_audit: &'a Mutex<DirectAuditRing>,
}

impl GuardedOpPipeline<'_> {
    /// Preview path: `Validate -> Preview`.
    pub(super) fn run_preview(
        &self,
        actor: &str,
        session_id: &str,
        op: ConsoleAdminOp,
    ) -> Result<AdminOpPreviewReply> {
        let validated = Self::validate(op)?;
        self.preview(actor, session_id, validated)
    }

    /// Execute path: `Validate -> Authorize -> Execute -> Audit`.
    pub(super) fn run_execute(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpExecuteRequest,
    ) -> Result<AdminOpReply> {
        let validated = Self::validate(req.op)?;
        self.authorize(
            actor,
            session_id,
            &validated,
            &req.confirm_target,
            &req.confirmation_token,
        )?;
        let outcome = self.execute(actor, &validated)?;
        self.audit(actor, &validated, outcome)
    }

    /// Stage 1: Validate operation arguments and compute canonical SHA-256 digest.
    fn validate(op: ConsoleAdminOp) -> Result<ValidatedOp> {
        op.validate()?;
        let action = op.action_name();
        let target = op.target_label();
        let cmd_hash = op.canonical_sha256_hex()?;
        Ok(ValidatedOp {
            op,
            action,
            target,
            cmd_hash,
        })
    }

    /// Stage 2: Summarize impact and mint 60s HMAC confirmation token.
    fn preview(
        &self,
        actor: &str,
        session_id: &str,
        validated: ValidatedOp,
    ) -> Result<AdminOpPreviewReply> {
        let expires_at = unix_now_secs().saturating_add(CONFIRMATION_TTL_SECS);
        let token = self
            .signer
            .sign(session_id, actor, &validated.cmd_hash, expires_at)?;
        Ok(AdminOpPreviewReply {
            action: validated.action.to_owned(),
            target: validated.target.clone(),
            expected_confirmation: validated.target,
            impact: validated.op.impact_summary(),
            confirmation_token: token,
            confirmation_digest: validated.cmd_hash,
            expires_at,
            ttl_seconds: CONFIRMATION_TTL_SECS,
        })
    }

    /// Stage 3: Verify typed target confirmation, HMAC token, and execution policy.
    fn authorize(
        &self,
        actor: &str,
        session_id: &str,
        validated: &ValidatedOp,
        confirm_target: &str,
        confirmation_token: &str,
    ) -> Result<()> {
        if confirm_target != validated.target {
            return Err(Error::InvalidArgument(
                "confirmation target does not match requested administrative operation",
            ));
        }
        self.signer
            .verify(session_id, actor, &validated.cmd_hash, confirmation_token)?;
        if self.controller.is_none() && !self.allow_direct_admin {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Stage 4: Execute against controller or direct agent client.
    fn execute(&self, actor: &str, validated: &ValidatedOp) -> Result<ExecutionOutcome> {
        match &validated.op {
            ConsoleAdminOp::TableSplitPartition {
                table,
                partition_id,
                split_key_hex,
                expected_epoch,
            } => {
                let reply = table_admin::execute_split(
                    self.controller,
                    table,
                    *partition_id,
                    split_key_hex.as_deref(),
                    *expected_epoch,
                )?;
                Ok(ExecutionOutcome::ControllerRecorded(reply))
            }
            ConsoleAdminOp::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => {
                let res = table_admin::execute_compact(
                    self.controller,
                    self.pool,
                    self.allow_direct_admin,
                    table,
                    index_name,
                    *partition_id,
                )?;
                Ok(ExecutionOutcome::Direct {
                    ok: res.ok,
                    outcome: res.outcome,
                    detail: res.detail,
                    payload_json: res.payload_json,
                    controller_audit_head: res.controller_audit_head,
                })
            }
            _ => {
                let controller_op = validated.op.to_controller_op()?;
                if let Some(controller) = self.controller {
                    let reply = controller.admin_execute(&AdminOpRequest {
                        actor: actor.to_owned(),
                        confirmation_digest: validated.cmd_hash.clone(),
                        op: controller_op,
                    })?;
                    return Ok(ExecutionOutcome::ControllerRecorded(reply));
                }
                self.execute_direct_agent(controller_op)
            }
        }
    }

    /// Stage 5: Return controller audit receipt or record into local BLAKE3 audit ring.
    fn audit(
        &self,
        actor: &str,
        validated: &ValidatedOp,
        result: ExecutionOutcome,
    ) -> Result<AdminOpReply> {
        match result {
            ExecutionOutcome::ControllerRecorded(reply) => Ok(reply),
            ExecutionOutcome::Direct {
                ok,
                outcome,
                detail,
                payload_json,
                controller_audit_head: Some((audit_seq, audit_hash)),
            } => Ok(AdminOpReply {
                ok,
                audit_seq,
                audit_hash,
                outcome,
                detail,
                payload_json,
            }),
            ExecutionOutcome::Direct {
                ok,
                outcome,
                detail,
                payload_json,
                controller_audit_head: None,
            } => {
                let entry = self
                    .direct_audit
                    .lock()
                    .map_err(|_| Error::ResourceExhausted("direct audit log unavailable".into()))?
                    .append(
                        actor.to_owned(),
                        validated.action.to_owned(),
                        validated.target.clone(),
                        validated.cmd_hash.clone(),
                        outcome.clone(),
                        detail.clone(),
                    );
                Ok(AdminOpReply {
                    ok,
                    audit_seq: entry.seq,
                    audit_hash: entry.entry_hash,
                    outcome,
                    detail,
                    payload_json,
                })
            }
        }
    }

    fn execute_direct_agent(&self, op: AdminOpKind) -> Result<ExecutionOutcome> {
        let (ok, outcome, detail, payload_json) = match op {
            AdminOpKind::IssueJoinToken(_) | AdminOpKind::RevokeJoinToken { .. } => {
                return Err(Error::InvalidArgument(
                    "join token management requires gamja-controller",
                ));
            }
            AdminOpKind::SetNodeState {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.set_node_state(request), |state| {
                    format!("node state transitioned to {}", state.as_str())
                })
            }
            AdminOpKind::TriggerOnlineGc {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.trigger_online_gc(request), |report| {
                    format!(
                        "online gc ran={} reclaimed_bytes={}",
                        report.ran, report.reclaimed_bytes
                    )
                })
            }
            AdminOpKind::TriggerReconcile { target_node_id } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.trigger_reconcile(), |report| {
                    format!(
                        "reconcile scanned={} repaired={}",
                        report.stripes_scanned, report.stripes_repaired
                    )
                })
            }
            AdminOpKind::PlannedStepDown {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.planned_step_down(request), |reply| {
                    format!(
                        "fenced_term={} final_order={}",
                        reply.fenced_term, reply.final_order
                    )
                })
            }
            AdminOpKind::PromoteTerm {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.promote_term(request), |reply| {
                    format!(
                        "promoted leader={} term={} durable_order={}",
                        reply.leader, reply.term, reply.durable_order
                    )
                })
            }
            AdminOpKind::SealSegment {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.seal_segment(request), |report| {
                    format!("sealed segments={}", report.segments_sealed)
                })
            }
            AdminOpKind::DeviceOp {
                target_node_id,
                request,
            } => {
                let client = self.direct_agent_client(&target_node_id)?;
                agent_op_outcome(client.device_op(request), |res| res.detail.clone())
            }
            AdminOpKind::AdjustScrubIops { .. }
            | AdminOpKind::SetRebalanceThrottle { .. }
            | AdminOpKind::DrainRack { .. } => {
                return Err(Error::InvalidArgument(
                    "cluster-wide scrub/rebalance/rack control requires gamja-controller",
                ));
            }
        };

        Ok(ExecutionOutcome::Direct {
            ok,
            outcome,
            detail,
            payload_json,
            controller_audit_head: None,
        })
    }

    fn direct_agent_client(&self, target_node_id: &str) -> Result<transport::AgentClient> {
        validate_node_id(target_node_id)?;
        match self.pool.agent_client_for(target_node_id) {
            Ok(client) => Ok(client),
            Err(Error::NotFound) => {
                let client = self.pool.agent_client()?;
                let status = client.status()?;
                if status.node_id == target_node_id {
                    Ok(client)
                } else {
                    Err(Error::NotFound)
                }
            }
            Err(err) => Err(err),
        }
    }
}

fn agent_op_outcome<T: Serialize>(
    res: Result<T>,
    ok_detail: impl FnOnce(&T) -> String,
) -> (bool, String, String, Option<String>) {
    match res {
        Ok(val) => (
            true,
            "ok".to_owned(),
            ok_detail(&val),
            serde_json::to_string(&val).ok(),
        ),
        Err(err) => (false, "failed".to_owned(), err.to_string(), None),
    }
}

pub(crate) fn request_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get("cookie")?.to_str().ok()?;
    if raw.len() > 2048 {
        return None;
    }
    let mut found = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=')
            && k == name
        {
            if found.is_some() {
                return None;
            }
            found = Some(v.to_owned());
        }
    }
    found
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}
