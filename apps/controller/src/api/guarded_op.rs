//! Cohesive Guarded Admin Op pipeline (`Validate -> Authorize -> Execute -> Audit/Event`)
//! shared across controller administrative HTTP routes and proxy operations.

use super::response::{error_response, ok_json, propose_error_response};
use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::events::CloudEvent;
use model::Result;
use pki::{PeerPrincipal, unix_now_ms};
use serde::Serialize;
use transport::ControllerHttpResponse;

/// Context passed into each stage of a guarded administrative operation.
pub(crate) struct AdminOpContext<'a> {
    pub(crate) consensus: &'a ConsensusEngine,
    pub(crate) peer: &'a PeerPrincipal,
    pub(crate) now_ms: u64,
}

impl<'a> AdminOpContext<'a> {
    pub(crate) fn new(consensus: &'a ConsensusEngine, peer: &'a PeerPrincipal) -> Self {
        Self {
            consensus,
            peer,
            now_ms: unix_now_ms(),
        }
    }

    pub(crate) fn audit(
        &self,
        action: impl Into<String>,
        target: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditInput {
        self.audit_with_outcome(action, target, None, "ok", detail)
    }

    pub(crate) fn audit_with_outcome(
        &self,
        action: impl Into<String>,
        target: impl Into<String>,
        confirmation_digest: Option<String>,
        outcome: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditInput {
        AuditInput {
            timestamp_ms: self.now_ms,
            actor: self.peer.node_id.clone(),
            actor_role: self.peer.role,
            action: action.into(),
            target: target.into(),
            confirmation_digest,
            outcome: outcome.into(),
            detail: detail.into(),
        }
    }
}

/// Prepared deterministic mutation produced by the Execute stage of [`run_guarded_op`].
pub(crate) struct GuardedMutation<Resp> {
    pub(crate) command: ControllerCommand,
    pub(crate) reply: Resp,
    pub(crate) event: Option<CloudEvent>,
}

impl<Resp> GuardedMutation<Resp> {
    pub(crate) fn new(command: ControllerCommand, reply: Resp) -> Self {
        Self {
            command,
            reply,
            event: None,
        }
    }
}

/// Run the canonical 4-stage Guarded Admin Op pipeline:
/// `Validate -> Authorize -> Execute -> Audit/Event`.
pub(crate) fn run_guarded_op<Req, Resp>(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    mut req: Req,
    validate: impl FnOnce(&mut Req) -> Result<()>,
    execute: impl FnOnce(
        &AdminOpContext<'_>,
        Req,
    ) -> std::result::Result<GuardedMutation<Resp>, ProposeError>,
    after_commit: impl FnOnce(&AdminOpContext<'_>, &ApplyOutcome),
) -> ControllerHttpResponse
where
    Resp: Serialize,
{
    // 1. Validate
    if let Err(err) = validate(&mut req) {
        return error_response(err);
    }
    // 2. Authorize (active leader lease)
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let ctx = AdminOpContext::new(consensus, peer);
    // 3. Execute (build command + audit + optional event)
    let mutation = match execute(&ctx, req) {
        Ok(m) => m,
        Err(err) => return propose_error_response(err),
    };
    // 4. Audit / Event commit
    let committed = match consensus.propose(mutation.command) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(evt) = mutation.event {
        consensus.ephemeral().emit_event(evt.clone());
        let _ = consensus.propose(ControllerCommand::RecordOutboxEvent {
            created_at_ms: evt.time_ms,
            event: Box::new(evt),
        });
    }
    after_commit(
        &ctx,
        &ApplyOutcome::Ok {
            revision: consensus.store().raft_meta().revision,
            audit: None,
        },
    );
    ok_json(&mutation.reply)
}
