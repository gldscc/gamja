#![forbid(unsafe_code)]
//! Shared Raft quorum-guard and audit-record context for
//! synchronous control-plane services (`svc::autorag`, `svc::branch`, `svc::projection`, `svc::shield`).

use crate::{
    audit::AuditInput,
    consensus::ProposeError,
    planes::DurableControlPlane,
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::controller::PeerRole;
use model::Result;
use std::sync::Arc;

/// Shared Raft consensus and audit actor context for control-plane catalog services,
/// scoped strictly to [`DurableControlPlane`] with zero coupling to ephemeral runtime state.
pub(crate) struct ControllerServiceCtx<'a> {
    durable: &'a dyn DurableControlPlane,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerServiceCtx<'a> {
    pub(crate) fn new(
        durable: &'a dyn DurableControlPlane,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            durable,
            actor: actor.into(),
            actor_role,
        }
    }

    pub(crate) fn actor(&self) -> &str {
        &self.actor
    }

    pub(crate) fn store(&self) -> &Arc<ControllerStore> {
        self.durable.store()
    }

    pub(crate) fn require_leader(&self) -> Result<()> {
        self.durable.require_leader()?;
        Ok(())
    }

    pub(crate) fn require_readable_quorum(&self) -> Result<()> {
        self.durable.require_readable_quorum()?;
        Ok(())
    }

    pub(crate) fn propose(&self, command: ControllerCommand) -> Result<ApplyOutcome> {
        Ok(self.durable.propose(command)?)
    }

    pub(crate) fn audit(
        &self,
        now_ms: u64,
        action: &str,
        target: &str,
        detail: String,
    ) -> AuditInput {
        build_ok_audit(&self.actor, self.actor_role, now_ms, action, target, detail)
    }

    /// Record an immutable BLAKE3 audit entry after an external storage-agent mutation has run,
    /// reclassifying any leadership/quorum failure via [`ProposeError::after_external_effect`].
    pub(crate) fn record_audit_after_effect(
        &self,
        now_ms: u64,
        action: &str,
        target: &str,
        detail: String,
    ) -> Result<()> {
        let audit = self.audit(now_ms, action, target, detail);
        let outcome = self
            .durable
            .propose(ControllerCommand::AdminAuditAndState {
                audit: Box::new(audit),
                agent_state_update: None,
                group_update: None,
            })
            .map_err(ProposeError::after_external_effect)?;
        outcome.into_result()?;
        Ok(())
    }
}

pub(crate) fn build_ok_audit(
    actor: &str,
    actor_role: PeerRole,
    now_ms: u64,
    action: &str,
    target: &str,
    detail: String,
) -> AuditInput {
    AuditInput {
        timestamp_ms: now_ms,
        actor: actor.to_owned(),
        actor_role,
        action: action.to_owned(),
        target: target.to_owned(),
        confirmation_digest: None,
        outcome: "ok".to_owned(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ok_audit_populates_canonical_fields() {
        let entry = build_ok_audit(
            "ops:alice",
            PeerRole::CliAdmin,
            1_700_000_000_000,
            "branch_create",
            "dev",
            "scope=table:users".into(),
        );
        assert_eq!(entry.timestamp_ms, 1_700_000_000_000);
        assert_eq!(entry.actor, "ops:alice");
        assert_eq!(entry.actor_role, PeerRole::CliAdmin);
        assert_eq!(entry.action, "branch_create");
        assert_eq!(entry.target, "dev");
        assert_eq!(entry.outcome, "ok");
        assert!(entry.confirmation_digest.is_none());
        assert_eq!(entry.detail, "scope=table:users");
    }
}
