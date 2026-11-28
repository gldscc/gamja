//! Layers 3 & 4 of 4-Layer Guarded Admin Ops:
//! - Layer 3: 2-step confirmation (`POST /console/api/admin/ops/preview` returns an HMAC-SHA256
//!   60s `confirmation_token` bound to `(session_id, actor, canonical_command)` + impact summary;
//!   `POST /console/api/admin/ops` verifies token signature, expiry, and typed target confirmation).
//! - Layer 4: Immutable BLAKE3 hash-chained audit log via `gamja-controller:7443/v1/ctrl/admin/execute`
//!   (or explicit `allow_direct_admin` direct-agent execution with local hash-chained audit ring).

pub mod ops;
pub mod pipeline;
pub mod shield;

pub use ops::{
    AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, CONFIRMATION_TTL_SECS,
    ConsoleAdminOp,
};
pub use pipeline::{AdminHttpAuth, authorize_admin_http};

use contracts::controller::{AdminOpReply, AuditListReply, AuditListRequest};
use model::{Error, Result};
use pipeline::{ConfirmationSigner, DirectAuditRing, GuardedOpPipeline};
use std::sync::Mutex;
use transport::{AgentPool, ControllerClient};

/// 2-step confirmation signer/verifier and audited admin executor for `gamja-console`.
pub struct AdminGuard {
    signer: ConfirmationSigner,
    pool: AgentPool,
    controller: Option<ControllerClient>,
    allow_direct_admin: bool,
    direct_audit: Mutex<DirectAuditRing>,
}

impl AdminGuard {
    pub fn new(
        pool: AgentPool,
        controller: Option<ControllerClient>,
        allow_direct_admin: bool,
    ) -> Result<Self> {
        Ok(Self {
            signer: ConfirmationSigner::generate()?,
            pool,
            controller,
            allow_direct_admin,
            direct_audit: Mutex::new(DirectAuditRing::default()),
        })
    }

    fn pipeline(&self) -> GuardedOpPipeline<'_> {
        GuardedOpPipeline {
            signer: &self.signer,
            pool: &self.pool,
            controller: self.controller.as_ref(),
            allow_direct_admin: self.allow_direct_admin,
            direct_audit: &self.direct_audit,
        }
    }

    /// Step 1 (`POST /console/api/admin/ops/preview`): validate command, summarize impact, and
    /// mint a 60s HMAC-SHA256 `confirmation_token` bound to `(session_id, actor, canonical_command)`.
    pub fn preview(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpPreviewRequest,
    ) -> Result<AdminOpPreviewReply> {
        self.pipeline().run_preview(actor, session_id, req.op)
    }

    /// Step 2 (`POST /console/api/admin/ops`): verify HMAC token, expiry, and typed target
    /// confirmation, then execute via `gamja-controller` (or direct `AgentAdmin` when enabled).
    pub fn execute(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpExecuteRequest,
    ) -> Result<AdminOpReply> {
        self.pipeline().run_execute(actor, session_id, req)
    }

    pub fn list_audit(&self, after_seq: u64, limit: usize) -> Result<AuditListReply> {
        let req = AuditListRequest { after_seq, limit };
        req.validate()?;
        if let Some(controller) = &self.controller {
            return controller.list_audit(&req);
        }
        let guard = self
            .direct_audit
            .lock()
            .map_err(|_| Error::ResourceExhausted("direct audit log unavailable".into()))?;
        Ok(guard.list(after_seq, limit))
    }
}
