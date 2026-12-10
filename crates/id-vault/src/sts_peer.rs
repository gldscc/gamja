//! id-vault side of the internal cluster-mTLS STS peer RPCs (`transport::id_vault_rpc`).
//!
//! Minting and revocation delegate to the same `auth::Authority` STS code path as the public
//! AWS STS engine, so service sessions keep one `_gamja.auth.sessions` record layout.

use crate::{audit::AuditInput, sts::StsService};
use contracts::iam_actions::sts as sts_act;
use model::Result;
use pki::PeerPrincipal;
use transport::id_vault_rpc::{
    AssumeRoleAsServiceRequest, IdVaultRpcHandler, PATH_STS_REVOKE_CREDENTIAL,
    RevokeStsCredentialRequest, ServiceStsCredentials, service_principal,
};

impl IdVaultRpcHandler for StsService {
    async fn assume_role_as_service(
        &self,
        caller: &PeerPrincipal,
        service_principal: &'static str,
        request: AssumeRoleAsServiceRequest,
    ) -> Result<ServiceStsCredentials> {
        // The audit record is the durable intent and commits BEFORE the session exists: a failed
        // audit append mints nothing and charges no quota, and the mint is the last fallible step,
        // so no failure can leave a live, quota-charged session the caller never received.
        let tenant = self
            .iam
            .get_role_by_arn(&request.role_arn)?
            .map_or_else(|| "root".to_owned(), |role| role.namespace);
        self.audit.record(AuditInput {
            tenant: &tenant,
            actor: &peer_actor(caller),
            action: sts_act::ASSUME_ROLE,
            target: &request.role_arn,
            outcome: ISSUE_INTENT,
        })?;
        let assumed = self
            .iam
            .authority
            .assume_role_as_service(service_principal, (&request).into())
            .await?;
        Ok(assumed.into())
    }

    async fn revoke_sts_credential(
        &self,
        caller: &PeerPrincipal,
        request: RevokeStsCredentialRequest,
    ) -> Result<()> {
        let principal = service_principal(caller.role).ok_or(model::Error::Unauthorized)?;
        self.iam
            .authority
            .revoke_service_sts_credential(principal, &request.access_key_id)
            .await?;
        self.audit.record(AuditInput {
            tenant: "root",
            actor: &peer_actor(caller),
            action: PATH_STS_REVOKE_CREDENTIAL,
            target: &request.access_key_id,
            outcome: "ok",
        })?;
        Ok(())
    }
}

/// Audit outcome of a service-session mint: recorded before the credential becomes live.
const ISSUE_INTENT: &str = "intent";

fn peer_actor(caller: &PeerPrincipal) -> String {
    format!("arn:gamja:peer:::{}/{}", caller.role, caller.node_id)
}
