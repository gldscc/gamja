#![forbid(unsafe_code)]
//! Fail-closed production IAM authorizer for [`super::StackBranchService`].
//!
//! Evaluates every required `(action, resource_arn)` against the cluster's canonical
//! `_gamja.auth.{policies, resource_policies}` tables via [`auth::authz::Authorizer`],
//! binding the caller's authenticated principal, namespace/account, and assumed role(s).

use auth::authz::{
    Authorizer, AuthzRequest, AuthzStore, DEFAULT_DENIAL_EVENT_TTL_SECS,
    DEFAULT_EFFECTIVE_CACHE_BYTES, DenialEmitter, pure_eval::mint_principal,
};
use contracts::{
    authz::{
        Arn, AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, Decision, DenyReason, Principal,
        PrincipalKind, canonical_role_key,
    },
    branch_stack::{StackAuthContext, StackBranchAuthorizer},
    quarantine::QuarantineSet,
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// Production fail-closed IAM authorizer for `StackBranchService` over `_gamja.auth.*`.
pub struct IamStackAuthorizer {
    authorizer: Arc<Authorizer>,
}

impl IamStackAuthorizer {
    /// Construct a production authorizer backed directly by the agent's local platform tables
    /// (`_gamja.auth.policies` and `_gamja.auth.resource_policies`).
    ///
    /// Fails closed if the store cannot be initialized or if any required policy lookup errors.
    pub fn from_table_ports(
        table_port: Arc<dyn TablePort>,
        ensure_port: Arc<dyn PlatformTableEnsurePort>,
    ) -> model::Result<Self> {
        let tables = PlatformTableClient::new(table_port, ensure_port);
        let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
        let quarantine = Arc::new(QuarantineSet::default());
        let denials = Arc::new(DenialEmitter::new(
            Duration::from_secs(DEFAULT_DENIAL_EVENT_TTL_SECS),
            None,
        ));
        // Agent reads authoritative local platform tables directly; disable remote-gateway sync
        // staleness timeout (0) while enforcing full Stage-1/2/4 IAM evaluation.
        let authorizer = Arc::new(Authorizer::new(
            store,
            quarantine,
            denials,
            0,
            DEFAULT_EFFECTIVE_CACHE_BYTES,
        ));
        Ok(Self { authorizer })
    }

    /// Expose the underlying [`Authorizer`] (e.g. for cache invalidation or policy setup).
    #[cfg(test)]
    pub(crate) fn authorizer(&self) -> &Arc<Authorizer> {
        &self.authorizer
    }

    fn build_role_principal(ctx: &StackAuthContext, role: &str) -> Option<Principal> {
        let role_name = if role.starts_with("arn:") {
            let (ns, name) = canonical_role_key(role).ok()?;
            if ns != ctx.account {
                return None;
            }
            name
        } else {
            if role.is_empty() || role.contains('/') || role.chars().any(char::is_control) {
                return None;
            }
            role.to_owned()
        };
        let arn = Arn::iam_role(&ctx.account, &role_name).to_gamja_arn();
        mint_principal(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn,
            namespace: ctx.account.clone(),
            userid: ctx.principal.clone(),
            role_name: Some(role_name),
            role_session_name: Some(ctx.principal.clone()),
            source_identity: None,
            issuer: None,
            sub: Some(ctx.principal.clone()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::PeerMtls,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .ok()
    }
}

impl StackBranchAuthorizer for IamStackAuthorizer {
    fn authorize(&self, ctx: &StackAuthContext, action: &str, resource_arn: &str) -> bool {
        if ctx.validate().is_err() || ctx.region.is_empty() || ctx.roles.is_empty() {
            return false;
        }
        let req = AuthzRequest::new(action, resource_arn);
        let mut allowed = false;
        for role in &ctx.roles {
            let Some(principal) = Self::build_role_principal(ctx, role) else {
                return false;
            };
            match self.authorizer.authorize(&principal, &req) {
                Ok(Decision::Allow) => allowed = true,
                Ok(Decision::Deny(DenyReason::ImplicitDeny)) => {}
                Ok(Decision::Deny(_)) | Err(_) => return false,
            }
        }
        allowed
    }
}
