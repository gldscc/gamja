//! Draft RBAC simulation request parsing, synthetic identity enrichment, and evaluation.

use super::{SimulateRequest, ViewerRange};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    rbac::Policy,
};
use model::Result;
use std::sync::Arc;

impl Authority {
    pub async fn simulate_viewer_range(
        &self,
        cookie: &str,
        csrf: &str,
        req: SimulateRequest,
    ) -> Result<ViewerRange> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "get", "policy")
            .await?;
        let draft_policy = req
            .draft_settings
            .map(|settings| Policy::new(settings).map(Arc::new))
            .transpose()?;
        let scim = if let Some(user_id) = req.scim_user_id.as_deref().filter(|s| !s.is_empty()) {
            self.scim_enrichment_by_id(user_id).await?.map(|(_, e)| e)
        } else {
            None
        };
        let issuer = match req.provider {
            IdentityProvider::Oidc => self
                .config
                .providers
                .oidc
                .as_ref()
                .map(|o| o.issuer.clone())
                .unwrap_or_else(|| "https://idp.example.com".into()),
            IdentityProvider::Saml => self
                .config
                .providers
                .saml
                .as_ref()
                .map(|s| s.core.entity_id.clone())
                .unwrap_or_else(|| "https://saml.example.com/idp".into()),
            IdentityProvider::Scim => "scim://directory".into(),
            IdentityProvider::Local => "local".into(),
        };
        let mut identity = Identity {
            provider: req.provider,
            issuer,
            subject: if req.subject.trim().is_empty() {
                "preview-user".into()
            } else {
                req.subject.trim().to_owned()
            },
            email: req.email,
            display_name: scim.as_ref().and_then(|s| s.display_name.clone()),
            groups: req.groups,
            roles: req.roles,
            claims: Default::default(),
        };
        if let Some(s) = &scim {
            for g in &s.groups {
                if !identity.groups.contains(g) && identity.groups.len() < 64 {
                    identity.groups.push(g.clone());
                }
            }
            for r in &s.roles {
                if !identity.roles.contains(r) && identity.roles.len() < 64 {
                    identity.roles.push(r.clone());
                }
            }
            if !identity.groups.is_empty() {
                identity
                    .claims
                    .insert("scim_groups".into(), identity.groups.clone());
            }
        }
        identity.validate()?;
        let build_range = |policy: Option<&Arc<Policy>>| {
            let bound = policy.map(|p| p.bind(&identity));
            let is_admin = bound
                .as_ref()
                .is_some_and(|b| b.allows("admin", "access", "*"));
            let role_str = bound
                .as_ref()
                .map(|b| b.roles().collect::<Vec<_>>().join(", "));
            let access = crate::user::Access {
                is_admin,
                principal: identity.subject.clone(),
                upload_owner: identity.principal("web-upload"),
                role: role_str,
                policy: None,
                revision: policy.map(|p| p.revision().to_owned()),
                rbac: bound,
            };
            self.compute_viewer_range(&access, Some(&identity), scim.as_ref())
        };
        let range = match draft_policy.as_ref() {
            Some(policy) => build_range(Some(policy)),
            None => self.with_rbac(build_range),
        };
        Ok(range)
    }
}
