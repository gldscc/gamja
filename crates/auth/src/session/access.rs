use super::{ConsoleSession, Principal};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    rbac::range::ViewerRange,
};
use model::{Error, Result};
use std::sync::{Arc, OnceLock};

fn registry_deny_policy() -> Result<&'static Arc<crate::policy::Policy>> {
    static REGISTRY_DENY_POLICY: OnceLock<Arc<crate::policy::Policy>> = OnceLock::new();
    if let Some(policy) = REGISTRY_DENY_POLICY.get() {
        return Ok(policy);
    }
    let json = format!(
        r#"{{"Statement":[{{"Effect":"Deny","Action":"{}","Resource":"*"}}]}}"#,
        contracts::iam_actions::s3::ALL
    );
    let parsed = Arc::new(crate::policy::Policy::parse(&json)?);
    let _ = REGISTRY_DENY_POLICY.set(parsed);
    REGISTRY_DENY_POLICY
        .get()
        .ok_or_else(|| Error::backend_message("registry deny policy cache uninitialized"))
}

impl Authority {
    pub(crate) async fn require_admin(&self, cookie: &str, csrf: Option<&str>) -> Result<()> {
        if self.has_rbac() {
            if !self.session_access(cookie, csrf).await?.is_admin {
                return Err(Error::Unauthorized);
            }
            return Ok(());
        }
        let (_, session, _) = self.session(cookie).await?;
        if let Some(csrf) = csrf {
            let actual = self.signature("csrf", csrf.as_bytes());
            if !self.verify_signature("csrf", session.csrf.as_bytes(), &actual) {
                return Err(Error::Unauthorized);
            }
        }
        match session.principal {
            Principal::LocalAdmin => {
                if self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
                {
                    return Err(Error::Unauthorized);
                }
            }
            Principal::External { identity, role_arn } => {
                if self
                    .scim_enrichment(&identity)
                    .await?
                    .is_some_and(|s| !s.active)
                {
                    return Err(Error::Unauthorized);
                }
                if self.with_external_auth(|ext| {
                    ext.admin_claim.as_ref().is_some_and(|_| {
                        matches!(role_arn.as_str(), "oidc:admin_claim" | "saml:admin_claim")
                            && crate::external::matches_admin_claim(
                                &identity,
                                ext.admin_claim.as_ref(),
                            )
                    })
                }) {
                    return Ok(());
                }
                if self
                    .mapping(&role_arn)
                    .await?
                    .is_none_or(|mapping| !mapping.console_admin || !mapping.matches(&identity))
                {
                    return Err(Error::Unauthorized);
                }
            }
        }
        Ok(())
    }
    pub(crate) async fn principal_access(
        &self,
        principal: &Principal,
    ) -> Result<crate::user::Access> {
        self.principal_access_with_range(principal)
            .await
            .map(|(access, _)| access)
    }
    pub(crate) async fn principal_access_with_range(
        &self,
        principal: &Principal,
    ) -> Result<(crate::user::Access, ViewerRange)> {
        let (access, _, range) = self.principal_access_context(principal).await?;
        Ok((access, range))
    }
    pub(crate) async fn principal_access_context(
        &self,
        principal: &Principal,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        match principal {
            Principal::LocalAdmin => self.local_admin_access_context().await,
            Principal::External { identity, role_arn } => {
                self.external_access_context(identity, role_arn).await
            }
        }
    }

    async fn local_admin_access_context(
        &self,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        if self.admin_record().await?.is_none_or(|a| a.disabled) {
            return Err(Error::Unauthorized);
        }
        let access = crate::user::Access {
            is_admin: true,
            principal: "admin".into(),
            upload_owner: "local:admin".into(),
            role: None,
            policy: None,
            rbac: None,
            revision: self.with_rbac(|rbac| rbac.map(|p| p.revision().to_owned())),
        };
        let range = self.compute_viewer_range(&access, None, None);
        Ok((access, None, range))
    }

    async fn external_access_context(
        &self,
        identity: &Identity,
        role_arn: &str,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        identity.validate()?;
        if !self.external_issuer_matches(identity) {
            return Err(Error::Unauthorized);
        }
        let scim = self.scim_enrichment(identity).await?;
        if scim.as_ref().is_some_and(|s| !s.active) {
            return Err(Error::Unauthorized);
        }
        let effective = enrich_identity_with_scim(identity, scim.as_ref());
        let admin_claim_match = self.with_external_auth(|ext| {
            crate::external::matches_admin_claim(&effective, ext.admin_claim.as_ref())
        });
        if let Some((access, range)) =
            self.rbac_access_context(&effective, admin_claim_match, scim.as_ref())
        {
            return Ok((access, Some(effective), range));
        }
        if admin_claim_match && matches!(role_arn, "oidc:admin_claim" | "saml:admin_claim") {
            let access = crate::user::Access {
                is_admin: true,
                principal: effective.subject.clone(),
                upload_owner: effective.principal("web-upload"),
                role: Some("external:admin".into()),
                policy: None,
                rbac: None,
                revision: None,
            };
            let range = self.compute_viewer_range(&access, Some(&effective), scim.as_ref());
            return Ok((access, Some(effective), range));
        }
        if role_arn == "oidc:registry" {
            return self.registry_access_context(effective, scim.as_ref());
        }
        self.mapped_role_access_context(role_arn, effective, scim.as_ref())
            .await
    }

    fn external_issuer_matches(&self, identity: &Identity) -> bool {
        self.with_external_auth(|ext| match identity.provider {
            IdentityProvider::Oidc => ext
                .oidc
                .as_ref()
                .is_some_and(|o| o.issuer == identity.issuer),
            IdentityProvider::Saml => ext
                .saml
                .as_ref()
                .is_some_and(|s| s.core.entity_id == identity.issuer),
            IdentityProvider::Scim | IdentityProvider::Local => false,
        })
    }

    fn rbac_access_context(
        &self,
        effective: &Identity,
        admin_claim_match: bool,
        scim: Option<&crate::scim::ScimEnrichment>,
    ) -> Option<(crate::user::Access, ViewerRange)> {
        self.with_rbac(|rbac| {
            rbac.map(|policy| {
                let bound = policy.bind(effective);
                let roles = bound.roles().collect::<Vec<_>>().join(", ");
                let access = crate::user::Access {
                    is_admin: bound.allows("admin", "access", "*") || admin_claim_match,
                    principal: effective.subject.clone(),
                    upload_owner: effective.principal("web-upload"),
                    role: Some(roles),
                    policy: None,
                    revision: Some(policy.revision().to_owned()),
                    rbac: Some(bound),
                };
                let range = self.compute_viewer_range(&access, Some(effective), scim);
                (access, range)
            })
        })
    }

    fn registry_access_context(
        &self,
        effective: Identity,
        scim: Option<&crate::scim::ScimEnrichment>,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        let port = self
            .config
            .ports
            .user_registry
            .as_ref()
            .ok_or(Error::Unauthorized)?;
        let grants = port.grants(&effective, None);
        if !grants.any_access {
            return Err(Error::Unauthorized);
        }
        let access = crate::user::Access {
            is_admin: false,
            principal: effective.subject.clone(),
            upload_owner: effective.principal("web-upload"),
            role: Some("Registry".into()),
            policy: Some((**registry_deny_policy()?).clone()),
            rbac: None,
            revision: Some(port.policy_revision().into()),
        };
        let range = self.compute_viewer_range(&access, Some(&effective), scim);
        Ok((access, Some(effective), range))
    }

    async fn mapped_role_access_context(
        &self,
        role_arn: &str,
        effective: Identity,
        scim: Option<&crate::scim::ScimEnrichment>,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        let mapping = self
            .mapping(role_arn)
            .await?
            .filter(|m| m.matches(&effective))
            .ok_or(Error::Unauthorized)?;
        let access = crate::user::Access {
            is_admin: mapping.console_admin,
            principal: effective.subject.clone(),
            upload_owner: effective.principal("web-upload"),
            role: Some(role_arn.to_owned()),
            policy: Some((*self.compiled_policy(&mapping.policy_json)?).clone()),
            rbac: None,
            revision: None,
        };
        let range = self.compute_viewer_range(&access, Some(&effective), scim);
        Ok((access, Some(effective), range))
    }
    pub(crate) async fn session_access_with_context(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(crate::user::Access, Option<Identity>, ViewerRange)> {
        let (_, session, _) = self.session(cookie).await?;
        if let Some(csrf) = csrf
            && !self.verify_signature(
                "csrf",
                session.csrf.as_bytes(),
                &self.signature("csrf", csrf.as_bytes()),
            )
        {
            return Err(Error::Unauthorized);
        }
        self.principal_access_context(&session.principal).await
    }
    pub(crate) async fn session_identity(&self, cookie: &str) -> Result<Option<Identity>> {
        let (_, session, _) = self.session(cookie).await?;
        Ok(match session.principal {
            Principal::LocalAdmin => None,
            Principal::External { identity, .. } => Some(identity),
        })
    }
    pub(crate) async fn dav_session_principal(
        &self,
        cookie: &str,
        csrf: &str,
    ) -> Result<(Principal, u64)> {
        self.session_access(cookie, Some(csrf)).await?;
        let (_, session, _) = self.session(cookie).await?;
        Ok((session.principal, session.expires))
    }
    pub(crate) async fn session_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<crate::user::Access> {
        let (_, session, _) = self.session(cookie).await?;
        if let Some(csrf) = csrf
            && !self.verify_signature(
                "csrf",
                session.csrf.as_bytes(),
                &self.signature("csrf", csrf.as_bytes()),
            )
        {
            return Err(Error::Unauthorized);
        }
        self.principal_access(&session.principal).await
    }
    async fn describe_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let (_, session, _) = self.session(cookie).await?;
        let (access, range) = self.principal_access_with_range(&session.principal).await?;
        Ok(ConsoleSession {
            permissions_revision: access.revision.clone(),
            cookie: String::new(),
            csrf_token: session.csrf,
            expires_at: session.expires,
            is_admin: access.is_admin,
            principal: access.principal,
            provider: range.provider.clone(),
            role: access.role,
            viewer_range: Some(range),
        })
    }
    pub async fn viewer_range(&self, cookie: &str) -> Result<ViewerRange> {
        let _permit = self.enter()?;
        let (_, session, _) = self.session(cookie).await?;
        let (_, range) = self.principal_access_with_range(&session.principal).await?;
        Ok(range)
    }
    pub async fn user_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        self.describe_session(cookie).await
    }
    pub async fn console_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        self.require_admin(cookie, None).await?;
        self.describe_session(cookie).await
    }
    pub async fn authorize_session(
        &self,
        cookie: &str,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let _permit = self.enter()?;
        if action.len() > 128 || resource.len() > 8192 {
            return Err(Error::InvalidArgument("policy input exceeds bounds".into()));
        }
        Ok(self
            .session_access(cookie, None)
            .await?
            .allows(action, resource))
    }
    pub(crate) async fn admin_context(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(String, crate::user::Access)> {
        self.require_admin(cookie, csrf).await?;
        let (session_key, session, _) = self.session(cookie).await?;
        let access = self.principal_access(&session.principal).await?;
        Ok((session_key, access))
    }
    pub(crate) async fn require_resource(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        resource: &str,
        action: &str,
        object: &str,
    ) -> Result<()> {
        let access = self.session_access(cookie, csrf).await?;
        if !access.is_admin || !access.resource(resource, action, object) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub fn rbac_allows_identity(
        &self,
        identity: &Identity,
        resource: &str,
        action: &str,
        object: &str,
    ) -> bool {
        self.with_rbac(|rbac| {
            rbac.is_none_or(|p| p.bind(identity).allows(resource, action, object))
        })
    }
}

fn enrich_identity_with_scim(
    identity: &Identity,
    scim: Option<&crate::scim::ScimEnrichment>,
) -> Identity {
    let mut effective = identity.clone();
    if let Some(s) = scim {
        for g in &s.groups {
            if !effective.groups.contains(g) && effective.groups.len() < 64 {
                effective.groups.push(g.clone());
            }
        }
        for r in &s.roles {
            if !effective.roles.contains(r) && effective.roles.len() < 64 {
                effective.roles.push(r.clone());
            }
        }
        if effective.display_name.is_none() {
            effective.display_name = s.display_name.clone();
        }
        if effective.email.is_none() {
            effective.email = s.email.clone();
        }
        if !effective.groups.is_empty() {
            effective
                .claims
                .insert("scim_groups".into(), effective.groups.clone());
        }
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        test_support::{MemState, loopback_cfg, make_mapping},
        user::registry::{Grants, Registry as UserRegistry},
    };
    use contracts::{
        StateStore,
        registry::{Image, Manifest, Page, Registry},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StubRegistry {
        any_access: bool,
    }

    impl Registry for StubRegistry {
        fn repositories(&self, _: &str, _: Option<&str>, _: usize) -> Result<Page<String>> {
            Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            })
        }
        fn images(&self, _: &str, _: bool, _: Option<&str>, _: usize) -> Result<Page<Image>> {
            Ok(Page {
                items: Vec::new(),
                next_cursor: None,
            })
        }
        fn manifest(&self, _: &str, _: &str) -> Result<Manifest> {
            Err(Error::NotFound)
        }
        fn create_repository(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    impl UserRegistry for StubRegistry {
        fn endpoint(&self) -> &str {
            "https://registry.example.test"
        }
        fn policy_revision(&self) -> &str {
            "rev-1"
        }
        fn grants(&self, _: &Identity, _: Option<&str>) -> Grants {
            Grants {
                any_access: self.any_access,
                ..Default::default()
            }
        }
    }

    #[tokio::test]
    async fn compiled_policy_hits_cache_and_rejects_invalid_without_poisoning() {
        let store = Arc::new(MemState::default());
        let auth = Authority::new(store, loopback_cfg()).await.unwrap();
        let policy_json = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket-a/*"}]}"#;
        let parse_count = AtomicUsize::new(0);

        let first = auth
            .compiled_policy_with(policy_json, |raw| {
                parse_count.fetch_add(1, Ordering::Relaxed);
                crate::policy::Policy::parse(raw)
            })
            .unwrap();
        for _ in 0..49 {
            let hit = auth
                .compiled_policy_with(policy_json, |raw| {
                    parse_count.fetch_add(1, Ordering::Relaxed);
                    crate::policy::Policy::parse(raw)
                })
                .unwrap();
            assert!(Arc::ptr_eq(&first, &hit));
            assert!(first.shares_compiled(&hit));
        }
        assert_eq!(parse_count.load(Ordering::Relaxed), 1);
        assert_eq!(auth.policy_cache.len(), 1);

        let direct_hit = auth.compiled_policy(policy_json).unwrap();
        assert!(Arc::ptr_eq(&first, &direct_hit));

        let invalid = "{not-valid-policy-json";
        assert!(auth.compiled_policy(invalid).is_err());
        assert!(auth.compiled_policy(invalid).is_err());
        assert_eq!(auth.policy_cache.len(), 1);

        // Distinct policies beyond capacity (256) remain bounded without poisoning existing hits.
        assert_eq!(auth.policy_cache.capacity(), 256);
        for i in 0..300 {
            let distinct = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b-{i}/*"}}]}}"#
            );
            let compiled = auth.compiled_policy(&distinct).unwrap();
            assert!(compiled.allows("s3:GetObject", &format!("arn:aws:s3:::b-{i}/k")));
            assert!(!compiled.allows("s3:GetObject", &format!("arn:aws:s3:::b-{}/k", i + 1)));
        }
        assert!(auth.policy_cache.len() <= 256);
    }

    #[tokio::test]
    async fn registry_access_context_reuses_constant_deny_policy_with_exact_parity() {
        let store = Arc::new(MemState::default());
        let mut cfg = loopback_cfg();
        cfg.ports.user_registry = Some(Arc::new(StubRegistry { any_access: true }));
        let auth = Authority::new(store, cfg).await.unwrap();

        let id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example".into(),
            subject: "alice".into(),
            ..Default::default()
        };
        let (first_access, _, _) = auth.registry_access_context(id.clone(), None).unwrap();
        let (second_access, _, _) = auth.registry_access_context(id, None).unwrap();

        let first_policy = first_access.policy.as_ref().unwrap();
        let second_policy = second_access.policy.as_ref().unwrap();
        assert!(first_policy.shares_compiled(second_policy));
        assert!(!first_access.is_admin);
        assert_eq!(first_access.role.as_deref(), Some("Registry"));
        assert_eq!(first_access.revision.as_deref(), Some("rev-1"));

        let expected = crate::policy::Policy::parse(&format!(
            r#"{{"Statement":[{{"Effect":"Deny","Action":"{}","Resource":"*"}}]}}"#,
            contracts::iam_actions::s3::ALL
        ))
        .unwrap();
        for (action, resource) in [
            ("s3:GetObject", "arn:aws:s3:::bucket/key"),
            ("s3:PutObject", "arn:aws:s3:::bucket/key"),
            ("s3:ListBucket", "arn:aws:s3:::bucket"),
            ("dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:0:table/t"),
        ] {
            assert_eq!(
                first_access.allows(action, resource),
                expected.allows(action, resource)
            );
            assert!(!first_access.allows(action, resource));
        }
    }

    #[tokio::test]
    async fn mapped_role_access_context_reuses_cached_policy_with_exact_parity() {
        let store = Arc::new(MemState::default());
        let role_arn = "arn:aws:iam::123456789012:role/reader";
        let policy_json = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/secret/*"}]}"#;
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.example", "console"));
        cfg.providers.initial_mappings = vec![make_mapping(role_arn, policy_json)];
        let auth = Authority::new(store.clone(), cfg).await.unwrap();

        let id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example".into(),
            subject: "bob".into(),
            ..Default::default()
        };
        let (first_access, _, _) = auth
            .mapped_role_access_context(role_arn, id.clone(), None)
            .await
            .unwrap();
        let (second_access, _, _) = auth
            .mapped_role_access_context(role_arn, id.clone(), None)
            .await
            .unwrap();

        let first_policy = first_access.policy.as_ref().unwrap();
        let second_policy = second_access.policy.as_ref().unwrap();
        assert!(first_policy.shares_compiled(second_policy));
        assert_eq!(auth.policy_cache.len(), 1);

        let expected = crate::policy::Policy::parse(policy_json).unwrap();
        for (action, resource) in [
            ("s3:GetObject", "arn:aws:s3:::shared/public.txt"),
            ("s3:GetObject", "arn:aws:s3:::shared/secret/key.txt"),
            ("s3:PutObject", "arn:aws:s3:::shared/public.txt"),
            ("s3:GetObject", "arn:aws:s3:::other/public.txt"),
        ] {
            assert_eq!(
                first_access.allows(action, resource),
                expected.allows(action, resource)
            );
        }

        // Corrupted stored mapping JSON must fail closed without poisoning the cache.
        let bad_role = "arn:aws:iam::123456789012:role/broken";
        let mut bad = make_mapping(bad_role, "{bad");
        let raw_bad = serde_json::to_vec(&bad).unwrap();
        bad.policy_json.clear();
        store
            .save(&super::super::mapping_key(bad_role), &raw_bad)
            .unwrap();
        assert!(
            auth.mapped_role_access_context(bad_role, id, None)
                .await
                .is_err()
        );
        assert_eq!(auth.policy_cache.len(), 1);
    }
}
