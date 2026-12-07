use super::{ConsoleSession, Principal};
use crate::{
    Authority,
    authz::RoleRecord,
    identity::{Identity, IdentityProvider},
    sts::trust::{TrustEvalParams, evaluate_role_trust},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};

impl Authority {
    pub(crate) async fn resolve_role_for_external_identity(
        &self,
        identity: &Identity,
        action: &str,
    ) -> Result<Option<RoleRecord>> {
        identity.validate()?;
        if self
            .scim_enrichment(identity)
            .await?
            .is_some_and(|s| !s.active)
        {
            return Err(Error::Unauthorized);
        }
        let now_secs = crate::now()?;
        let store = self.authz_store.clone();
        let authorizer = self.authorizer.clone();
        let max_ns = self.config.authz.quotas.max_namespaces as usize;
        let max_roles = self.config.authz.quotas.max_roles_per_namespace as usize;
        let id = identity.clone();
        let action_owned = action.to_owned();
        let empty_tags = BTreeMap::new();

        tokio::task::spawn_blocking(move || {
            let mut ns_cursor = None;
            let mut ns_seen = 0usize;
            let mut selected: Option<RoleRecord> = None;
            loop {
                let ns_page = store.list_namespaces(ns_cursor.as_deref(), 128)?;
                for ns in &ns_page.items {
                    if ns_seen >= max_ns {
                        break;
                    }
                    ns_seen += 1;
                    let mut role_cursor = None;
                    let mut roles_seen = 0usize;
                    loop {
                        let role_page =
                            store.list_roles(&ns.namespace, role_cursor.as_deref(), 128)?;
                        for role in role_page.items {
                            if roles_seen >= max_roles {
                                break;
                            }
                            roles_seen += 1;
                            if !role.enabled {
                                continue;
                            }
                            let trust_principal = crate::authz::build_session_principal(
                                &id,
                                &role.arn(),
                                &role.namespace,
                                &role.name,
                            )?;
                            if evaluate_role_trust(
                                &authorizer,
                                &role,
                                &trust_principal,
                                &TrustEvalParams {
                                    action: &action_owned,
                                    role_arn: &role.arn(),
                                    now_secs,
                                    request_tags: &empty_tags,
                                    external_id: None,
                                    email_verified: None,
                                    require_tag_session: false,
                                },
                            )
                            .is_ok()
                                && selected.as_ref().is_none_or(|old| {
                                    role.allow_console_admin && !old.allow_console_admin
                                })
                            {
                                selected = Some(role);
                            }
                        }
                        if role_page.next_cursor.is_none() || roles_seen >= max_roles {
                            break;
                        }
                        role_cursor = role_page.next_cursor;
                    }
                }
                if ns_page.next_cursor.is_none() || ns_seen >= max_ns {
                    break;
                }
                ns_cursor = ns_page.next_cursor;
            }
            Ok(selected)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("role lookup worker failed".into()))?
    }

    pub(crate) async fn principal_access(
        &self,
        principal: &Principal,
    ) -> Result<crate::user::Access> {
        self.principal_access_with_identity(principal)
            .await
            .map(|(access, _)| access)
    }

    pub(crate) async fn principal_access_with_identity(
        &self,
        principal: &Principal,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        match principal {
            Principal::LocalAdmin => self.local_admin_access_context().await,
            Principal::External { identity, role_arn } => {
                self.external_access_context(identity, role_arn).await
            }
        }
    }

    async fn local_admin_access_context(&self) -> Result<(crate::user::Access, Option<Identity>)> {
        if self.admin_record().await?.is_none_or(|a| a.disabled) {
            return Err(Error::Unauthorized);
        }
        let revision = Some(self.authz_store.epoch()?.to_string());
        let access = crate::user::Access {
            is_admin: true,
            principal: "admin".into(),
            upload_owner: "local:admin".into(),
            role: Some("arn:gamja:iam::root:role/Administrator".into()),
            authz_principal: None,
            authorizer: Arc::clone(&self.authorizer),
            registry_only: false,
            revision,
        };
        Ok((access, None))
    }

    async fn external_access_context(
        &self,
        identity: &Identity,
        role_arn: &str,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        identity.validate()?;
        if !self.external_issuer_matches(identity) {
            return Err(Error::Unauthorized);
        }
        let scim = self.scim_enrichment(identity).await?;
        if scim.as_ref().is_some_and(|s| !s.active) {
            return Err(Error::Unauthorized);
        }
        let effective = enrich_identity_with_scim(identity, scim.as_ref());
        if role_arn == "oidc:registry" {
            return self.registry_access_context(effective);
        }
        self.role_access_context(role_arn, effective).await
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

    fn registry_access_context(
        &self,
        effective: Identity,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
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
            authz_principal: None,
            authorizer: Arc::clone(&self.authorizer),
            registry_only: true,
            revision: Some(port.policy_revision().into()),
        };
        Ok((access, Some(effective)))
    }

    async fn role_access_context(
        &self,
        role_arn: &str,
        effective: Identity,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
        let role = self
            .authz_store
            .resolve_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;
        let authz_principal = crate::authz::build_session_principal(
            &effective,
            &role.arn(),
            &role.namespace,
            &role.name,
        )?;
        let revision = Some(self.authz_store.epoch()?.to_string());
        let access = crate::user::Access {
            is_admin: role.allow_console_admin,
            principal: effective.subject.clone(),
            upload_owner: effective.principal("web-upload"),
            role: Some(role.arn()),
            authz_principal: Some(authz_principal),
            authorizer: Arc::clone(&self.authorizer),
            registry_only: false,
            revision,
        };
        Ok((access, Some(effective)))
    }

    pub(crate) async fn session_access_with_context(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(crate::user::Access, Option<Identity>)> {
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
        self.principal_access_with_identity(&session.principal)
            .await
    }

    pub(crate) async fn session_identity(&self, cookie: &str) -> Result<Option<Identity>> {
        let (_, session, _) = self.session(cookie).await?;
        Ok(match session.principal {
            Principal::LocalAdmin => None,
            Principal::External { identity, .. } => Some(*identity),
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
        let (access, identity_opt) = self
            .principal_access_with_identity(&session.principal)
            .await?;
        let provider = identity_opt
            .as_ref()
            .map_or_else(|| "local".to_owned(), |id| id.provider.as_str().to_owned());
        Ok(ConsoleSession {
            permissions_revision: access.revision.clone(),
            cookie: String::new(),
            csrf_token: session.csrf,
            expires_at: session.expires,
            is_admin: access.is_admin,
            principal: access.principal,
            provider,
            role: access.role,
            viewer_range: None,
        })
    }

    pub async fn user_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        self.describe_session(cookie).await
    }

    /// Verify a cookie-authenticated session + CSRF token and confirm writes are currently allowed.
    pub async fn verify_session_write(&self, cookie: &str, csrf: &str) -> Result<()> {
        let _permit = self.enter()?;
        let access = self.session_access(cookie, Some(csrf)).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))
    }

    pub async fn console_session(&self, cookie: &str) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, None, "cluster:Snapshot", "*")
            .await?;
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

    pub(crate) async fn authorize_privileged_action(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<(String, crate::user::Access)> {
        let (session_key, session, _) = self.session(cookie).await?;
        if let Some(csrf) = csrf
            && !self.verify_signature(
                "csrf",
                session.csrf.as_bytes(),
                &self.signature("csrf", csrf.as_bytes()),
            )
        {
            return Err(Error::Unauthorized);
        }
        let access = self.principal_access(&session.principal).await?;
        if !access.is_admin || !access.allows(action, resource) {
            return Err(Error::Unauthorized);
        }
        Ok((session_key, access))
    }
}

fn enrich_identity_with_scim(
    identity: &Identity,
    scim: Option<&crate::scim::ScimEnrichment>,
) -> Identity {
    let mut effective = identity.clone();
    if let Some(s) = scim {
        if effective.display_name.is_none() {
            effective.display_name = s.display_name.clone();
        }
        if effective.email.is_none() {
            effective.email = s.email.clone();
        }
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authz::{ActorAuthority, UpsertRoleInput},
        test_support::{loopback_cfg, mem_tables},
        user::registry::{Grants, Registry as UserRegistry},
    };
    use contracts::registry::{Image, Manifest, Page, Registry};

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
    async fn registry_access_context_denies_storage_actions() {
        let store = mem_tables();
        let mut cfg = loopback_cfg();
        cfg.ports.user_registry = Some(Arc::new(StubRegistry { any_access: true }));
        let auth = Authority::new(store, cfg).await.unwrap();

        let id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example".into(),
            subject: "alice".into(),
            ..Default::default()
        };
        let (access, _) = auth.registry_access_context(id).unwrap();
        assert!(!access.is_admin);
        assert_eq!(access.role.as_deref(), Some("Registry"));
        assert_eq!(access.revision.as_deref(), Some("rev-1"));

        for (action, resource) in [
            ("s3:GetObject", "arn:aws:s3:::bucket/key"),
            ("s3:PutObject", "arn:aws:s3:::bucket/key"),
            ("s3:ListBucket", "arn:aws:s3:::bucket"),
            ("dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:0:table/t"),
        ] {
            assert!(!access.allows(action, resource));
        }
    }

    #[tokio::test]
    async fn role_access_context_enforces_authz_role_policies() {
        let store = mem_tables();
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.example", "console"));
        let auth = Authority::new(store, cfg).await.unwrap();
        let actor = ActorAuthority::root();
        auth.authz_store()
            .upsert_namespace(
                &actor,
                crate::authz::UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "reader".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/secret/*"}]}"#.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();

        let id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example".into(),
            subject: "bob".into(),
            ..Default::default()
        };
        let (access, _) = auth
            .role_access_context("arn:gamja:iam::root:role/reader", id.clone())
            .await
            .unwrap();
        assert!(!access.is_admin);
        assert!(access.allows("s3:GetObject", "arn:aws:s3:::shared/public.txt"));
        assert!(!access.allows("s3:GetObject", "arn:aws:s3:::shared/secret/key.txt"));
        assert!(!access.allows("s3:PutObject", "arn:aws:s3:::shared/public.txt"));
        assert!(!access.allows("s3:GetObject", "arn:aws:s3:::other/public.txt"));
        assert!(
            auth.role_access_context("arn:gamja:iam::root:role/missing", id)
                .await
                .is_err()
        );
    }
}
