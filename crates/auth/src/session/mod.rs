//! Durable, signed console sessions and browser-bound one-use OIDC flows.
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    policy::Mapping,
    rbac::range::ViewerRange,
    records::{self, Kind},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Principal {
    LocalAdmin,
    External {
        identity: Identity,
        role_arn: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    principal: Principal,
    expires: u64,
    csrf: String,
}
#[derive(Serialize)]
pub struct ConsoleSession {
    pub is_admin: bool,
    pub permissions_revision: Option<String>,
    pub principal: String,
    pub provider: String,
    pub role: Option<String>,
    pub viewer_range: Option<ViewerRange>,
    pub cookie: String,
    pub csrf_token: String,
    pub expires_at: u64,
}
pub struct LoginStart {
    pub authorization_url: String,
    pub pending_cookie: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Flow {
    pub nonce: String,
    pub verifier: String,
    pub binding: String,
    pub expires: u64,
}
const SESSIONS: &str = "auth/v1/session/";
pub(crate) const FLOWS: &str = "auth/v1/flow/";
pub(crate) fn mapping_key(role: &str) -> String {
    format!(
        "auth/v1/mapping/{}",
        URL_SAFE_NO_PAD.encode(crate::digest(role.as_bytes()))
    )
}
impl Authority {
    pub(crate) async fn mapping(&self, role: &str) -> Result<Option<Mapping>> {
        if !crate::policy::valid_role(role) {
            return Err(Error::Unauthorized);
        }
        let value = self
            .json::<Mapping>(mapping_key(role))
            .await?
            .map(|(value, _)| value);
        if let Some(value) = &value {
            value
                .validate()
                .map_err(|_| Error::Corruption("invalid stored permission mapping".into()))?;
            if value.role_arn != role {
                return Err(Error::Corruption("permission mapping key mismatch".into()));
            }
        }
        Ok(value)
    }
    pub(crate) async fn save_mapping_inner(&self, mapping: Mapping, initial: bool) -> Result<()> {
        mapping.validate()?;
        if self
            .config
            .oidc
            .as_ref()
            .is_none_or(|oidc| oidc.issuer != mapping.issuer)
        {
            return Err(Error::InvalidArgument(
                "mapping issuer must match configured OIDC issuer",
            ));
        }
        let key = mapping_key(&mapping.role_arn);
        if let Some((_, raw)) = self.json::<Mapping>(key.clone()).await? {
            if initial {
                return Ok(());
            }
            return self
                .apply(vec![contracts::StateMutation {
                    key,
                    condition: contracts::StateCondition::Revision(model::ChunkId::from_bytes(
                        &raw,
                    )),
                    value: Some(records::encode(&mapping)?),
                }])
                .await;
        }
        self.create_counted(Kind::Mapping, key, &mapping, 64).await
    }
    pub async fn upsert_mapping(&self, cookie: &str, csrf: &str, mapping: Mapping) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", &mapping.role_arn)
            .await?;
        self.save_mapping_inner(mapping, false).await
    }
    pub async fn update_rbac(
        &self,
        cookie: &str,
        csrf: &str,
        settings: crate::rbac::Settings,
    ) -> Result<String> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", "policy")
            .await?;
        let policy = std::sync::Arc::new(crate::rbac::Policy::new(settings.clone())?);
        let revision = policy.revision().to_owned();
        let key = "auth/v1/rbac/policy".to_owned();
        let encoded = records::encode(&settings)?;
        let condition =
            if let Some((_, raw)) = self.json::<crate::rbac::Settings>(key.clone()).await? {
                contracts::StateCondition::Revision(model::ChunkId::from_bytes(&raw))
            } else {
                contracts::StateCondition::Missing
            };
        self.apply(vec![contracts::StateMutation {
            key,
            condition,
            value: Some(encoded),
        }])
        .await?;
        *self.rbac_runtime.write().unwrap() = Some(policy);
        Ok(revision)
    }
    pub(crate) async fn create_session(&self, principal: Principal) -> Result<ConsoleSession> {
        let (access, range) = self.principal_access_with_range(&principal).await?;
        let id = crate::random(32)?;
        let expires = crate::now()?
            .checked_add(self.config.session_ttl.as_secs())
            .ok_or(Error::Unauthorized)?;
        let csrf = crate::random(32)?;
        self.create_counted(
            Kind::Session,
            format!("{SESSIONS}{id}"),
            &Session {
                principal,
                expires,
                csrf: csrf.clone(),
            },
            self.config.max_sessions,
        )
        .await?;
        let payload = format!("v1.{id}.{expires}");
        let signature =
            URL_SAFE_NO_PAD.encode(self.signature("console-session", payload.as_bytes()));
        Ok(ConsoleSession {
            is_admin: access.is_admin,
            permissions_revision: access.revision.clone(),
            principal: access.principal,
            provider: range.provider.clone(),
            role: access.role,
            viewer_range: Some(range),
            cookie: format!("{payload}.{signature}"),
            csrf_token: csrf,
            expires_at: expires,
        })
    }
    async fn session(&self, cookie: &str) -> Result<(String, Session, contracts::StateValue)> {
        if cookie.len() > 256 {
            return Err(Error::Unauthorized);
        }
        let fields: Vec<_> = cookie.split('.').collect();
        if fields.len() != 4 || fields[0] != "v1" || fields[1].len() != 43 {
            return Err(Error::Unauthorized);
        }
        let expires = fields[2].parse::<u64>().map_err(|_| Error::Unauthorized)?;
        let tag = URL_SAFE_NO_PAD
            .decode(fields[3])
            .map_err(|_| Error::Unauthorized)?;
        let payload = &cookie[..cookie.len() - fields[3].len() - 1];
        if expires <= crate::now()?
            || !self.verify_signature("console-session", payload.as_bytes(), &tag)
        {
            return Err(Error::Unauthorized);
        }
        let key = format!("{SESSIONS}{}", fields[1]);
        let (session, raw) = self
            .json::<Session>(key.clone())
            .await?
            .ok_or(Error::Unauthorized)?;
        if session.expires != expires {
            return Err(Error::Unauthorized);
        }
        Ok((key, session, raw))
    }
    pub(crate) async fn require_admin(&self, cookie: &str, csrf: Option<&str>) -> Result<()> {
        if self.active_rbac().is_some() {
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
        let active_rbac = self.active_rbac();
        match principal {
            Principal::LocalAdmin => {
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
                    revision: active_rbac.as_ref().map(|p| p.revision().to_owned()),
                };
                let range = self.compute_viewer_range(&access, None, None);
                Ok((access, None, range))
            }
            Principal::External { identity, role_arn } => {
                identity.validate()?;
                let issuer_ok = match identity.provider {
                    IdentityProvider::Oidc => self
                        .config
                        .oidc
                        .as_ref()
                        .is_some_and(|o| o.issuer == identity.issuer),
                    IdentityProvider::Saml => self
                        .config
                        .saml
                        .as_ref()
                        .is_some_and(|s| s.entity_id == identity.issuer),
                    IdentityProvider::Scim | IdentityProvider::Local => false,
                };
                if !issuer_ok {
                    return Err(Error::Unauthorized);
                }
                let scim = self.scim_enrichment(identity).await?;
                if scim.as_ref().is_some_and(|s| !s.active) {
                    return Err(Error::Unauthorized);
                }
                let mut effective = identity.clone();
                if let Some(s) = &scim {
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
                if let Some(policy) = &active_rbac {
                    let bound = policy.bind(&effective);
                    let roles = bound.roles().collect::<Vec<_>>().join(", ");
                    let access = crate::user::Access {
                        is_admin: bound.allows("admin", "access", "*"),
                        principal: effective.subject.clone(),
                        upload_owner: effective.principal("web-upload"),
                        role: Some(roles),
                        policy: None,
                        revision: Some(policy.revision().to_owned()),
                        rbac: Some(bound),
                    };
                    let range = self.compute_viewer_range(&access, Some(&effective), scim.as_ref());
                    return Ok((access, Some(effective), range));
                }
                if role_arn == "oidc:registry" {
                    let port = self
                        .config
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
                        policy: Some(crate::policy::Policy::parse(
                            r#"{"Statement":[{"Effect":"Deny","Action":"s3:*","Resource":"*"}]}"#,
                        )?),
                        rbac: None,
                        revision: Some(port.policy_revision().into()),
                    };
                    let range = self.compute_viewer_range(&access, Some(&effective), scim.as_ref());
                    return Ok((access, Some(effective), range));
                }
                let mapping = self
                    .mapping(role_arn)
                    .await?
                    .filter(|m| m.matches(&effective))
                    .ok_or(Error::Unauthorized)?;
                let access = crate::user::Access {
                    is_admin: mapping.console_admin,
                    principal: effective.subject.clone(),
                    upload_owner: effective.principal("web-upload"),
                    role: Some(role_arn.clone()),
                    policy: Some(crate::policy::Policy::parse(&mapping.policy_json)?),
                    rbac: None,
                    revision: None,
                };
                let range = self.compute_viewer_range(&access, Some(&effective), scim.as_ref());
                Ok((access, Some(effective), range))
            }
        }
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
            return Err(Error::InvalidArgument("policy input exceeds bounds"));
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
        self.active_rbac()
            .as_ref()
            .is_none_or(|p| p.bind(identity).allows(resource, action, object))
    }
    pub async fn logout(&self, cookie: &str, csrf: &str) -> Result<()> {
        let _permit = self.enter()?;
        let (key, session, raw) = self.session(cookie).await?;
        if !self.verify_signature(
            "csrf",
            session.csrf.as_bytes(),
            &self.signature("csrf", csrf.as_bytes()),
        ) {
            return Err(Error::Unauthorized);
        }
        self.delete_counted(Kind::Session, &key, &raw).await
    }
    pub async fn oidc_start(&self) -> Result<LoginStart> {
        let _permit = self.enter()?;
        let config = self.config.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let metadata = self
            .oidc_client
            .metadata(config, self.config.allow_insecure_loopback)
            .await?;
        let state = crate::random(32)?;
        let nonce = crate::random(32)?;
        let verifier = crate::random(32)?;
        let browser = crate::random(32)?;
        let binding = URL_SAFE_NO_PAD.encode(self.signature("oidc-browser", browser.as_bytes()));
        self.create_counted(
            Kind::Flow,
            format!("{FLOWS}{state}"),
            &Flow {
                nonce: nonce.clone(),
                verifier: verifier.clone(),
                binding,
                expires: crate::now()? + 300,
            },
            self.config.max_flows,
        )
        .await?;
        let mut url =
            url::Url::parse(&metadata.authorization_endpoint).map_err(|_| Error::Unauthorized)?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &config.client_id)
            .append_pair("redirect_uri", self.redirect().as_str())
            .append_pair("scope", &config.scopes.join(" "))
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(crate::digest(verifier.as_bytes())),
            )
            .append_pair("code_challenge_method", "S256");
        Ok(LoginStart {
            authorization_url: url.into(),
            pending_cookie: browser,
        })
    }
    fn redirect(&self) -> url::Url {
        self.config
            .public_origin
            .join("auth/oidc/callback")
            .expect("validated origin")
    }
    pub async fn oidc_callback(
        &self,
        state: &str,
        code: &str,
        browser: &str,
    ) -> Result<ConsoleSession> {
        let _permit = self.enter()?;
        if state.len() != 43 || browser.len() != 43 || code.is_empty() || code.len() > 4096 {
            return Err(Error::Unauthorized);
        }
        let key = format!("{FLOWS}{state}");
        let (flow, raw) = self
            .json::<Flow>(key.clone())
            .await?
            .ok_or(Error::Unauthorized)?;
        let binding = URL_SAFE_NO_PAD
            .decode(&flow.binding)
            .map_err(|_| Error::Unauthorized)?;
        if flow.expires <= crate::now()?
            || !self.verify_signature("oidc-browser", browser.as_bytes(), &binding)
        {
            return Err(Error::Unauthorized);
        }
        self.delete_counted(Kind::Flow, &key, &raw).await?;
        let config = self.config.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let token = self
            .oidc_client
            .exchange(
                config,
                self.config.allow_insecure_loopback,
                self.redirect().as_str(),
                code,
                &flow.verifier,
            )
            .await?;
        let (identity, _) = self.verify_external(&token, Some(&flow.nonce)).await?;
        if self.active_rbac().is_some() {
            return self
                .create_session(Principal::External {
                    identity,
                    role_arn: "oidc:rbac".into(),
                })
                .await;
        }
        let page = self.list("auth/v1/mapping/", None, 64).await?;
        let mut selected: Option<Mapping> = None;
        for key in page.keys {
            let (mapping, _) = self
                .json::<Mapping>(key)
                .await?
                .ok_or(Error::Unauthorized)?;
            if mapping.matches(&identity)
                && selected
                    .as_ref()
                    .is_none_or(|old| mapping.console_admin && !old.console_admin)
            {
                selected = Some(mapping);
            }
        }
        if let Some(mapping) = selected {
            return self
                .create_session(Principal::External {
                    identity,
                    role_arn: mapping.role_arn,
                })
                .await;
        }
        if self
            .config
            .user_registry
            .as_ref()
            .is_some_and(|p| p.grants(&identity, None).any_access)
        {
            return self
                .create_session(Principal::External {
                    identity,
                    role_arn: "oidc:registry".into(),
                })
                .await;
        }
        Err(Error::Unauthorized)
    }
    /// Bounded maintenance; callers retain the returned cursor between passes.
    pub async fn prune_expired(
        &self,
        prefix: &str,
        after: Option<String>,
        limit: usize,
    ) -> Result<Option<String>> {
        let _permit = self.enter()?;
        let kind = match prefix {
            "session" => Kind::Session,
            "flow" => Kind::Flow,
            "credential" => Kind::Credential,
            "davcredential" => Kind::DavCredential,
            _ => {
                return Err(Error::InvalidArgument(
                    "invalid authority maintenance table",
                ));
            }
        };
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument("maintenance batch must be1..=128"));
        }
        let page = self
            .list(&format!("auth/v1/{prefix}/"), after, limit)
            .await?;
        let now = crate::now()?;
        for key in &page.keys {
            if let Some((record, raw)) = self.json::<serde_json::Value>(key.clone()).await?
                && record
                    .get("expires")
                    .and_then(|v| v.as_u64())
                    .is_some_and(|expires| expires <= now)
            {
                match self.delete_counted(kind, key, &raw).await {
                    Ok(()) | Err(Error::Conflict(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(page.next_cursor)
    }
}
