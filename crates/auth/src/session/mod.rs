//! Durable, signed console sessions and browser-bound one-use OIDC flows.
mod access;

use crate::{
    Authority,
    identity::Identity,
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
        identity: Box<Identity>,
        role_arn: String,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Session {
    pub(super) principal: Principal,
    pub(super) expires: u64,
    pub(super) csrf: String,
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
        if !self.with_external_auth(|ext| ext.has_configured_oidc_issuer(&mapping.issuer)) {
            return Err(Error::InvalidArgument(
                "mapping issuer must match configured OIDC issuer".into(),
            ));
        }
        let role_arn = mapping.role_arn.clone();
        let key = mapping_key(&role_arn);
        if let Some((_, raw)) = self.json::<Mapping>(key.clone()).await? {
            if initial {
                return Ok(());
            }
            self.apply(vec![contracts::StateMutation {
                key,
                condition: contracts::StateCondition::Revision(model::ChunkId::from_bytes(&raw)),
                value: Some(records::encode(&mapping)?),
            }])
            .await?;
            self.bump_revocation_epoch_for_role(&role_arn).await?;
            return Ok(());
        }
        self.create_counted(Kind::Mapping, key, &mapping, 64)
            .await?;
        if initial {
            self.sts_cache.invalidate_role(&role_arn);
        } else {
            self.bump_revocation_epoch_for_role(&role_arn).await?;
        }
        Ok(())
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
        self.rbac_runtime.store(Some(policy));
        self.bump_revocation_epoch_async().await?;
        Ok(revision)
    }
    pub(crate) async fn create_session(&self, principal: Principal) -> Result<ConsoleSession> {
        let (access, range) = self.principal_access_with_range(&principal).await?;
        let id = crate::random(32)?;
        let expires = crate::now()?
            .checked_add(self.config.limits.session_ttl.as_secs())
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
            self.config.limits.max_sessions,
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
    pub(super) async fn session(
        &self,
        cookie: &str,
    ) -> Result<(String, Session, contracts::StateValue)> {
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
        self.delete_counted(Kind::Session, &key, &raw).await?;
        self.bump_revocation_epoch_async().await?;
        Ok(())
    }
    pub async fn oidc_start(&self) -> Result<LoginStart> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let metadata = self
            .oidc_client
            .metadata(config, self.config.network.allow_insecure_loopback)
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
            self.config.limits.max_flows,
        )
        .await?;
        let mut url =
            url::Url::parse(&metadata.authorization_endpoint).map_err(|_| Error::Unauthorized)?;
        let redirect = self.redirect()?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &config.client_id)
            .append_pair("redirect_uri", redirect.as_str())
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
    fn redirect(&self) -> Result<url::Url> {
        self.config
            .network
            .public_origin
            .join("auth/oidc/callback")
            .map_err(|_| Error::Unauthorized)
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
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        let redirect = self.redirect()?;
        let token = self
            .oidc_client
            .exchange(
                config,
                self.config.network.allow_insecure_loopback,
                redirect.as_str(),
                code,
                &flow.verifier,
            )
            .await?;
        let (identity, _) = self.verify_external(&token, Some(&flow.nonce)).await?;
        if self.has_rbac() {
            return self
                .create_session(Principal::External {
                    identity: Box::new(identity),
                    role_arn: "oidc:rbac".into(),
                })
                .await;
        }
        if crate::external::matches_admin_claim(&identity, ext.admin_claim.as_ref()) {
            return self
                .create_session(Principal::External {
                    identity: Box::new(identity),
                    role_arn: "oidc:admin_claim".into(),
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
                    identity: Box::new(identity),
                    role_arn: mapping.role_arn,
                })
                .await;
        }
        if self
            .config
            .ports
            .user_registry
            .as_ref()
            .is_some_and(|p| p.grants(&identity, None).any_access)
        {
            return self
                .create_session(Principal::External {
                    identity: Box::new(identity),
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
                    "invalid authority maintenance table".into(),
                ));
            }
        };
        if limit == 0 || limit > 128 {
            return Err(Error::InvalidArgument(
                "maintenance batch must be1..=128".into(),
            ));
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
