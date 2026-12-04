#![forbid(unsafe_code)]
//! Live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) Console admin service.
//!
//! Delegates external-auth persistence through [`AuthConfigBackend`]
//! (`ControllerAuthConfigBackend` for Controller Raft persistence vs fail-closed
//! `UnavailableAuthConfigBackend` when no controller is configured), while handling
//! safe OIDC discovery probing, bounded SAML metadata parsing, SCIM token rotation,
//! and live `Authority` reload.

use crate::shared::{controller_unavailable, proxy_transport::ProxyTransport};
use auth::{
    Authority, ExternalAuthState, OidcConfig, ScimConfig, WorkloadOidcConfig,
    parse_saml_idp_metadata_xml,
};
use contracts::{
    events::mask_secret,
    ops::{
        ExternalAuthConfig, ExternalAuthUpsertReq, OidcDiscoveryTestReq, OidcDiscoveryTestResp,
        OidcExternalAuthConfig, OidcPreset, SamlExternalAuthConfig, ScimExternalAuthConfig,
        ScimRotateTokenResp,
    },
};
use model::{Error, Result, cache::ShardedCache};
use std::{future::Future, pin::Pin, sync::Arc};
use transport::ControllerClient;
use zeroize::Zeroizing;

pub type AuthConfigFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting Controller Raft persistence vs fail-closed unavailable backend.
pub trait AuthConfigBackend: Send + Sync {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig>;
    fn upsert_config(
        &self,
        req: ExternalAuthUpsertReq,
        effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig>;
    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp>;
}

/// Controller-backed External Auth persistence strategy.
pub struct ControllerAuthConfigBackend {
    controller: ControllerClient,
}

impl ControllerAuthConfigBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl AuthConfigBackend for ControllerAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth config worker failed", move || {
                ctrl.get_external_auth()
            })
            .await
        })
    }

    fn upsert_config(
        &self,
        req: ExternalAuthUpsertReq,
        _effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth upsert worker failed", move || {
                ctrl.upsert_external_auth(&req)
            })
            .await
        })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("scim rotate worker failed", move || {
                ctrl.rotate_scim_token()
            })
            .await
        })
    }
}

/// Fail-closed External Auth backend used when no cluster controller is configured.
#[derive(Default)]
pub struct UnavailableAuthConfigBackend;

impl AuthConfigBackend for UnavailableAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn upsert_config(
        &self,
        _req: ExternalAuthUpsertReq,
        _effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        Box::pin(async { Err(controller_unavailable()) })
    }
}

/// Test-only in-memory External Auth persistence strategy.
#[cfg(test)]
pub struct InMemoryAuthConfigBackend {
    state: parking_lot::Mutex<ExternalAuthConfig>,
}

#[cfg(test)]
impl InMemoryAuthConfigBackend {
    pub fn new(initial: ExternalAuthConfig) -> Self {
        Self {
            state: parking_lot::Mutex::new(initial),
        }
    }
}

#[cfg(test)]
impl AuthConfigBackend for InMemoryAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let cfg = self.state.lock().clone();
        Box::pin(async move { Ok(cfg) })
    }

    fn upsert_config(
        &self,
        req: ExternalAuthUpsertReq,
        effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let mut guard = self.state.lock();
        let masked_secret = effective_secret.as_deref().map(|s| mask_secret(s));
        let cfg = ExternalAuthConfig {
            oidc: OidcExternalAuthConfig {
                enabled: req.oidc.enabled,
                preset: req.oidc.preset,
                issuer_url: req.oidc.issuer_url.trim().to_owned(),
                client_id: req.oidc.client_id.trim().to_owned(),
                client_secret_masked: masked_secret,
                admin_claim: req.oidc.admin_claim.trim().to_owned(),
                admin_value: req.oidc.admin_value.trim().to_owned(),
            },
            saml: SamlExternalAuthConfig {
                enabled: req.saml.enabled,
                idp_metadata_url: trim_opt(req.saml.idp_metadata_url.as_deref()),
                idp_metadata_xml: trim_opt(req.saml.idp_metadata_xml.as_deref()),
                sp_entity_id: trim_opt(req.saml.sp_entity_id.as_deref()),
                acs_url: None,
            },
            scim: ScimExternalAuthConfig {
                enabled: req.scim.enabled,
                token_masked: guard.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            workload_oidc_issuers: req
                .workload_oidc_issuers
                .iter()
                .map(contracts::ops::WorkloadOidcIssuerConfig::normalized)
                .collect(),
            updated_at_ms: crate::shared::now_ms(),
        };
        *guard = cfg.clone();
        Box::pin(async move { Ok(cfg) })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        use std::fmt::Write as _;
        let res = (|| {
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(Error::backend)?;
            let mut tok = Zeroizing::new(String::with_capacity(69));
            tok.push_str("scim_");
            for b in raw.iter() {
                let _ = write!(&mut *tok, "{b:02x}");
            }
            let masked = mask_secret(&tok);
            let mut guard = self.state.lock();
            guard.scim.token_masked = Some(masked.clone());
            guard.updated_at_ms = crate::shared::now_ms();
            Ok(ScimRotateTokenResp {
                token: tok.as_str().to_owned(),
                token_masked: masked,
            })
        })();
        Box::pin(async move { res })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AuthSecretKey {
    OidcClientSecret,
    ScimBearerToken,
}

/// Bounded read-concurrent cache for live external-auth secrets, backed by
/// [`model::cache::ShardedCache`].
struct AuthSecretCache {
    cache: ShardedCache<AuthSecretKey, Zeroizing<String>>,
}

impl AuthSecretCache {
    fn new(oidc_secret: Option<Zeroizing<String>>, scim_token: Option<Zeroizing<String>>) -> Self {
        let this = Self {
            cache: ShardedCache::new(2),
        };
        this.set_oidc_secret(oidc_secret);
        this.set_scim_token(scim_token);
        this
    }

    fn oidc_secret(&self) -> Option<Zeroizing<String>> {
        self.cache.get(&AuthSecretKey::OidcClientSecret)
    }

    fn scim_token(&self) -> Option<Zeroizing<String>> {
        self.cache.get(&AuthSecretKey::ScimBearerToken)
    }

    fn set_oidc_secret(&self, secret: Option<Zeroizing<String>>) {
        match secret {
            Some(val) => {
                self.cache.insert(AuthSecretKey::OidcClientSecret, val);
            }
            None => {
                self.cache.remove(&AuthSecretKey::OidcClientSecret);
            }
        }
    }

    fn set_scim_token(&self, token: Option<Zeroizing<String>>) {
        match token {
            Some(val) => {
                self.cache.insert(AuthSecretKey::ScimBearerToken, val);
            }
            None => {
                self.cache.remove(&AuthSecretKey::ScimBearerToken);
            }
        }
    }
}

/// Admin-only Console service managing live OIDC / SAML 2.0 / SCIM 2.0 settings.
pub struct ConsoleAuthService {
    authority: Arc<Authority>,
    backend: Arc<dyn AuthConfigBackend>,
    public_origin: String,
    allow_insecure_loopback: bool,
    secrets: AuthSecretCache,
}

impl ConsoleAuthService {
    pub fn new(
        authority: Arc<Authority>,
        controller: Option<ControllerClient>,
        public_origin: String,
        allow_insecure_loopback: bool,
    ) -> Self {
        let backend: Arc<dyn AuthConfigBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerAuthConfigBackend::new(ctrl)),
            None => Arc::new(UnavailableAuthConfigBackend),
        };
        Self::with_backend(authority, backend, public_origin, allow_insecure_loopback)
    }

    pub fn with_backend(
        authority: Arc<Authority>,
        backend: Arc<dyn AuthConfigBackend>,
        public_origin: String,
        allow_insecure_loopback: bool,
    ) -> Self {
        let active = authority.active_external_auth();
        let oidc_secret = active.oidc.as_ref().and_then(|o| o.client_secret.clone());
        let scim_token = active.scim.static_bearer_token.clone();
        Self {
            authority,
            backend,
            public_origin,
            allow_insecure_loopback,
            secrets: AuthSecretCache::new(oidc_secret, scim_token),
        }
    }

    pub async fn get_config(&self) -> Result<ExternalAuthConfig> {
        let mut cfg = self.backend.get_config().await?;
        if cfg.updated_at_ms == 0
            && !cfg.oidc.enabled
            && !cfg.saml.enabled
            && !cfg.scim.enabled
            && cfg.workload_oidc_issuers.is_empty()
        {
            let active = self.authority.active_external_auth();
            if active.oidc.is_some()
                || active.saml.is_some()
                || active.scim.enabled
                || !active.workload_oidc.is_empty()
            {
                cfg = build_config_from_authority(&active, &self.public_origin);
            }
        }
        self.apply_endpoints(&mut cfg);
        Ok(cfg)
    }

    pub async fn upsert_config(
        &self,
        mut req: ExternalAuthUpsertReq,
    ) -> Result<ExternalAuthConfig> {
        req.validate()?;
        let incoming_secret = req
            .oidc
            .client_secret
            .take()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));

        let effective_secret = incoming_secret
            .clone()
            .or_else(|| self.secrets.oidc_secret());
        let current_scim_token = self.secrets.scim_token();

        let oidc_cfg = if req.oidc.enabled {
            let mut o = OidcConfig::new(req.oidc.issuer_url.trim(), req.oidc.client_id.trim());
            o.client_secret = effective_secret.clone();
            o.scopes = vec!["openid".into(), "profile".into(), "email".into()];
            Some(o)
        } else {
            None
        };

        let saml_cfg = if req.saml.enabled {
            let sp_id = req
                .saml
                .sp_entity_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if let Some(xml) = req
                .saml
                .idp_metadata_xml
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(parse_saml_idp_metadata_xml(
                    xml,
                    sp_id,
                    self.allow_insecure_loopback,
                )?)
            } else if let Some(url) = req
                .saml
                .idp_metadata_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_metadata_url(url, self.allow_insecure_loopback)?;
                self.authority.fetch_saml_metadata(url, sp_id).await.ok()
            } else {
                None
            }
        } else {
            None
        };

        let mut scim_cfg = ScimConfig::new();
        scim_cfg.enabled = req.scim.enabled;
        scim_cfg.static_bearer_token = current_scim_token;

        let admin_claim = {
            let claim = req.oidc.admin_claim.trim();
            let val = req.oidc.admin_value.trim();
            if !claim.is_empty() && !val.is_empty() {
                Some((claim.to_owned(), val.to_owned()))
            } else {
                None
            }
        };

        let workload_oidc = req
            .workload_oidc_issuers
            .iter()
            .map(WorkloadOidcConfig::try_from)
            .collect::<Result<Vec<_>>>()?;

        let next_state = ExternalAuthState {
            oidc: oidc_cfg,
            saml: saml_cfg,
            scim: scim_cfg,
            admin_claim,
            workload_oidc,
        };
        next_state.validate(self.allow_insecure_loopback)?;

        // Restore incoming secret into request for backend persistence.
        req.oidc.client_secret = incoming_secret
            .as_ref()
            .map(|s| contracts::SecretString::new(s.as_str()));

        let mut saved = self
            .backend
            .upsert_config(req, effective_secret.clone())
            .await?;

        self.authority.reload_external_auth(next_state).await?;
        self.secrets.set_oidc_secret(effective_secret);
        self.apply_endpoints(&mut saved);
        Ok(saved)
    }

    pub async fn test_oidc_discovery(
        &self,
        req: OidcDiscoveryTestReq,
    ) -> Result<OidcDiscoveryTestResp> {
        req.validate()?;
        Ok(self.authority.test_oidc_discovery(&req.issuer_url).await)
    }

    pub async fn rotate_scim_token(&self) -> Result<ScimRotateTokenResp> {
        let resp = self.backend.rotate_scim_token().await?;

        let new_token = Zeroizing::new(resp.token.clone());
        let mut next = (*self.authority.active_external_auth()).clone();
        next.scim.static_bearer_token = Some(new_token.clone());
        self.authority.reload_external_auth(next).await?;

        self.secrets.set_scim_token(Some(new_token));
        Ok(resp)
    }

    fn apply_endpoints(&self, cfg: &mut ExternalAuthConfig) {
        let base = self.public_origin.trim_end_matches('/');
        cfg.saml.acs_url = Some(format!("{base}/auth/saml/acs"));
        cfg.scim.scim_endpoint = Some(format!("{base}/scim/v2"));
    }
}

fn build_config_from_authority(
    active: &ExternalAuthState,
    public_origin: &str,
) -> ExternalAuthConfig {
    let base = public_origin.trim_end_matches('/');
    let (admin_claim, admin_value) = active.admin_claim.as_ref().map_or_else(
        || (String::new(), String::new()),
        |(c, v)| (c.clone(), v.clone()),
    );
    ExternalAuthConfig {
        oidc: match &active.oidc {
            Some(o) => OidcExternalAuthConfig {
                enabled: true,
                preset: OidcPreset::Custom,
                issuer_url: o.issuer.clone(),
                client_id: o.client_id.clone(),
                client_secret_masked: o.client_secret.as_deref().map(|s| mask_secret(s)),
                admin_claim,
                admin_value,
            },
            None => OidcExternalAuthConfig::default(),
        },
        saml: match &active.saml {
            Some(s) => SamlExternalAuthConfig {
                enabled: true,
                idp_metadata_url: None,
                idp_metadata_xml: None,
                sp_entity_id: s.core.sp_entity_id.clone(),
                acs_url: Some(format!("{base}/auth/saml/acs")),
            },
            None => SamlExternalAuthConfig {
                acs_url: Some(format!("{base}/auth/saml/acs")),
                ..Default::default()
            },
        },
        scim: ScimExternalAuthConfig {
            enabled: active.scim.enabled,
            token_masked: active
                .scim
                .static_bearer_token
                .as_deref()
                .map(|s| mask_secret(s)),
            scim_endpoint: Some(format!("{base}/scim/v2")),
        },
        workload_oidc_issuers: active
            .workload_oidc
            .iter()
            .map(WorkloadOidcConfig::to_contract)
            .collect(),
        updated_at_ms: 0,
    }
}

fn validate_metadata_url(raw: &str, allow_http: bool) -> Result<()> {
    contracts::ssrf::validate_external_url(raw, allow_http)
        .map_err(|_| Error::InvalidArgument("invalid or disallowed SAML idp_metadata_url".into()))
}

#[cfg(test)]
fn trim_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
    use http::StatusCode;

    #[tokio::test]
    async fn workload_oidc_config_seeds_hot_reloads_and_preserves_across_scim_rotate() -> Result<()>
    {
        let mut cfg = auth::Config::new("https://console.example.test")?;
        cfg.providers.workload_oidc = vec![WorkloadOidcConfig::new(
            "k8s-initial",
            "https://k8s-init.example.test",
            vec!["gamja-sts".into()],
        )];
        let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
        let origin = "https://console.example.test".to_owned();
        let initial = build_config_from_authority(&auth.active_external_auth(), &origin);
        let svc = ConsoleAuthService::with_backend(
            auth.clone(),
            Arc::new(InMemoryAuthConfigBackend::new(initial)),
            origin,
            false,
        );
        let bad: ExternalAuthUpsertReq = serde_json::from_str(r#"{"workload_oidc_issuers":[{"name":"bad-http","issuer_url":"http://127.0.0.1:8088","audiences":["gamja-sts"],"allowed_algorithms":[],"enabled":true}]}"#).unwrap();
        assert!(
            svc.get_config().await?.workload_oidc_issuers[0].name == "k8s-initial"
                && svc.upsert_config(bad).await.is_err()
                && auth.active_external_auth().workload_oidc[0].name == "k8s-initial"
        );

        let ok_req: ExternalAuthUpsertReq = serde_json::from_str(r#"{"workload_oidc_issuers":[{"name":" k8s-prod ","issuer_url":" https://kubernetes.default.svc.cluster.local ","audiences":[" gamja-sts "],"allowed_algorithms":["RS256","ES256"],"jwks_uri_override":" https://10.96.0.1:443/openid/v1/jwks ","enabled":true},{"name":"k8s-staging","issuer_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E","audiences":[],"allowed_algorithms":["EdDSA"],"jwks_uri_override":"   ","enabled":false}]}"#).unwrap();
        let saved = svc.upsert_config(ok_req).await?;
        let _ = svc.rotate_scim_token().await?;
        assert!(
            saved.workload_oidc_issuers.len() == 2
                && saved.workload_oidc_issuers[0].name == "k8s-prod"
                && saved.workload_oidc_issuers[0].jwks_uri_override.as_deref()
                    == Some("https://10.96.0.1:443/openid/v1/jwks")
                && saved.workload_oidc_issuers[1].jwks_uri_override.is_none()
                && !auth.active_external_auth().workload_oidc[1].enabled
                && auth.active_external_auth().workload_oidc.len() == 2
                && svc.get_config().await?.workload_oidc_issuers.len() == 2
        );
        let cleared = svc.upsert_config(ExternalAuthUpsertReq::default()).await?;
        assert!(
            cleared.workload_oidc_issuers.is_empty()
                && auth.active_external_auth().workload_oidc.is_empty()
                && svc.get_config().await?.workload_oidc_issuers.is_empty()
        );
        Ok(())
    }

    #[tokio::test]
    async fn external_auth_without_controller_fails_closed_with_503() -> Result<()> {
        let cfg = auth::Config::new("https://console.example.test")?;
        let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
        let svc = ConsoleAuthService::new(auth, None, "https://console.example.test".into(), false);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(svc.get_config().await.unwrap_err()));
        assert!(is_503(
            svc.upsert_config(ExternalAuthUpsertReq::default())
                .await
                .unwrap_err()
        ));
        assert!(is_503(svc.rotate_scim_token().await.unwrap_err()));
        Ok(())
    }

    #[test]
    fn auth_secret_cache_stores_updates_and_clears_both_secrets_independently() {
        let cache = AuthSecretCache::new(
            Some(Zeroizing::new("oidc-1".into())),
            Some(Zeroizing::new("scim-1".into())),
        );
        assert_eq!(
            cache.oidc_secret().as_deref().map(String::as_str),
            Some("oidc-1")
        );
        assert_eq!(
            cache.scim_token().as_deref().map(String::as_str),
            Some("scim-1")
        );

        cache.set_oidc_secret(Some(Zeroizing::new("oidc-2".into())));
        assert_eq!(
            cache.oidc_secret().as_deref().map(String::as_str),
            Some("oidc-2")
        );
        assert_eq!(
            cache.scim_token().as_deref().map(String::as_str),
            Some("scim-1")
        );

        cache.set_oidc_secret(None);
        assert!(cache.oidc_secret().is_none());
        assert_eq!(
            cache.scim_token().as_deref().map(String::as_str),
            Some("scim-1")
        );

        cache.set_scim_token(None);
        assert!(cache.scim_token().is_none());
    }
}
