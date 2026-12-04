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
    SecretString,
    events::mask_secret,
    ops::{
        ExternalAuthConfig, ExternalAuthRuntimeConfig, ExternalAuthUpsertReq, OidcDiscoveryTestReq,
        OidcDiscoveryTestResp, OidcExternalAuthConfig, OidcPreset, SamlExternalAuthConfig,
        ScimExternalAuthConfig, ScimRotateTokenResp,
    },
};
use model::{Error, Result, cache::ShardedCache};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use transport::ControllerClient;
use zeroize::Zeroizing;

/// Default interval between periodic Controller external-auth refresh ticks.
pub const DEFAULT_AUTH_SYNC_INTERVAL: Duration = Duration::from_secs(15);

/// Background handle for the periodic external-auth refresh loop; cleanly cancelled on shutdown.
pub struct ExternalAuthSyncHandle {
    stop_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ExternalAuthSyncHandle {
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

pub type AuthConfigFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting Controller Raft persistence vs fail-closed unavailable backend.
pub trait AuthConfigBackend: Send + Sync {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig>;
    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig>;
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

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("auth runtime config worker failed", move || {
                ctrl.get_external_auth_runtime()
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

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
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
    state: parking_lot::Mutex<ExternalAuthRuntimeConfig>,
}

#[cfg(test)]
impl InMemoryAuthConfigBackend {
    pub fn new(initial: ExternalAuthConfig) -> Self {
        Self::with_runtime(ExternalAuthRuntimeConfig {
            config: initial,
            oidc_client_secret: None,
            scim_static_bearer_token: None,
        })
    }

    pub fn with_runtime(initial: ExternalAuthRuntimeConfig) -> Self {
        Self {
            state: parking_lot::Mutex::new(initial),
        }
    }

    pub fn set_runtime(&self, next: ExternalAuthRuntimeConfig) {
        *self.state.lock() = next;
    }
}

#[cfg(test)]
impl AuthConfigBackend for InMemoryAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let cfg = self.state.lock().masked();
        Box::pin(async move { Ok(cfg) })
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        let runtime = self.state.lock().clone();
        Box::pin(async move { Ok(runtime) })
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
                token_masked: guard.config.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            workload_oidc_issuers: req
                .workload_oidc_issuers
                .iter()
                .map(contracts::ops::WorkloadOidcIssuerConfig::normalized)
                .collect(),
            updated_at_ms: crate::shared::now_ms(),
        };
        guard.config = cfg.clone();
        guard.oidc_client_secret = effective_secret
            .as_deref()
            .map(|s| SecretString::new(s.as_str()));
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
            guard.config.scim.token_masked = Some(masked.clone());
            guard.scim_static_bearer_token = Some(SecretString::new(tok.as_str()));
            guard.config.updated_at_ms = crate::shared::now_ms();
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
    sync_gate: tokio::sync::Mutex<()>,
    last_synced: parking_lot::Mutex<Option<ExternalAuthRuntimeConfig>>,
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
            sync_gate: tokio::sync::Mutex::new(()),
            last_synced: parking_lot::Mutex::new(None),
        }
    }

    /// Fetch the persisted external-auth snapshot + runtime secrets from Controller
    /// and reload `Authority` whenever the state has changed.
    ///
    /// Returns `Ok(true)` if `Authority` was reloaded, or `Ok(false)` when Controller
    /// has no persisted external-auth config yet or matches the last synced snapshot.
    pub async fn sync_from_backend(&self) -> Result<bool> {
        let _gate = self.sync_gate.lock().await;
        let runtime = self.backend.get_runtime_config().await?;
        if runtime.is_uninitialized() {
            return Ok(false);
        }
        if self.last_synced.lock().as_ref() == Some(&runtime) {
            return Ok(false);
        }
        let (next_state, oidc_secret, scim_token) = self.state_from_runtime(&runtime).await?;
        self.authority.reload_external_auth(next_state).await?;
        self.secrets.set_oidc_secret(oidc_secret);
        self.secrets.set_scim_token(scim_token);
        *self.last_synced.lock() = Some(runtime);
        Ok(true)
    }

    /// Spawn a periodic background refresh loop syncing Controller external-auth state
    /// into `Authority` while preserving last-known-good state on transient outages.
    pub fn spawn_sync_loop(self: &Arc<Self>, interval: Duration) -> ExternalAuthSyncHandle {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let svc = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate zero-delay tick; initial startup sync runs synchronously.
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut stop_rx) => break,
                    _ = ticker.tick() => {
                        if let Err(err) = svc.sync_from_backend().await {
                            model::log::warn(
                                "gamja-console",
                                "periodic external auth sync failed; preserving last-known-good state",
                                &[model::log::Field::display("error", &err)],
                            );
                        }
                    }
                }
            }
        });
        ExternalAuthSyncHandle { stop_tx, task }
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
        let _gate = self.sync_gate.lock().await;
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

        let oidc_cfg = build_oidc_config(
            req.oidc.enabled,
            &req.oidc.issuer_url,
            &req.oidc.client_id,
            effective_secret.clone(),
        );
        let saml_cfg = self
            .resolve_saml_config(
                req.saml.enabled,
                req.saml.idp_metadata_xml.as_deref(),
                req.saml.idp_metadata_url.as_deref(),
                req.saml.sp_entity_id.as_deref(),
            )
            .await?;

        let mut scim_cfg = ScimConfig::new();
        scim_cfg.enabled = req.scim.enabled;
        scim_cfg.static_bearer_token = current_scim_token.clone();

        let admin_claim = build_admin_claim(&req.oidc.admin_claim, &req.oidc.admin_value);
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
            .map(|s| SecretString::new(s.as_str()));

        let mut saved = self
            .backend
            .upsert_config(req, effective_secret.clone())
            .await?;

        self.authority.reload_external_auth(next_state).await?;
        self.secrets.set_oidc_secret(effective_secret.clone());
        *self.last_synced.lock() = Some(ExternalAuthRuntimeConfig {
            config: saved.clone(),
            oidc_client_secret: effective_secret
                .as_deref()
                .map(|s| SecretString::new(s.as_str())),
            scim_static_bearer_token: current_scim_token
                .as_deref()
                .map(|s| SecretString::new(s.as_str())),
        });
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
        let _gate = self.sync_gate.lock().await;
        let resp = self.backend.rotate_scim_token().await?;

        let new_token = Zeroizing::new(resp.token.clone());
        let mut next = (*self.authority.active_external_auth()).clone();
        next.scim.static_bearer_token = Some(new_token.clone());
        self.authority.reload_external_auth(next).await?;

        self.secrets.set_scim_token(Some(new_token));
        *self.last_synced.lock() = None;
        Ok(resp)
    }

    async fn state_from_runtime(
        &self,
        runtime: &ExternalAuthRuntimeConfig,
    ) -> Result<(
        ExternalAuthState,
        Option<Zeroizing<String>>,
        Option<Zeroizing<String>>,
    )> {
        let oidc_secret = runtime
            .oidc_client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        let scim_token = runtime
            .scim_static_bearer_token
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        let cfg = &runtime.config;
        let oidc = build_oidc_config(
            cfg.oidc.enabled,
            &cfg.oidc.issuer_url,
            &cfg.oidc.client_id,
            oidc_secret.clone(),
        );
        let saml = self
            .resolve_saml_config(
                cfg.saml.enabled,
                cfg.saml.idp_metadata_xml.as_deref(),
                cfg.saml.idp_metadata_url.as_deref(),
                cfg.saml.sp_entity_id.as_deref(),
            )
            .await?;
        let mut scim = ScimConfig::new();
        scim.enabled = cfg.scim.enabled;
        scim.static_bearer_token = scim_token.clone();
        let state = ExternalAuthState {
            oidc,
            saml,
            scim,
            admin_claim: build_admin_claim(&cfg.oidc.admin_claim, &cfg.oidc.admin_value),
            workload_oidc: cfg
                .workload_oidc_issuers
                .iter()
                .map(WorkloadOidcConfig::try_from)
                .collect::<Result<Vec<_>>>()?,
        };
        state.validate(self.allow_insecure_loopback)?;
        Ok((state, oidc_secret, scim_token))
    }

    async fn resolve_saml_config(
        &self,
        enabled: bool,
        idp_metadata_xml: Option<&str>,
        idp_metadata_url: Option<&str>,
        sp_entity_id: Option<&str>,
    ) -> Result<Option<auth::SamlConfig>> {
        if !enabled {
            return Ok(None);
        }
        let sp_id = sp_entity_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(xml) = idp_metadata_xml.map(str::trim).filter(|s| !s.is_empty()) {
            Ok(Some(parse_saml_idp_metadata_xml(
                xml,
                sp_id,
                self.allow_insecure_loopback,
            )?))
        } else if let Some(url) = idp_metadata_url.map(str::trim).filter(|s| !s.is_empty()) {
            validate_metadata_url(url, self.allow_insecure_loopback)?;
            Ok(Some(self.authority.fetch_saml_metadata(url, sp_id).await?))
        } else {
            Err(Error::InvalidArgument(
                "enabled SAML requires idp_metadata_url or idp_metadata_xml".into(),
            ))
        }
    }

    fn apply_endpoints(&self, cfg: &mut ExternalAuthConfig) {
        let base = self.public_origin.trim_end_matches('/');
        cfg.saml.acs_url = Some(format!("{base}/auth/saml/acs"));
        cfg.scim.scim_endpoint = Some(format!("{base}/scim/v2"));
    }
}

fn build_oidc_config(
    enabled: bool,
    issuer_url: &str,
    client_id: &str,
    client_secret: Option<Zeroizing<String>>,
) -> Option<OidcConfig> {
    if !enabled {
        return None;
    }
    let mut cfg = OidcConfig::new(issuer_url.trim(), client_id.trim());
    cfg.client_secret = client_secret;
    cfg.scopes = vec!["openid".into(), "profile".into(), "email".into()];
    Some(cfg)
}

fn build_admin_claim(claim: &str, value: &str) -> Option<(String, String)> {
    let claim = claim.trim();
    let value = value.trim();
    if !claim.is_empty() && !value.is_empty() {
        Some((claim.to_owned(), value.to_owned()))
    } else {
        None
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

    const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

    fn sample_saml_xml() -> String {
        format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/saml"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{TEST_SAML_CERT_B64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>"#
        )
    }

    #[tokio::test]
    async fn boot_sync_restores_oidc_saml_scim_and_secrets_after_console_restart() -> Result<()> {
        let origin = "https://console.example.test".to_owned();
        let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));

        // Console #1 saves OIDC (with client_secret), SAML, SCIM, Workload OIDC, and rotates SCIM token.
        let auth1 =
            Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
        let svc1 = ConsoleAuthService::with_backend(auth1, backend.clone(), origin.clone(), false);
        let req = ExternalAuthUpsertReq {
            oidc: contracts::ops::OidcExternalAuthUpsertReq {
                enabled: true,
                preset: OidcPreset::Okta,
                issuer_url: "https://idp.example.test".into(),
                client_id: "console-app".into(),
                client_secret: Some(SecretString::new("oidc-boot-secret-7777")),
                admin_claim: "groups".into(),
                admin_value: "cluster-admins".into(),
            },
            saml: contracts::ops::SamlExternalAuthUpsertReq {
                enabled: true,
                idp_metadata_url: None,
                idp_metadata_xml: Some(sample_saml_xml()),
                sp_entity_id: Some("urn:gamja:console".into()),
            },
            scim: contracts::ops::ScimExternalAuthUpsertReq { enabled: true },
            workload_oidc_issuers: vec![contracts::ops::WorkloadOidcIssuerConfig {
                name: "k8s".into(),
                issuer_url: "https://k8s.example.test".into(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["RS256".into()],
                jwks_uri_override: None,
                enabled: true,
            }],
        };
        let _ = svc1.upsert_config(req.clone()).await?;
        let rotated = svc1.rotate_scim_token().await?;

        // Console #2 boots fresh with empty Authority pointing at the same Controller backend.
        let auth2 =
            Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
        assert!(
            auth2.active_external_auth().oidc.is_none()
                && auth2.active_external_auth().saml.is_none()
                && !auth2.active_external_auth().scim.enabled
        );
        let svc2 =
            ConsoleAuthService::with_backend(auth2.clone(), backend.clone(), origin.clone(), false);
        assert!(svc2.sync_from_backend().await?);
        assert!(!svc2.sync_from_backend().await?);

        let restored = auth2.active_external_auth();
        assert_eq!(
            restored
                .oidc
                .as_ref()
                .and_then(|o| o.client_secret.as_deref())
                .map(String::as_str),
            Some("oidc-boot-secret-7777")
        );
        assert_eq!(
            restored
                .saml
                .as_ref()
                .and_then(|s| s.core.sp_entity_id.as_deref()),
            Some("urn:gamja:console")
        );
        assert!(restored.scim.enabled);
        assert_eq!(
            restored
                .scim
                .static_bearer_token
                .as_deref()
                .map(String::as_str),
            Some(rotated.token.as_str())
        );
        assert_eq!(
            restored.admin_claim,
            Some(("groups".into(), "cluster-admins".into()))
        );
        assert_eq!(restored.workload_oidc.len(), 1);

        // Follow-up edit on restarted Console with client_secret: None must preserve both secrets.
        let mut follow_up = req;
        follow_up.oidc.client_secret = None;
        follow_up.oidc.admin_value = "platform-admins".into();
        let saved = svc2.upsert_config(follow_up).await?;
        let saved_json = serde_json::to_string(&saved).unwrap();
        assert!(
            saved.oidc.client_secret_masked.as_deref() == Some("****7777")
                && !saved_json.contains("oidc-boot-secret-7777")
                && !saved_json.contains(&rotated.token)
        );
        let after_edit = auth2.active_external_auth();
        assert_eq!(
            after_edit
                .oidc
                .as_ref()
                .and_then(|o| o.client_secret.as_deref())
                .map(String::as_str),
            Some("oidc-boot-secret-7777")
        );
        assert_eq!(
            after_edit
                .scim
                .static_bearer_token
                .as_deref()
                .map(String::as_str),
            Some(rotated.token.as_str())
        );
        Ok(())
    }

    struct FlakySyncBackend {
        inner: InMemoryAuthConfigBackend,
        fail_runtime: std::sync::atomic::AtomicBool,
    }

    impl AuthConfigBackend for FlakySyncBackend {
        fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
            self.inner.get_config()
        }

        fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
            if self.fail_runtime.load(std::sync::atomic::Ordering::Acquire) {
                Box::pin(async {
                    Err(Error::ResourceExhausted(
                        "transient controller outage".into(),
                    ))
                })
            } else {
                self.inner.get_runtime_config()
            }
        }

        fn upsert_config(
            &self,
            req: ExternalAuthUpsertReq,
            effective_secret: Option<Zeroizing<String>>,
        ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
            self.inner.upsert_config(req, effective_secret)
        }

        fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
            self.inner.rotate_scim_token()
        }
    }

    #[tokio::test]
    async fn periodic_sync_loop_tracks_changes_preserves_state_on_outage_and_shuts_down()
    -> Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let origin = "https://console.example.test".to_owned();
        let backend = Arc::new(FlakySyncBackend {
            inner: InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()),
            fail_runtime: AtomicBool::new(false),
        });
        let auth =
            Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
        let svc = Arc::new(ConsoleAuthService::with_backend(
            auth.clone(),
            backend.clone(),
            origin,
            false,
        ));
        let sync_handle = svc.spawn_sync_loop(Duration::from_millis(20));

        // Remote replica enables SCIM and rotates token.
        backend.inner.set_runtime(ExternalAuthRuntimeConfig {
            config: ExternalAuthConfig {
                scim: ScimExternalAuthConfig {
                    enabled: true,
                    token_masked: Some("****1111".into()),
                    scim_endpoint: None,
                },
                updated_at_ms: 100,
                ..Default::default()
            },
            oidc_client_secret: None,
            scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00001111")),
        });

        let mut synced = false;
        for _ in 0..40 {
            if auth
                .active_external_auth()
                .scim
                .static_bearer_token
                .as_deref()
                .map(String::as_str)
                == Some("scim_replica_token_00001111")
            {
                synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(synced, "periodic sync loop should load initial SCIM token");

        // Simulate transient Controller outage: last-known-good state must remain intact.
        backend.fail_runtime.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            auth.active_external_auth()
                .scim
                .static_bearer_token
                .as_deref()
                .map(String::as_str),
            Some("scim_replica_token_00001111")
        );

        // Controller recovers with rotated SCIM token: loop must converge.
        backend.inner.set_runtime(ExternalAuthRuntimeConfig {
            config: ExternalAuthConfig {
                scim: ScimExternalAuthConfig {
                    enabled: true,
                    token_masked: Some("****2222".into()),
                    scim_endpoint: None,
                },
                updated_at_ms: 200,
                ..Default::default()
            },
            oidc_client_secret: None,
            scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00002222")),
        });
        backend.fail_runtime.store(false, Ordering::Release);

        let mut rotated = false;
        for _ in 0..40 {
            if auth
                .active_external_auth()
                .scim
                .static_bearer_token
                .as_deref()
                .map(String::as_str)
                == Some("scim_replica_token_00002222")
            {
                rotated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(rotated, "periodic sync loop should propagate SCIM rotation");

        sync_handle.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn saml_metadata_url_fetch_fails_closed_without_mutating_state() -> Result<()> {
        // Reserve and immediately release a loopback port so connection fails fast with ECONNREFUSED.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let dead_addr = listener.local_addr()?;
        drop(listener);

        let origin = "http://127.0.0.1:8080".to_owned();
        let mut cfg = auth::Config::new(&origin)?;
        cfg.network.allow_insecure_loopback = true;
        let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
        let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
        let svc = ConsoleAuthService::with_backend(auth.clone(), backend.clone(), origin, true);

        let req = ExternalAuthUpsertReq {
            saml: contracts::ops::SamlExternalAuthUpsertReq {
                enabled: true,
                idp_metadata_url: Some(format!("http://{dead_addr}/saml/metadata.xml")),
                idp_metadata_xml: None,
                sp_entity_id: Some("urn:gamja:sp".into()),
            },
            ..Default::default()
        };
        let err = svc.upsert_config(req).await.unwrap_err();
        assert!(
            !matches!(err, Error::InvalidArgument(_)) || err.to_string().contains("metadata"),
            "unexpected error: {err:?}"
        );
        assert!(auth.active_external_auth().saml.is_none());
        assert!(!backend.get_config().await?.saml.enabled);

        // Also test SSRF/disallowed URL when allow_insecure_loopback is false.
        let strict_origin = "https://console.example.test".to_owned();
        let strict_auth = Authority::new(
            Arc::new(TestStateStore::mem()),
            auth::Config::new(&strict_origin)?,
        )
        .await?;
        let strict_svc =
            ConsoleAuthService::with_backend(strict_auth, backend.clone(), strict_origin, false);
        let bad_url_req = ExternalAuthUpsertReq {
            saml: contracts::ops::SamlExternalAuthUpsertReq {
                enabled: true,
                idp_metadata_url: Some("http://127.0.0.1:9443/metadata.xml".into()),
                idp_metadata_xml: None,
                sp_entity_id: None,
            },
            ..Default::default()
        };
        assert!(matches!(
            strict_svc.upsert_config(bad_url_req).await,
            Err(Error::InvalidArgument(_))
        ));
        assert!(!backend.get_config().await?.saml.enabled);
        Ok(())
    }
}
