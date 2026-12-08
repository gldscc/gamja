#![forbid(unsafe_code)]
//! Live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) Console admin service.
//!
//! Delegates external-auth persistence through [`AuthConfigBackend`]
//! (`ControllerAuthConfigBackend` for Controller Raft persistence vs fail-closed
//! `UnavailableAuthConfigBackend` when no controller is configured), while handling
//! safe OIDC discovery probing, bounded SAML metadata parsing, SCIM token rotation,
//! and live `Authority` reload.

mod backend;

#[cfg(test)]
mod tests;

pub use backend::AuthConfigBackend;

use auth::{
    Authority, ExternalAuthState, OidcConfig, RedactedOidcSnapshot, RedactedSamlSnapshot,
    RedactedScimSnapshot, RedactedSnapshot, ScimConfig, parse_saml_idp_metadata_xml,
};
use backend::{AuthSecretCache, ControllerAuthConfigBackend, UnavailableAuthConfigBackend};
use contracts::{
    SecretString,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
        ExternalAuthRuntimeConfig, ExternalAuthUpsertReq, OidcDiscoveryTestReq,
        OidcDiscoveryTestResp, OidcExternalAuthConfig, OidcPreset, SamlExternalAuthConfig,
        ScimExternalAuthConfig, ScimRotateTokenResp,
    },
};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};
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
        let issuers = self.authority.list_workload_oidc_issuers().await?;
        if cfg.updated_at_ms == 0 && !cfg.oidc.enabled && !cfg.saml.enabled && !cfg.scim.enabled {
            let active = self.authority.active_external_auth();
            if active.oidc.is_some() || active.saml.is_some() || active.scim.enabled {
                cfg = build_config_from_authority(&active, &self.public_origin);
            }
        }
        cfg.workload_oidc_issuers = issuers;
        self.apply_endpoints(&mut cfg);
        Ok(cfg)
    }

    pub async fn upsert_config(
        &self,
        mut req: ExternalAuthUpsertReq,
    ) -> Result<ExternalAuthConfig> {
        let _gate = self.sync_gate.lock().await;
        req.validate()?;
        let incoming_workload_issuers = auth::oidc::validate_workload_issuer_list(
            &req.workload_oidc_issuers,
            self.allow_insecure_loopback,
        )?;
        let incoming_secret = req
            .oidc
            .client_secret
            .take()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));

        let candidate_oidc_secret = incoming_secret
            .clone()
            .or_else(|| self.secrets.oidc_secret());
        let candidate_scim_token = self.secrets.scim_token();

        let oidc_cfg = build_oidc_config(
            req.oidc.enabled,
            &req.oidc.issuer_url,
            &req.oidc.client_id,
            candidate_oidc_secret,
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
        scim_cfg.static_bearer_token = candidate_scim_token;

        let mut next_state = ExternalAuthState {
            oidc: oidc_cfg,
            saml: saml_cfg,
            scim: scim_cfg,
        };
        next_state.validate(self.allow_insecure_loopback)?;

        // Supply active local static secrets only as conditional bootstrap fallbacks; the
        // authoritative Controller state machine seeds them only when no value is stored yet,
        // and preserves Controller-owned credentials on blank saves after bootstrap/rotation.
        // Workload OIDC issuers are persisted solely in canonical `_gamja.idp.oidc`.
        let bootstrap_secrets = ExternalAuthBootstrapSecrets {
            oidc_client_secret: if incoming_secret.is_none() {
                self.secrets
                    .oidc_secret()
                    .map(|s| SecretString::new(s.as_str()))
            } else {
                None
            },
            scim_static_bearer_token: self
                .secrets
                .scim_token()
                .map(|s| SecretString::new(s.as_str())),
        };
        req.oidc.client_secret = incoming_secret
            .as_ref()
            .map(|s| SecretString::new(s.as_str()));
        req.workload_oidc_issuers.clear();
        let ctrl_req = ControllerExternalAuthUpsertReq::from_public(req, Some(bootstrap_secrets));
        ctrl_req.validate()?;

        let mut saved = self.backend.upsert_config(ctrl_req).await?;

        // Re-read Controller's authoritative runtime secrets so a Console with stale cached
        // credentials immediately converges to Controller-owned rotated secrets on blank saves.
        let runtime = self.backend.get_runtime_config().await?;
        let authoritative_oidc_secret = runtime
            .oidc_client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        let authoritative_scim_token = runtime
            .scim_static_bearer_token
            .as_ref()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));
        if let Some(oidc) = next_state.oidc.as_mut() {
            oidc.client_secret = authoritative_oidc_secret.clone();
        }
        next_state.scim.static_bearer_token = authoritative_scim_token.clone();

        let saved_issuers = self
            .authority
            .replace_workload_oidc_issuers(incoming_workload_issuers)
            .await?;
        self.authority.reload_external_auth(next_state).await?;
        self.secrets.set_oidc_secret(authoritative_oidc_secret);
        self.secrets.set_scim_token(authoritative_scim_token);
        *self.last_synced.lock() = Some(runtime);
        saved.workload_oidc_issuers = saved_issuers;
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
        let state = ExternalAuthState { oidc, saml, scim };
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

pub(super) fn build_config_from_authority(
    active: &ExternalAuthState,
    public_origin: &str,
) -> ExternalAuthConfig {
    let base = public_origin.trim_end_matches('/');
    let RedactedSnapshot {
        oidc,
        saml,
        scim:
            RedactedScimSnapshot {
                enabled: scim_enabled,
                static_bearer_token_masked,
                max_users: _,
                max_groups: _,
                max_tokens: _,
            },
    } = active.redacted_snapshot();
    ExternalAuthConfig {
        oidc: match oidc {
            Some(RedactedOidcSnapshot {
                issuer,
                client_id,
                client_secret_masked,
                client_secret_post: _,
                scopes: _,
                allowed_algorithms: _,
                approved_endpoint_origins: _,
                cache_ttl_secs: _,
                refresh_cooldown_secs: _,
            }) => OidcExternalAuthConfig {
                enabled: true,
                preset: OidcPreset::Custom,
                issuer_url: issuer,
                client_id,
                client_secret_masked,
                ..Default::default()
            },
            None => OidcExternalAuthConfig::default(),
        },
        saml: match saml {
            Some(RedactedSamlSnapshot {
                core,
                idp_certificate_configured: _,
                clock_skew_secs: _,
            }) => SamlExternalAuthConfig {
                enabled: true,
                idp_metadata_url: None,
                idp_metadata_xml: None,
                sp_entity_id: core.sp_entity_id,
                acs_url: Some(format!("{base}/auth/saml/acs")),
            },
            None => SamlExternalAuthConfig {
                acs_url: Some(format!("{base}/auth/saml/acs")),
                ..Default::default()
            },
        },
        scim: ScimExternalAuthConfig {
            enabled: scim_enabled,
            token_masked: static_bearer_token_masked,
            scim_endpoint: Some(format!("{base}/scim/v2")),
        },
        workload_oidc_issuers: Vec::new(),
        updated_at_ms: 0,
    }
}

fn validate_metadata_url(raw: &str, allow_http: bool) -> Result<()> {
    contracts::ssrf::validate_external_url(raw, allow_http)
        .map_err(|_| Error::InvalidArgument("invalid or disallowed SAML idp_metadata_url".into()))
}
