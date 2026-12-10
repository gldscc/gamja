#![forbid(unsafe_code)]
//! Admin-only live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) settings service: config
//! read/upsert, OIDC discovery probing, and SCIM token rotation through the shared
//! [`ExternalAuthSync`] gate.

use super::sync::{ExternalAuthSync, build_oidc_config};
use auth::{
    ExternalAuthState, RedactedOidcSnapshot, RedactedSamlSnapshot, RedactedScimSnapshot,
    RedactedSnapshot, ScimConfig,
};
use contracts::{
    SecretString,
    ops::{
        ControllerExternalAuthUpsertReq, ExternalAuthBootstrapSecrets, ExternalAuthConfig,
        ExternalAuthUpsertReq, OidcDiscoveryTestReq, OidcDiscoveryTestResp, OidcExternalAuthConfig,
        OidcPreset, SamlExternalAuthConfig, ScimExternalAuthConfig, ScimRotateTokenResp,
    },
};
use model::Result;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Admin-only Console service managing live OIDC / SAML 2.0 / SCIM 2.0 settings.
pub struct ConsoleAuthService {
    pub(super) sync: Arc<ExternalAuthSync>,
    public_origin: String,
}

impl ConsoleAuthService {
    pub fn new(sync: Arc<ExternalAuthSync>, public_origin: String) -> Self {
        Self {
            sync,
            public_origin,
        }
    }

    pub async fn get_config(&self) -> Result<ExternalAuthConfig> {
        let mut cfg = self.sync.backend.get_config().await?;
        let issuers = self.sync.authority.list_workload_oidc_issuers().await?;
        if cfg.updated_at_ms == 0 && !cfg.oidc.enabled && !cfg.saml.enabled && !cfg.scim.enabled {
            let active = self.sync.authority.active_external_auth();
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
        let _gate = self.sync.sync_gate.lock().await;
        req.validate()?;
        let incoming_workload_issuers = auth::oidc::validate_workload_issuer_list(
            &req.workload_oidc_issuers,
            self.sync.allow_insecure_loopback,
        )?;
        let incoming_secret = req
            .oidc
            .client_secret
            .take()
            .filter(|s| !s.expose_secret().is_empty())
            .map(|s| Zeroizing::new(s.expose_secret().to_owned()));

        let candidate_oidc_secret = incoming_secret
            .clone()
            .or_else(|| self.sync.secrets.oidc_secret());
        let candidate_scim_token = self.sync.secrets.scim_token();

        let oidc_cfg = build_oidc_config(
            req.oidc.enabled,
            &req.oidc.issuer_url,
            &req.oidc.client_id,
            candidate_oidc_secret,
        );
        let saml_cfg = self
            .sync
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

        let candidate_state = ExternalAuthState {
            oidc: oidc_cfg,
            saml: saml_cfg,
            scim: scim_cfg,
        };
        candidate_state.validate(self.sync.allow_insecure_loopback)?;

        // Supply active local static secrets only as conditional bootstrap fallbacks; the
        // authoritative Controller state machine seeds them only when no value is stored yet,
        // and preserves Controller-owned credentials on blank saves after bootstrap/rotation.
        // Workload OIDC issuers are persisted solely in canonical `_gamja.idp.oidc`.
        let bootstrap_secrets = ExternalAuthBootstrapSecrets {
            oidc_client_secret: if incoming_secret.is_none() {
                self.sync
                    .secrets
                    .oidc_secret()
                    .map(|s| SecretString::new(s.as_str()))
            } else {
                None
            },
            scim_static_bearer_token: self
                .sync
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

        let _ = self.sync.backend.upsert_config(ctrl_req).await?;

        // Re-read Controller's authoritative runtime snapshot and apply BOTH settings and
        // credentials from that single snapshot before marking it `last_synced`. This prevents
        // a concurrent write from another Console between upsert and runtime read from leaving
        // this Console serving stale request settings while skipping subsequent syncs.
        let runtime = self.sync.backend.get_runtime_config().await?;
        let mut saved = runtime.masked();
        self.sync.apply_runtime_snapshot(runtime).await?;
        let saved_issuers = self
            .sync
            .authority
            .replace_workload_oidc_issuers(incoming_workload_issuers)
            .await?;
        saved.workload_oidc_issuers = saved_issuers;
        self.apply_endpoints(&mut saved);
        Ok(saved)
    }

    pub async fn test_oidc_discovery(
        &self,
        req: OidcDiscoveryTestReq,
    ) -> Result<OidcDiscoveryTestResp> {
        req.validate()?;
        Ok(self
            .sync
            .authority
            .test_oidc_discovery(&req.issuer_url)
            .await)
    }

    pub async fn rotate_scim_token(&self) -> Result<ScimRotateTokenResp> {
        let _gate = self.sync.sync_gate.lock().await;
        let resp = self.sync.backend.rotate_scim_token().await?;

        let new_token = Zeroizing::new(resp.token.clone());
        let mut next = (*self.sync.authority.active_external_auth()).clone();
        next.scim.static_bearer_token = Some(new_token.clone());
        self.sync.authority.reload_external_auth(next).await?;

        self.sync.secrets.set_scim_token(Some(new_token));
        *self.sync.last_synced.lock() = None;
        Ok(resp)
    }

    fn apply_endpoints(&self, cfg: &mut ExternalAuthConfig) {
        let base = self.public_origin.trim_end_matches('/');
        cfg.saml.acs_url = Some(format!("{base}/auth/saml/acs"));
        cfg.scim.scim_endpoint = Some(format!("{base}/scim/v2"));
    }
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
