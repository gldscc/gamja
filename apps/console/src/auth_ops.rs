#![forbid(unsafe_code)]
//! Live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) Console admin service.
//!
//! Coordinates Controller Raft persistence (`/v1/ctrl/ops/auth/*`), safe OIDC discovery
//! probing, bounded SAML metadata parsing, SCIM token rotation, and live `Authority` reload.

use crate::shared::{now_ms, proxy_transport::ProxyTransport};
use auth::{
    Authority, ExternalAuthState, OidcConfig, ScimConfig, WorkloadOidcConfig,
    parse_saml_idp_metadata_xml,
};
use contracts::{
    events::mask_secret,
    ops::{
        ExternalAuthConfig, ExternalAuthUpsertReq, OidcDiscoveryTestReq, OidcDiscoveryTestResp,
        OidcExternalAuthConfig, OidcPreset, SamlExternalAuthConfig, ScimExternalAuthConfig,
        ScimRotateTokenResp, WorkloadOidcIssuerConfig,
    },
};
use model::{Error, Result};
use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
};
use transport::ControllerClient;
use zeroize::Zeroizing;

#[derive(Default)]
struct AuthRuntimeCache {
    fallback: ExternalAuthConfig,
    oidc_secret: Option<Zeroizing<String>>,
    scim_token: Option<Zeroizing<String>>,
}

/// Admin-only Console service managing live OIDC / SAML 2.0 / SCIM 2.0 settings.
pub struct ConsoleAuthService {
    authority: Arc<Authority>,
    controller: Option<ControllerClient>,
    public_origin: String,
    allow_insecure_loopback: bool,
    cache: Mutex<AuthRuntimeCache>,
}

impl ConsoleAuthService {
    pub fn new(
        authority: Arc<Authority>,
        controller: Option<ControllerClient>,
        public_origin: String,
        allow_insecure_loopback: bool,
    ) -> Self {
        let active = authority.active_external_auth();
        let oidc_secret = active.oidc.as_ref().and_then(|o| o.client_secret.clone());
        let scim_token = active.scim.static_bearer_token.clone();
        let fallback = build_config_from_authority(&active, &public_origin);
        Self {
            authority,
            controller,
            public_origin,
            allow_insecure_loopback,
            cache: Mutex::new(AuthRuntimeCache {
                fallback,
                oidc_secret,
                scim_token,
            }),
        }
    }

    pub async fn get_config(&self) -> Result<ExternalAuthConfig> {
        let mut cfg = if let Some(ctrl_cfg) = ProxyTransport::run_with_ctrl(
            self.controller.as_ref(),
            "auth config worker failed",
            |ctrl| ctrl.get_external_auth(),
        )
        .await?
        {
            ctrl_cfg
        } else {
            self.cache
                .lock()
                .map_err(|_| Error::ResourceExhausted("auth cache lock poisoned".into()))?
                .fallback
                .clone()
        };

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
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new);

        let (effective_secret, current_scim_token) = {
            let guard = self
                .cache
                .lock()
                .map_err(|_| Error::ResourceExhausted("auth cache lock poisoned".into()))?;
            (
                incoming_secret
                    .clone()
                    .or_else(|| guard.oidc_secret.clone()),
                guard.scim_token.clone(),
            )
        };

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

        // Restore incoming secret into request when forwarding to controller.
        let ctrl_req = ExternalAuthUpsertReq {
            oidc: contracts::ops::OidcExternalAuthUpsertReq {
                enabled: req.oidc.enabled,
                preset: req.oidc.preset,
                issuer_url: req.oidc.issuer_url.clone(),
                client_id: req.oidc.client_id.clone(),
                client_secret: incoming_secret.as_ref().map(|s| s.as_str().to_owned()),
                admin_claim: req.oidc.admin_claim.clone(),
                admin_value: req.oidc.admin_value.clone(),
            },
            saml: req.saml.clone(),
            scim: req.scim,
            workload_oidc_issuers: req.workload_oidc_issuers.clone(),
        };

        let (mut saved, fallback_update) = if let Some(ctrl_saved) = ProxyTransport::run_with_ctrl(
            self.controller.as_ref(),
            "auth upsert worker failed",
            move |ctrl| ctrl.upsert_external_auth(&ctrl_req),
        )
        .await?
        {
            (ctrl_saved, None)
        } else {
            let guard = self
                .cache
                .lock()
                .map_err(|_| Error::ResourceExhausted("auth cache lock poisoned".into()))?;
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
                    token_masked: guard.fallback.scim.token_masked.clone(),
                    scim_endpoint: None,
                },
                workload_oidc_issuers: req
                    .workload_oidc_issuers
                    .iter()
                    .map(WorkloadOidcIssuerConfig::normalized)
                    .collect(),
                updated_at_ms: now_ms(),
            };
            (cfg.clone(), Some(cfg))
        };

        self.authority.reload_external_auth(next_state).await?;
        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| Error::ResourceExhausted("auth cache lock poisoned".into()))?;
            guard.oidc_secret = effective_secret;
            if let Some(next_fallback) = fallback_update {
                guard.fallback = next_fallback;
            }
        }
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
        let resp = if let Some(ctrl_resp) = ProxyTransport::run_with_ctrl(
            self.controller.as_ref(),
            "scim rotate worker failed",
            |ctrl| ctrl.rotate_scim_token(),
        )
        .await?
        {
            ctrl_resp
        } else {
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(|e| Error::Backend(Box::new(e)))?;
            let mut tok = Zeroizing::new(String::with_capacity(69));
            tok.push_str("scim_");
            for b in raw.iter() {
                let _ = write!(&mut *tok, "{b:02x}");
            }
            let masked = mask_secret(&tok);
            ScimRotateTokenResp {
                token: tok.as_str().to_owned(),
                token_masked: masked,
            }
        };

        let new_token = Zeroizing::new(resp.token.clone());
        let mut next = (*self.authority.active_external_auth()).clone();
        next.scim.static_bearer_token = Some(new_token.clone());
        self.authority.reload_external_auth(next).await?;

        let mut guard = self
            .cache
            .lock()
            .map_err(|_| Error::ResourceExhausted("auth cache lock poisoned".into()))?;
        guard.scim_token = Some(new_token);
        guard.fallback.scim.token_masked = Some(resp.token_masked.clone());
        guard.fallback.updated_at_ms = now_ms();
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
                sp_entity_id: s.sp_entity_id.clone(),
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
    let parsed = url::Url::parse(raw)
        .map_err(|_| Error::InvalidArgument("invalid SAML idp_metadata_url"))?;
    let is_https = parsed.scheme() == "https";
    let is_loopback_http = allow_http
        && parsed.scheme() == "http"
        && parsed
            .host_str()
            .is_some_and(|h| h == "localhost" || h == "127.0.0.1" || h == "::1");
    if !is_https && !is_loopback_http {
        return Err(Error::InvalidArgument(
            "SAML idp_metadata_url requires https:// (or loopback http:// in dev)",
        ));
    }
    Ok(())
}

fn trim_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
    use model::ChunkId;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateStore for MemState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            let g = self
                .0
                .lock()
                .map_err(|_| Error::ResourceExhausted("mem lock".into()))?;
            Ok(g.get(key).cloned().map(Bytes::from))
        }

        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.0
                .lock()
                .map_err(|_| Error::ResourceExhausted("mem lock".into()))?
                .insert(key.to_owned(), value.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.0
                .lock()
                .map_err(|_| Error::ResourceExhausted("mem lock".into()))?
                .remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let g = self
                .0
                .lock()
                .map_err(|_| Error::ResourceExhausted("mem lock".into()))?;
            let mut keys: Vec<String> = g
                .keys()
                .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
                .take(limit + 1)
                .cloned()
                .collect();
            let next_cursor = if keys.len() > limit {
                keys.pop();
                keys.last().cloned()
            } else {
                None
            };
            Ok(StatePage { keys, next_cursor })
        }

        fn apply(&self, changes: &[StateMutation]) -> Result<()> {
            let mut g = self
                .0
                .lock()
                .map_err(|_| Error::ResourceExhausted("mem lock".into()))?;
            for c in changes {
                let current = g.get(&c.key);
                let ok = match c.condition {
                    StateCondition::Any => true,
                    StateCondition::Missing => current.is_none(),
                    StateCondition::Revision(rev) => {
                        current.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                    }
                };
                if !ok {
                    return Err(Error::Conflict("CAS".into()));
                }
            }
            for c in changes {
                match &c.value {
                    Some(v) => {
                        g.insert(c.key.clone(), v.clone());
                    }
                    None => {
                        g.remove(&c.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn workload_oidc_config_seeds_hot_reloads_and_preserves_across_scim_rotate() -> Result<()>
    {
        let mut cfg = auth::Config::new("https://console.example.test")?;
        cfg.workload_oidc = vec![WorkloadOidcConfig::new(
            "k8s-initial",
            "https://k8s-init.example.test",
            vec!["gamja-sts".into()],
        )];
        let authority = Authority::new(Arc::new(MemState::default()), cfg).await?;
        let svc = ConsoleAuthService::new(
            Arc::clone(&authority),
            None,
            "https://console.example.test".into(),
            false,
        );

        let initial = svc.get_config().await?;
        assert_eq!(initial.workload_oidc_issuers.len(), 1);
        assert_eq!(initial.workload_oidc_issuers[0].name, "k8s-initial");

        // Reject insecure http:// issuer when allow_insecure_loopback=false without clobbering active state.
        let bad_req = ExternalAuthUpsertReq {
            workload_oidc_issuers: vec![WorkloadOidcIssuerConfig {
                name: "bad-http".into(),
                issuer_url: "http://127.0.0.1:8088".into(),
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec![],
                jwks_uri_override: None,
                enabled: true,
            }],
            ..Default::default()
        };
        assert!(svc.upsert_config(bad_req).await.is_err());
        assert_eq!(authority.active_external_auth().workload_oidc.len(), 1);
        assert_eq!(
            authority.active_external_auth().workload_oidc[0].name,
            "k8s-initial"
        );

        // Hot-reload two issuers (one with jwks_uri_override, one disabled) while primary OIDC is off.
        let req = ExternalAuthUpsertReq {
            workload_oidc_issuers: vec![
                WorkloadOidcIssuerConfig {
                    name: " k8s-prod ".into(),
                    issuer_url: " https://kubernetes.default.svc.cluster.local ".into(),
                    audiences: vec![" gamja-sts ".into()],
                    allowed_algorithms: vec!["RS256".into(), "ES256".into()],
                    jwks_uri_override: Some(" https://10.96.0.1:443/openid/v1/jwks ".into()),
                    enabled: true,
                },
                WorkloadOidcIssuerConfig {
                    name: "k8s-staging".into(),
                    issuer_url: "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E".into(),
                    audiences: vec![],
                    allowed_algorithms: vec!["EdDSA".into()],
                    jwks_uri_override: Some("   ".into()),
                    enabled: false,
                },
            ],
            ..Default::default()
        };
        let saved = svc.upsert_config(req).await?;
        assert_eq!(saved.workload_oidc_issuers.len(), 2);
        assert_eq!(saved.workload_oidc_issuers[0].name, "k8s-prod");
        assert_eq!(
            saved.workload_oidc_issuers[0].jwks_uri_override.as_deref(),
            Some("https://10.96.0.1:443/openid/v1/jwks")
        );
        assert_eq!(saved.workload_oidc_issuers[1].jwks_uri_override, None);

        let active = authority.active_external_auth();
        assert_eq!(active.workload_oidc.len(), 2);
        assert_eq!(
            active.workload_oidc[0].audiences,
            vec!["gamja-sts".to_owned()]
        );
        assert!(!active.workload_oidc[1].enabled);

        // Rotating SCIM token must preserve workload OIDC state in both Authority and fallback config.
        let _ = svc.rotate_scim_token().await?;
        assert_eq!(authority.active_external_auth().workload_oidc.len(), 2);
        let after_rotate = svc.get_config().await?;
        assert_eq!(after_rotate.workload_oidc_issuers.len(), 2);

        // Clearing workload_oidc_issuers must persist empty list and not revert to startup config.
        let cleared = svc.upsert_config(ExternalAuthUpsertReq::default()).await?;
        assert!(cleared.workload_oidc_issuers.is_empty());
        assert!(authority.active_external_auth().workload_oidc.is_empty());
        assert!(svc.get_config().await?.workload_oidc_issuers.is_empty());
        Ok(())
    }
}
