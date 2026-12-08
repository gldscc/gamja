#![forbid(unsafe_code)]
//! Canonical live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) configuration DTOs.

use crate::secret::SecretString;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fmt};

/// Maximum number of configured Workload OIDC / JWT federated issuers.
pub const MAX_WORKLOAD_OIDC_ISSUERS: usize = 16;

const MAX_WORKLOAD_OIDC_AUDIENCES: usize = 16;
const MAX_WORKLOAD_OIDC_ALGORITHMS: usize = 8;

/// Federated Workload OIDC / JWT issuer configuration for STS `AssumeRoleWithWebIdentity`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadOidcIssuerConfig {
    pub name: String,
    pub issuer_url: String,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub allowed_algorithms: Vec<String>,
    #[serde(default)]
    pub jwks_uri_override: Option<String>,
    #[serde(default)]
    pub enabled: bool,
}

impl WorkloadOidcIssuerConfig {
    /// Return a trimmed copy with blank `jwks_uri_override` collapsed to `None`.
    pub fn normalized(&self) -> Self {
        Self {
            name: self.name.trim().to_owned(),
            issuer_url: self.issuer_url.trim().to_owned(),
            audiences: self.audiences.iter().map(|a| a.trim().to_owned()).collect(),
            allowed_algorithms: self.allowed_algorithms.clone(),
            jwks_uri_override: self
                .jwks_uri_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            enabled: self.enabled,
        }
    }
}

/// Supported OIDC provider presets for console configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OidcPreset {
    #[default]
    Custom,
    Okta,
    Google,
    Entra,
    Keycloak,
}

impl OidcPreset {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Okta => "okta",
            Self::Google => "google",
            Self::Entra => "entra",
            Self::Keycloak => "keycloak",
        }
    }
}

impl fmt::Display for OidcPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Publicly inspectable OIDC configuration (client secret is always masked).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcExternalAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub preset: OidcPreset,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret_masked: Option<String>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

/// Publicly inspectable SAML 2.0 SP/IdP configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlExternalAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub idp_metadata_url: Option<String>,
    #[serde(default)]
    pub idp_metadata_xml: Option<String>,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    #[serde(default)]
    pub acs_url: Option<String>,
}

/// Publicly inspectable SCIM 2.0 provisioning configuration (bearer token always masked).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimExternalAuthConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub token_masked: Option<String>,
    #[serde(default)]
    pub scim_endpoint: Option<String>,
}

/// Combined live External Auth configuration returned by Controller and Console Admin APIs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthConfig {
    #[serde(default)]
    pub oidc: OidcExternalAuthConfig,
    #[serde(default)]
    pub saml: SamlExternalAuthConfig,
    #[serde(default)]
    pub scim: ScimExternalAuthConfig,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

/// Internal runtime External Auth snapshot returned strictly to `PeerRole::Console`
/// over mTLS (`GET /v1/ctrl/ops/auth/runtime`).
///
/// Carries the full persisted [`ExternalAuthConfig`] alongside unmasked runtime secrets
/// (`oidc_client_secret`, `scim_static_bearer_token`) redacted in `Debug` and zeroized on `Drop`.
/// Browser-facing Console APIs MUST NEVER expose this type; always use [`ExternalAuthConfig`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthRuntimeConfig {
    #[serde(default)]
    pub config: ExternalAuthConfig,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub oidc_client_secret: Option<SecretString>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub scim_static_bearer_token: Option<SecretString>,
}

impl ExternalAuthRuntimeConfig {
    /// Return the strictly masked browser-safe [`ExternalAuthConfig`] view.
    pub fn masked(&self) -> ExternalAuthConfig {
        self.config.clone()
    }

    /// Return `true` when Controller has never persisted an external-auth revision
    /// and carries no enabled providers or runtime secrets.
    pub fn is_uninitialized(&self) -> bool {
        self.config.updated_at_ms == 0
            && !self.config.oidc.enabled
            && !self.config.saml.enabled
            && !self.config.scim.enabled
            && self.config.workload_oidc_issuers.is_empty()
            && self.oidc_client_secret.is_none()
            && self.scim_static_bearer_token.is_none()
    }
}

/// Upsert payload for OIDC; `client_secret` is zeroized on drop and left untouched when `None`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcExternalAuthUpsertReq {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub preset: OidcPreset,
    #[serde(default)]
    pub issuer_url: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default, serialize_with = "crate::secret::serialize_option_exposed")]
    pub client_secret: Option<SecretString>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

/// Upsert payload for SAML 2.0 configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlExternalAuthUpsertReq {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub idp_metadata_url: Option<String>,
    #[serde(default)]
    pub idp_metadata_xml: Option<String>,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
}

/// Upsert payload for SCIM 2.0 configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimExternalAuthUpsertReq {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::secret::serialize_option_exposed"
    )]
    pub static_bearer_token: Option<SecretString>,
}

/// Combined upsert payload for `PUT /console/api/admin/auth/config` and `/v1/ctrl/ops/auth/upsert`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAuthUpsertReq {
    #[serde(default)]
    pub oidc: OidcExternalAuthUpsertReq,
    #[serde(default)]
    pub saml: SamlExternalAuthUpsertReq,
    #[serde(default)]
    pub scim: ScimExternalAuthUpsertReq,
    #[serde(default)]
    pub workload_oidc_issuers: Vec<WorkloadOidcIssuerConfig>,
}

impl ExternalAuthUpsertReq {
    pub fn validate(&self) -> Result<()> {
        validate_http_url_opt(&self.oidc.issuer_url, self.oidc.enabled, "OIDC issuer_url")?;
        if self.oidc.client_id.len() > 256
            || (self.oidc.enabled && self.oidc.client_id.trim().is_empty())
        {
            return Err(Error::InvalidArgument("invalid OIDC client_id".into()));
        }
        if let Some(secret) = &self.oidc.client_secret
            && secret.len() > 1024
        {
            return Err(Error::InvalidArgument(
                "OIDC client_secret exceeds 1024 bytes".into(),
            ));
        }
        if self.oidc.admin_claim.len() > 128
            || self.oidc.admin_claim.chars().any(char::is_control)
            || self.oidc.admin_value.len() > 256
            || self.oidc.admin_value.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "invalid OIDC admin claim mapping".into(),
            ));
        }
        if let Some(url) = &self.saml.idp_metadata_url {
            validate_http_url_opt(url, false, "SAML idp_metadata_url")?;
        }
        if let Some(xml) = &self.saml.idp_metadata_xml
            && xml.len() > 64 * 1024
        {
            return Err(Error::InvalidArgument(
                "SAML idp_metadata_xml exceeds 64 KiB".into(),
            ));
        }
        if let Some(sp) = &self.saml.sp_entity_id
            && (sp.len() > 2048 || sp.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid SAML sp_entity_id".into()));
        }
        if self.saml.enabled {
            let has_url = self
                .saml
                .idp_metadata_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty());
            let has_xml = self
                .saml
                .idp_metadata_xml
                .as_deref()
                .is_some_and(|x| !x.trim().is_empty());
            if !has_url && !has_xml {
                return Err(Error::InvalidArgument(
                    "enabled SAML requires idp_metadata_url or idp_metadata_xml".into(),
                ));
            }
        }
        if let Some(tok) = &self.scim.static_bearer_token {
            let raw = tok.expose_secret();
            if !raw.is_empty()
                && (raw.len() < 16 || raw.len() > 256 || raw.chars().any(char::is_control))
            {
                return Err(Error::InvalidArgument(
                    "SCIM static_bearer_token must be 16..=256 non-control bytes".into(),
                ));
            }
        }
        validate_workload_oidc_issuers(&self.workload_oidc_issuers)?;
        Ok(())
    }
}

fn validate_workload_oidc_issuers(issuers: &[WorkloadOidcIssuerConfig]) -> Result<()> {
    if issuers.len() > MAX_WORKLOAD_OIDC_ISSUERS {
        return Err(Error::InvalidArgument(
            "workload_oidc_issuers exceeds maximum count".into(),
        ));
    }
    let mut seen_names = HashSet::with_capacity(issuers.len());
    let mut seen_urls = HashSet::with_capacity(issuers.len());
    for issuer in issuers {
        let trimmed_name = issuer.name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.len() > 64
            || issuer.name.len() > 128
            || issuer.name.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer name".into(),
            ));
        }
        if !seen_names.insert(trimmed_name.to_lowercase()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer name".into(),
            ));
        }

        validate_workload_http_url(&issuer.issuer_url, true, "invalid workload OIDC issuer_url")?;
        if !seen_urls.insert(issuer.issuer_url.trim()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer_url".into(),
            ));
        }

        if issuer.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (issuer.enabled && issuer.audiences.is_empty())
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences".into(),
            ));
        }
        for aud in &issuer.audiences {
            let trimmed_aud = aud.trim();
            if trimmed_aud.is_empty()
                || trimmed_aud.len() > 256
                || aud.len() > 512
                || aud.chars().any(char::is_control)
            {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC audience".into(),
                ));
            }
        }

        if issuer.allowed_algorithms.len() > MAX_WORKLOAD_OIDC_ALGORITHMS {
            return Err(Error::InvalidArgument(
                "workload OIDC allowed_algorithms exceeds maximum count".into(),
            ));
        }
        for alg in &issuer.allowed_algorithms {
            if !matches!(
                alg.as_str(),
                "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"
            ) {
                return Err(Error::InvalidArgument(
                    "unsupported workload OIDC allowed algorithm".into(),
                ));
            }
        }

        if let Some(jwks) = &issuer.jwks_uri_override {
            validate_workload_http_url(jwks, false, "invalid workload OIDC jwks_uri_override")?;
        }
    }
    Ok(())
}

fn validate_workload_http_url(raw: &str, required: bool, label: &'static str) -> Result<()> {
    if raw.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(label.into()));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label.into()))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument(label.into()));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(Error::InvalidArgument(label.into()))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.starts_with(':') || authority.ends_with('@') {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

fn validate_http_url_opt(raw: &str, required: bool, label: &'static str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label.into()))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048
        || trimmed.chars().any(char::is_control)
        || (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
    {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

/// Request payload for `POST /console/api/admin/auth/oidc/test`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcDiscoveryTestReq {
    pub issuer_url: String,
}

impl OidcDiscoveryTestReq {
    pub fn validate(&self) -> Result<()> {
        validate_http_url_opt(&self.issuer_url, true, "OIDC issuer_url")
    }
}

/// Response payload for `POST /console/api/admin/auth/oidc/test`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcDiscoveryTestResp {
    pub ok: bool,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

/// Response payload for `POST /console/api/admin/auth/scim/rotate` and `/v1/ctrl/ops/auth/scim/rotate`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimRotateTokenResp {
    pub token: String,
    pub token_masked: String,
}

impl fmt::Debug for ScimRotateTokenResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimRotateTokenResp")
            .field("token", &"[REDACTED]")
            .field("token_masked", &self.token_masked)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer(i: usize) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            name: format!("issuer-{i}"),
            issuer_url: format!("https://issuer-{i}.example.com"),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
            jwks_uri_override: None,
            enabled: true,
        }
    }

    fn req_with(items: Vec<WorkloadOidcIssuerConfig>) -> ExternalAuthUpsertReq {
        ExternalAuthUpsertReq {
            workload_oidc_issuers: items,
            ..Default::default()
        }
    }

    #[test]
    fn external_auth_validation_redaction_and_legacy_compat() {
        let mut req = ExternalAuthUpsertReq::default();
        assert!(req.validate().is_ok());
        req.oidc.enabled = true;
        assert!(req.validate().is_err());
        req.oidc.issuer_url = "https://idp.example.com".into();
        req.oidc.client_id = "gamja-console".into();
        req.oidc.client_secret = Some("super-secret-value-1234".into());
        assert!(req.validate().is_ok() && !format!("{req:?}").contains("super-secret-value-1234"));
        req.saml.enabled = true;
        assert!(req.validate().is_err());
        req.saml.idp_metadata_url = Some("https://idp.example.com/saml/metadata".into());
        assert!(req.validate().is_ok());

        let cfg: ExternalAuthConfig = serde_json::from_str(
            r#"{"oidc":{"enabled":false},"saml":{"enabled":false},"scim":{"enabled":false},"updated_at_ms":42}"#,
        )
        .unwrap();
        assert!(cfg.workload_oidc_issuers.is_empty() && cfg.updated_at_ms == 42);
        let lreq: ExternalAuthUpsertReq = serde_json::from_str(
            r#"{"oidc":{"enabled":false},"saml":{"enabled":false},"scim":{"enabled":false}}"#,
        )
        .unwrap();
        assert!(lreq.workload_oidc_issuers.is_empty() && lreq.validate().is_ok());

        let empty_runtime = ExternalAuthRuntimeConfig::default();
        assert!(empty_runtime.is_uninitialized());

        let runtime = ExternalAuthRuntimeConfig {
            config: cfg,
            oidc_client_secret: Some(SecretString::new("oidc-runtime-secret-9876")),
            scim_static_bearer_token: Some(SecretString::new("scim_runtime_token_5432")),
        };
        assert!(!runtime.is_uninitialized());
        let dbg = format!("{runtime:?}");
        assert!(
            !dbg.contains("oidc-runtime-secret-9876") && !dbg.contains("scim_runtime_token_5432")
        );
        let wire = serde_json::to_string(&runtime).unwrap();
        assert!(
            wire.contains("oidc-runtime-secret-9876") && wire.contains("scim_runtime_token_5432")
        );
        let decoded: ExternalAuthRuntimeConfig = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, runtime);
        let masked_json = serde_json::to_string(&runtime.masked()).unwrap();
        assert!(
            !masked_json.contains("oidc-runtime-secret-9876")
                && !masked_json.contains("scim_runtime_token_5432")
        );
    }

    #[test]
    fn workload_oidc_issuer_validation_enforces_limits_uniqueness_and_formats() {
        let mut max_req = req_with((0..MAX_WORKLOAD_OIDC_ISSUERS).map(issuer).collect());
        assert!(max_req.validate().is_ok());
        max_req
            .workload_oidc_issuers
            .push(issuer(MAX_WORKLOAD_OIDC_ISSUERS));
        assert!(max_req.validate().is_err());

        for mutate_second in [
            (|s: &mut WorkloadOidcIssuerConfig| s.name = "  ISSUER-0 ".into())
                as fn(&mut WorkloadOidcIssuerConfig),
            |s| s.issuer_url = " https://issuer-0.example.com ".into(),
        ] {
            let mut second = issuer(1);
            mutate_second(&mut second);
            assert!(req_with(vec![issuer(0), second]).validate().is_err());
        }

        for bad_url in [
            "",
            "   ",
            "ftp://issuer.example.com",
            "https://",
            "https://bad host.example.com",
            "https://issuer.example.com/\npath",
        ] {
            let mut it = issuer(0);
            it.issuer_url = bad_url.into();
            assert!(req_with(vec![it]).validate().is_err());
        }

        let mut all_algs = issuer(0);
        all_algs.allowed_algorithms = ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"]
            .map(Into::into)
            .to_vec();
        assert!(req_with(vec![all_algs]).validate().is_ok());
        for bad_alg in ["HS256", "none", "rs256", "PS256"] {
            let mut it = issuer(0);
            it.allowed_algorithms = vec![bad_alg.into()];
            assert!(req_with(vec![it]).validate().is_err());
        }

        for bad_mutate in [
            (|it: &mut WorkloadOidcIssuerConfig| it.name = "k8s\0sa".into())
                as fn(&mut WorkloadOidcIssuerConfig),
            |it| it.name = "a".repeat(65),
            |it| {
                it.audiences.clear();
                it.enabled = true;
            },
            |it| {
                it.enabled = false;
                it.audiences = vec!["aud\tbad".into()];
            },
            |it| it.jwks_uri_override = Some("not-a-url".into()),
        ] {
            let mut it = issuer(0);
            bad_mutate(&mut it);
            assert!(req_with(vec![it]).validate().is_err());
        }

        let mut disabled_empty = issuer(0);
        disabled_empty.audiences.clear();
        disabled_empty.enabled = false;
        assert!(req_with(vec![disabled_empty]).validate().is_ok());

        let mut blank_jwks = issuer(0);
        blank_jwks.jwks_uri_override = Some("   ".into());
        assert_eq!(blank_jwks.normalized().jwks_uri_override, None);
        assert!(req_with(vec![blank_jwks.clone()]).validate().is_ok());
        blank_jwks.jwks_uri_override =
            Some("https://keys.example.com/.well-known/jwks.json".into());
        assert!(req_with(vec![blank_jwks]).validate().is_ok());
    }

    #[test]
    fn scim_upsert_static_token_is_optional_redacted_and_bounded() {
        let from_ui: ExternalAuthUpsertReq =
            serde_json::from_str(r#"{"scim":{"enabled":true}}"#).unwrap();
        assert!(from_ui.scim.enabled);
        assert!(from_ui.scim.static_bearer_token.is_none());
        assert!(from_ui.validate().is_ok());

        let mut with_tok = from_ui;
        with_tok.scim.static_bearer_token = Some(SecretString::new("scim_static_token_0123456789"));
        assert!(with_tok.validate().is_ok());
        assert!(
            !format!("{with_tok:?}").contains("scim_static_token_0123456789"),
            "Debug must redact SCIM static bearer token"
        );
        let wire = serde_json::to_string(&with_tok).unwrap();
        assert!(wire.contains("scim_static_token_0123456789"));

        let mut too_short = with_tok.clone();
        too_short.scim.static_bearer_token = Some(SecretString::new("short"));
        assert!(too_short.validate().is_err());

        let mut with_ctrl = with_tok;
        with_ctrl.scim.static_bearer_token =
            Some(SecretString::new("scim_token_with_\nnewline_1234"));
        assert!(with_ctrl.validate().is_err());
    }
}
