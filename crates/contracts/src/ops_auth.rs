#![forbid(unsafe_code)]
//! Canonical live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) configuration DTOs.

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

/// Upsert payload for OIDC; `client_secret` is zeroized on drop and left untouched when `None`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub admin_claim: String,
    #[serde(default)]
    pub admin_value: String,
}

impl fmt::Debug for OidcExternalAuthUpsertReq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcExternalAuthUpsertReq")
            .field("enabled", &self.enabled)
            .field("preset", &self.preset)
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("admin_claim", &self.admin_claim)
            .field("admin_value", &self.admin_value)
            .finish()
    }
}

impl Drop for OidcExternalAuthUpsertReq {
    fn drop(&mut self) {
        if let Some(secret) = self.client_secret.as_mut()
            && !secret.is_empty()
        {
            let zeros = "\0".repeat(secret.len());
            secret.replace_range(.., &zeros);
            secret.clear();
        }
    }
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
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimExternalAuthUpsertReq {
    #[serde(default)]
    pub enabled: bool,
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
            return Err(Error::InvalidArgument("invalid OIDC client_id"));
        }
        if let Some(secret) = &self.oidc.client_secret
            && secret.len() > 1024
        {
            return Err(Error::InvalidArgument(
                "OIDC client_secret exceeds 1024 bytes",
            ));
        }
        if self.oidc.admin_claim.len() > 128
            || self.oidc.admin_claim.chars().any(char::is_control)
            || self.oidc.admin_value.len() > 256
            || self.oidc.admin_value.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument("invalid OIDC admin claim mapping"));
        }
        if let Some(url) = &self.saml.idp_metadata_url {
            validate_http_url_opt(url, false, "SAML idp_metadata_url")?;
        }
        if let Some(xml) = &self.saml.idp_metadata_xml
            && xml.len() > 64 * 1024
        {
            return Err(Error::InvalidArgument(
                "SAML idp_metadata_xml exceeds 64 KiB",
            ));
        }
        if let Some(sp) = &self.saml.sp_entity_id
            && (sp.len() > 2048 || sp.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid SAML sp_entity_id"));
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
                    "enabled SAML requires idp_metadata_url or idp_metadata_xml",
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
            "workload_oidc_issuers exceeds maximum count",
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
            return Err(Error::InvalidArgument("invalid workload OIDC issuer name"));
        }
        if !seen_names.insert(trimmed_name.to_lowercase()) {
            return Err(Error::InvalidArgument(
                "duplicate workload OIDC issuer name",
            ));
        }

        validate_workload_http_url(&issuer.issuer_url, true, "invalid workload OIDC issuer_url")?;
        if !seen_urls.insert(issuer.issuer_url.trim()) {
            return Err(Error::InvalidArgument("duplicate workload OIDC issuer_url"));
        }

        if issuer.audiences.len() > MAX_WORKLOAD_OIDC_AUDIENCES
            || (issuer.enabled && issuer.audiences.is_empty())
        {
            return Err(Error::InvalidArgument(
                "invalid workload OIDC issuer audiences",
            ));
        }
        for aud in &issuer.audiences {
            let trimmed_aud = aud.trim();
            if trimmed_aud.is_empty()
                || trimmed_aud.len() > 256
                || aud.len() > 512
                || aud.chars().any(char::is_control)
            {
                return Err(Error::InvalidArgument("invalid workload OIDC audience"));
            }
        }

        if issuer.allowed_algorithms.len() > MAX_WORKLOAD_OIDC_ALGORITHMS {
            return Err(Error::InvalidArgument(
                "workload OIDC allowed_algorithms exceeds maximum count",
            ));
        }
        for alg in &issuer.allowed_algorithms {
            if !matches!(
                alg.as_str(),
                "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "EdDSA"
            ) {
                return Err(Error::InvalidArgument(
                    "unsupported workload OIDC allowed algorithm",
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
        return Err(Error::InvalidArgument(label));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048 || trimmed.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument(label));
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(Error::InvalidArgument(label))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.starts_with(':') || authority.ends_with('@') {
        return Err(Error::InvalidArgument(label));
    }
    Ok(())
}

fn validate_http_url_opt(raw: &str, required: bool, label: &'static str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return if required {
            Err(Error::InvalidArgument(label))
        } else {
            Ok(())
        };
    }
    if trimmed.len() > 2048
        || trimmed.chars().any(char::is_control)
        || (!trimmed.starts_with("https://") && !trimmed.starts_with("http://"))
    {
        return Err(Error::InvalidArgument(label));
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

    #[test]
    fn external_auth_validation_and_secret_redaction() {
        let mut req = ExternalAuthUpsertReq::default();
        assert!(req.validate().is_ok());

        req.oidc.enabled = true;
        assert!(req.validate().is_err());

        req.oidc.issuer_url = "https://idp.example.com".into();
        req.oidc.client_id = "gamja-console".into();
        req.oidc.client_secret = Some("super-secret-value-1234".into());
        assert!(req.validate().is_ok());
        assert!(!format!("{req:?}").contains("super-secret-value-1234"));

        req.saml.enabled = true;
        assert!(req.validate().is_err());
        req.saml.idp_metadata_url = Some("https://idp.example.com/saml/metadata".into());
        assert!(req.validate().is_ok());
    }

    fn sample_workload_issuer(idx: usize) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            name: format!("issuer-{idx}"),
            issuer_url: format!("https://issuer-{idx}.example.com"),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
            jwks_uri_override: None,
            enabled: true,
        }
    }

    #[test]
    fn external_auth_legacy_json_backwards_compatible() {
        let legacy_cfg_json = r#"{
            "oidc": {"enabled": false},
            "saml": {"enabled": false},
            "scim": {"enabled": false},
            "updated_at_ms": 42
        }"#;
        let cfg: ExternalAuthConfig = serde_json::from_str(legacy_cfg_json).unwrap();
        assert!(cfg.workload_oidc_issuers.is_empty());
        assert_eq!(cfg.updated_at_ms, 42);

        let legacy_req_json = r#"{
            "oidc": {"enabled": false},
            "saml": {"enabled": false},
            "scim": {"enabled": false}
        }"#;
        let req: ExternalAuthUpsertReq = serde_json::from_str(legacy_req_json).unwrap();
        assert!(req.workload_oidc_issuers.is_empty());
        assert!(req.validate().is_ok());
    }

    #[test]
    fn workload_oidc_issuer_validation_enforces_limits_uniqueness_and_formats() {
        let mut req = ExternalAuthUpsertReq {
            workload_oidc_issuers: (0..MAX_WORKLOAD_OIDC_ISSUERS)
                .map(sample_workload_issuer)
                .collect(),
            ..Default::default()
        };
        assert!(req.validate().is_ok());

        req.workload_oidc_issuers
            .push(sample_workload_issuer(MAX_WORKLOAD_OIDC_ISSUERS));
        assert!(req.validate().is_err());

        // Duplicate name (case-insensitive / trimmed) rejected.
        let mut dup_name = ExternalAuthUpsertReq::default();
        dup_name
            .workload_oidc_issuers
            .push(sample_workload_issuer(0));
        let mut second = sample_workload_issuer(1);
        second.name = "  ISSUER-0 ".into();
        dup_name.workload_oidc_issuers.push(second);
        assert!(dup_name.validate().is_err());

        // Duplicate issuer_url (trimmed) rejected.
        let mut dup_url = ExternalAuthUpsertReq::default();
        dup_url
            .workload_oidc_issuers
            .push(sample_workload_issuer(0));
        let mut second_url = sample_workload_issuer(1);
        second_url.issuer_url = " https://issuer-0.example.com ".into();
        dup_url.workload_oidc_issuers.push(second_url);
        assert!(dup_url.validate().is_err());

        // Invalid URLs rejected.
        for bad_url in [
            "",
            "   ",
            "ftp://issuer.example.com",
            "https://",
            "https://bad host.example.com",
            "https://issuer.example.com/\npath",
        ] {
            let mut bad_req = ExternalAuthUpsertReq::default();
            let mut item = sample_workload_issuer(0);
            item.issuer_url = bad_url.into();
            bad_req.workload_oidc_issuers.push(item);
            assert!(
                bad_req.validate().is_err(),
                "expected issuer_url {bad_url:?} to fail"
            );
        }

        // Control characters in name or audience rejected.
        let mut ctrl_name = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.name = "k8s\0sa".into();
        ctrl_name.workload_oidc_issuers.push(item);
        assert!(ctrl_name.validate().is_err());

        let mut long_name = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.name = "a".repeat(65);
        long_name.workload_oidc_issuers.push(item);
        assert!(long_name.validate().is_err());

        // Unsupported algorithms rejected; all 6 supported algorithms accepted.
        let mut all_algs = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.allowed_algorithms = vec![
            "RS256".into(),
            "RS384".into(),
            "RS512".into(),
            "ES256".into(),
            "ES384".into(),
            "EdDSA".into(),
        ];
        all_algs.workload_oidc_issuers.push(item);
        assert!(all_algs.validate().is_ok());

        for bad_alg in ["HS256", "none", "rs256", "PS256"] {
            let mut bad = ExternalAuthUpsertReq::default();
            let mut item = sample_workload_issuer(0);
            item.allowed_algorithms = vec![bad_alg.into()];
            bad.workload_oidc_issuers.push(item);
            assert!(bad.validate().is_err());
        }

        // Empty audiences rejected when enabled=true, allowed when enabled=false.
        let mut empty_aud_enabled = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.audiences.clear();
        item.enabled = true;
        empty_aud_enabled.workload_oidc_issuers.push(item);
        assert!(empty_aud_enabled.validate().is_err());

        let mut empty_aud_disabled = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.audiences.clear();
        item.enabled = false;
        empty_aud_disabled.workload_oidc_issuers.push(item);
        assert!(empty_aud_disabled.validate().is_ok());

        // Disabled issuer still validates invalid audience entry.
        let mut bad_aud_disabled = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.enabled = false;
        item.audiences = vec!["aud\tbad".into()];
        bad_aud_disabled.workload_oidc_issuers.push(item);
        assert!(bad_aud_disabled.validate().is_err());

        // jwks_uri_override allows None or blank Some(""), validates non-blank URL.
        let mut jwks_req = ExternalAuthUpsertReq::default();
        let mut item = sample_workload_issuer(0);
        item.jwks_uri_override = Some("   ".into());
        assert_eq!(item.normalized().jwks_uri_override, None);
        jwks_req.workload_oidc_issuers.push(item);
        assert!(jwks_req.validate().is_ok());

        jwks_req.workload_oidc_issuers[0].jwks_uri_override =
            Some("https://keys.example.com/.well-known/jwks.json".into());
        assert!(jwks_req.validate().is_ok());

        jwks_req.workload_oidc_issuers[0].jwks_uri_override = Some("not-a-url".into());
        assert!(jwks_req.validate().is_err());
    }
}
