#![forbid(unsafe_code)]
//! Canonical live External Auth (`OIDC / SAML 2.0 / SCIM 2.0`) configuration DTOs.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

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
        Ok(())
    }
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
}
