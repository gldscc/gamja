//! Live reloadable external authentication state (OIDC / SAML 2.0 / SCIM 2.0) on `Authority`.

use crate::{
    Authority,
    identity::Identity,
    oidc::OidcConfig,
    saml::{SamlConfig, xml},
    scim::ScimConfig,
};
use contracts::ops::OidcDiscoveryTestResp;
use model::{Error, Result};
use std::sync::Arc;

/// Snapshot of live external authentication providers held by [`Authority`].
#[derive(Clone, Default)]
pub struct ExternalAuthState {
    pub oidc: Option<OidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub admin_claim: Option<(String, String)>,
}

impl ExternalAuthState {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        if let Some(oidc) = &self.oidc {
            oidc.validate(allow_insecure_loopback)?;
        }
        if let Some(saml) = &self.saml {
            saml.validate(allow_insecure_loopback)?;
        }
        self.scim.validate()?;
        if let Some((claim, value)) = &self.admin_claim
            && (claim.trim().is_empty()
                || claim.len() > 128
                || claim.chars().any(char::is_control)
                || value.trim().is_empty()
                || value.len() > 256
                || value.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid admin claim mapping"));
        }
        Ok(())
    }
}

impl Authority {
    /// Return a wait-free clone of the current external auth configuration.
    pub fn active_external_auth(&self) -> Arc<ExternalAuthState> {
        self.external_auth
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Validate and atomically swap live OIDC/SAML/SCIM configuration without restarting.
    pub async fn reload_external_auth(&self, next: ExternalAuthState) -> Result<()> {
        next.validate(self.config.allow_insecure_loopback)?;
        self.oidc_client.clear_caches().await;
        *self
            .external_auth
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    /// Safely fetch and validate `{issuer_url}/.well-known/openid-configuration`.
    pub async fn test_oidc_discovery(&self, issuer_url: &str) -> OidcDiscoveryTestResp {
        match self
            .oidc_client
            .probe_discovery(issuer_url, self.config.allow_insecure_loopback)
            .await
        {
            Ok(doc) => OidcDiscoveryTestResp {
                ok: true,
                issuer: Some(doc.issuer),
                authorization_endpoint: Some(doc.authorization_endpoint),
                token_endpoint: Some(doc.token_endpoint),
                jwks_uri: Some(doc.jwks_uri),
                error: None,
            },
            Err(err) => OidcDiscoveryTestResp {
                ok: false,
                issuer: None,
                authorization_endpoint: None,
                token_endpoint: None,
                jwks_uri: None,
                error: Some(err),
            },
        }
    }

    /// Fetch and parse a remote SAML IdP metadata XML URL using bounded HTTP client checks.
    pub async fn fetch_saml_metadata(
        &self,
        metadata_url: &str,
        sp_entity_id: Option<String>,
    ) -> Result<SamlConfig> {
        let xml_body = self
            .oidc_client
            .fetch_bounded_text(metadata_url, self.config.allow_insecure_loopback, 64 * 1024)
            .await?;
        parse_saml_idp_metadata_xml(&xml_body, sp_entity_id, self.config.allow_insecure_loopback)
    }
}

/// Parse bounded SAML 2.0 IdP Metadata XML (`EntityDescriptor`) into a validated [`SamlConfig`].
pub fn parse_saml_idp_metadata_xml(
    raw_xml: &str,
    sp_entity_id: Option<String>,
    allow_http: bool,
) -> Result<SamlConfig> {
    let root = xml::parse_xml(raw_xml)?;
    let entity_desc = if root.local == "EntityDescriptor" {
        &root
    } else {
        find_descendant_local(&root, "EntityDescriptor").ok_or(Error::InvalidArgument(
            "SAML metadata missing EntityDescriptor",
        ))?
    };
    let entity_id = entity_desc
        .attr("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument("SAML metadata missing entityID"))?
        .to_owned();
    let idp_sso = find_descendant_local(entity_desc, "IDPSSODescriptor").ok_or(
        Error::InvalidArgument("SAML metadata missing IDPSSODescriptor"),
    )?;

    let mut sso_url: Option<String> = None;
    for el in idp_sso.children_elements() {
        if el.local == "SingleSignOnService"
            && let Some(loc) = el.attr("Location").map(str::trim).filter(|s| !s.is_empty())
        {
            let binding = el.attr("Binding").unwrap_or("");
            if binding.contains("HTTP-Redirect") || sso_url.is_none() {
                sso_url = Some(loc.to_owned());
                if binding.contains("HTTP-Redirect") {
                    break;
                }
            }
        }
    }
    let sso_url = sso_url.ok_or(Error::InvalidArgument(
        "SAML metadata missing SingleSignOnService Location",
    ))?;

    let cert_b64 = find_descendant_local(idp_sso, "X509Certificate")
        .map(|el| el.text())
        .map(|t| {
            t.chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(
            "SAML metadata missing X509Certificate",
        ))?;

    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in cert_b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");

    let cfg = SamlConfig {
        entity_id,
        sso_url,
        sp_entity_id: sp_entity_id.filter(|s| !s.trim().is_empty()),
        idp_certificate_pem: pem,
        groups_attribute: "groups".into(),
        roles_attribute: "roles".into(),
        email_attribute: "email".into(),
        name_attribute: "displayName".into(),
        clock_skew_secs: 60,
        label: None,
    };
    cfg.validate(allow_http)?;
    Ok(cfg)
}

fn find_descendant_local<'a>(root: &'a xml::Element, local: &str) -> Option<&'a xml::Element> {
    for child in root.children_elements() {
        if child.local == local {
            return Some(child);
        }
        if let Some(found) = find_descendant_local(child, local) {
            return Some(found);
        }
    }
    None
}

pub(crate) fn matches_admin_claim(
    identity: &Identity,
    admin_claim: Option<&(String, String)>,
) -> bool {
    let Some((claim, expected)) = admin_claim else {
        return false;
    };
    if claim.is_empty() || expected.is_empty() {
        return false;
    }
    match claim.as_str() {
        "groups" => identity.groups.iter().any(|g| g == expected),
        "roles" => identity.roles.iter().any(|r| r == expected),
        "sub" => identity.subject == expected.as_str(),
        "email" => identity.email.as_deref() == Some(expected.as_str()),
        other => identity
            .claims
            .get(other)
            .is_some_and(|vals| vals.iter().any(|v| v == expected)),
    }
}
