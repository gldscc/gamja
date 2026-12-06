//! Live reloadable external authentication state (OIDC / SAML 2.0 / SCIM 2.0) on `Authority`.

use crate::{
    Authority,
    identity::Identity,
    oidc::{OidcConfig, WorkloadOidcConfig},
    saml::{SamlConfig, xml},
    scim::ScimConfig,
};
use contracts::{authz::MAX_PRINCIPAL_TAGS, ops::OidcDiscoveryTestResp};
use model::{Error, Result};
use std::sync::Arc;

/// Maximum number of arbitrary JWT claims captured into `Principal.claims` (`${gamja:claim/<name>}`).
pub const MAX_CLAIM_CAPTURE: usize = 16;

/// Snapshot of live external authentication providers held by [`Authority`].
#[derive(Clone, Default)]
pub struct ExternalAuthState {
    pub oidc: Option<OidcConfig>,
    pub saml: Option<SamlConfig>,
    pub scim: ScimConfig,
    pub admin_claim: Option<(String, String)>,
    pub workload_oidc: Vec<WorkloadOidcConfig>,
}

impl ExternalAuthState {
    pub fn validate(&self, allow_insecure_loopback: bool) -> Result<()> {
        if let Some(oidc) = &self.oidc {
            oidc.validate(allow_insecure_loopback)?;
        }
        WorkloadOidcConfig::validate_workload_list(&self.workload_oidc, allow_insecure_loopback)?;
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
            return Err(Error::InvalidArgument("invalid admin claim mapping".into()));
        }
        Ok(())
    }

    pub fn validate_claim_mappings(
        claim_to_tag: &std::collections::BTreeMap<String, String>,
        claim_capture: &[String],
    ) -> Result<()> {
        if claim_capture.len() > MAX_CLAIM_CAPTURE
            || claim_capture
                .iter()
                .any(|c| c.trim().is_empty() || c.len() > 128 || c.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_capture exceeds 16 entries or contains invalid key".into(),
            ));
        }
        if claim_to_tag.len() > MAX_PRINCIPAL_TAGS
            || claim_to_tag.iter().any(|(k, v)| {
                k.trim().is_empty()
                    || k.len() > 128
                    || k.chars().any(char::is_control)
                    || v.trim().is_empty()
                    || v.len() > 128
                    || v.chars().any(char::is_control)
            })
        {
            return Err(Error::InvalidArgument(
                "external_auth.claim_to_tag contains invalid mapping".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn has_configured_oidc_issuer(&self, issuer: &str) -> bool {
        self.oidc.as_ref().is_some_and(|o| o.issuer == issuer)
            || self.workload_oidc.iter().any(|w| w.issuer == issuer)
    }
}

impl Authority {
    /// Borrow the active external auth configuration without incrementing its `Arc` refcount.
    pub fn with_external_auth<R>(&self, f: impl FnOnce(&ExternalAuthState) -> R) -> R {
        let guard = self.external_auth.load();
        f(guard.as_ref())
    }

    /// Return a wait-free clone of the current external auth configuration.
    pub fn active_external_auth(&self) -> Arc<ExternalAuthState> {
        self.external_auth.load_full()
    }

    /// Validate and atomically swap live OIDC/SAML/SCIM configuration without restarting.
    pub async fn reload_external_auth(&self, next: ExternalAuthState) -> Result<()> {
        next.validate(self.config.network.allow_insecure_loopback)?;
        self.oidc_client.clear_caches().await;
        self.external_auth.store(Arc::new(next));
        Ok(())
    }

    /// Safely fetch and validate `{issuer_url}/.well-known/openid-configuration`.
    pub async fn test_oidc_discovery(&self, issuer_url: &str) -> OidcDiscoveryTestResp {
        match self
            .oidc_client
            .probe_discovery(issuer_url, self.config.network.allow_insecure_loopback)
            .await
        {
            Ok(doc) => OidcDiscoveryTestResp {
                ok: true,
                issuer: Some(doc.issuer),
                authorization_endpoint: doc.authorization_endpoint,
                token_endpoint: doc.token_endpoint,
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
            .fetch_bounded_text(
                metadata_url,
                self.config.network.allow_insecure_loopback,
                64 * 1024,
            )
            .await?;
        parse_saml_idp_metadata_xml(
            &xml_body,
            sp_entity_id,
            self.config.network.allow_insecure_loopback,
        )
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
            "SAML metadata missing EntityDescriptor".into(),
        ))?
    };
    let entity_id = entity_desc
        .attr("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(
            "SAML metadata missing entityID".into(),
        ))?
        .to_owned();
    let idp_sso = find_descendant_local(entity_desc, "IDPSSODescriptor").ok_or(
        Error::InvalidArgument("SAML metadata missing IDPSSODescriptor".into()),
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
        "SAML metadata missing SingleSignOnService Location".into(),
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
            "SAML metadata missing X509Certificate".into(),
        ))?;

    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in cert_b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END CERTIFICATE-----\n");

    let mut core = crate::SamlCore::new(entity_id, sso_url);
    core.sp_entity_id = sp_entity_id.filter(|s| !s.trim().is_empty());
    let cfg = SamlConfig {
        core,
        idp_certificate_pem: pem,
        clock_skew_secs: 60,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        rbac,
        test_support::{MemState, loopback_cfg},
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn waitfree_external_auth_and_rbac_concurrent_swap_consistency() -> Result<()> {
        let authority = Authority::new(Arc::new(MemState::default()), loopback_cfg()).await?;
        assert!(!authority.has_rbac());

        let stop = Arc::new(AtomicBool::new(false));
        let (auth_ref, stop_ref) = (authority.clone(), stop.clone());
        let readers = std::thread::spawn(move || {
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| {
                        let mut seen = 0usize;
                        while !stop_ref.load(Ordering::Acquire) {
                            auth_ref.with_external_auth(|ext| {
                                if let Some((c, v)) = &ext.admin_claim {
                                    assert!(c == "role" && v.starts_with("gen-"));
                                    seen += 1;
                                }
                            });
                            auth_ref.with_rbac(|r| {
                                if let Some(p) = r {
                                    assert!(!p.revision().is_empty());
                                    seen += 1;
                                }
                            });
                        }
                        assert!(seen > 0);
                    });
                }
            });
        });

        for rev in 0..16 {
            let policy = Arc::new(rbac::Policy::new(rbac::Settings {
                scopes: vec!["groups".into()],
                default_role: Some(format!("role:reader-{rev}")),
                policy_csv: format!("p, role:reader-{rev}, objects, get, data/team/*, allow"),
            })?);
            authority.rbac_runtime.store(Some(policy));
            authority
                .reload_external_auth(ExternalAuthState {
                    scim: crate::scim::ScimConfig::new(),
                    admin_claim: Some(("role".into(), format!("gen-{rev}"))),
                    ..ExternalAuthState::default()
                })
                .await?;
        }
        stop.store(true, Ordering::Release);
        let _ = readers.join();
        assert_eq!(
            authority.with_external_auth(|e| e.admin_claim.clone()),
            Some(("role".into(), "gen-15".into()))
        );
        assert!(authority.has_rbac());
        Ok(())
    }
}
