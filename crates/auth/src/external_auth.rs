//! Live reloadable external authentication state (OIDC / SAML 2.0 / SCIM 2.0) on `Authority`.

use crate::{
    Authority,
    identity::Identity,
    oidc::{OidcConfig, WorkloadOidcConfig},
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
            return Err(Error::InvalidArgument("invalid admin claim mapping"));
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
        next.validate(self.config.allow_insecure_loopback)?;
        self.oidc_client.clear_caches().await;
        self.external_auth.store(Arc::new(next));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, rbac};
    use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
    use model::{ChunkId, MutexExt};
    use std::{
        collections::BTreeMap,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    #[derive(Default)]
    struct MemoryStore(Mutex<BTreeMap<String, Vec<u8>>>);

    impl StateStore for MemoryStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            Ok(self.0.lock_or_recover().get(key).cloned().map(Into::into))
        }

        fn save(&self, key: &str, value: &[u8]) -> Result<()> {
            self.0.lock_or_recover().insert(key.into(), value.into());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.0.lock_or_recover().remove(key);
            Ok(())
        }

        fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
            let data = self.0.lock_or_recover();
            let mut keys: Vec<_> = data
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
            let mut data = self.0.lock_or_recover();
            for change in changes {
                let current = data.get(&change.key);
                let ok = match change.condition {
                    StateCondition::Any => true,
                    StateCondition::Missing => current.is_none(),
                    StateCondition::Revision(rev) => {
                        current.is_some_and(|val| ChunkId::from_bytes(val) == rev)
                    }
                };
                if !ok {
                    return Err(Error::Conflict("CAS".into()));
                }
            }
            for change in changes {
                match &change.value {
                    Some(v) => {
                        data.insert(change.key.clone(), v.clone());
                    }
                    None => {
                        data.remove(&change.key);
                    }
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn waitfree_external_auth_and_rbac_concurrent_swap_consistency() -> Result<()> {
        let mut cfg = Config::new("http://127.0.0.1:39001")?;
        cfg.allow_insecure_loopback = true;
        let authority = Authority::new(Arc::new(MemoryStore::default()), cfg).await?;
        assert!(!authority.has_rbac());

        let stop = Arc::new(AtomicBool::new(false));
        let auth_ref = authority.clone();
        let stop_ref = stop.clone();

        let readers = std::thread::spawn(move || {
            std::thread::scope(|scope| {
                for _ in 0..4 {
                    scope.spawn(|| {
                        let mut seen_ext = 0usize;
                        let mut seen_rbac = 0usize;
                        while !stop_ref.load(Ordering::Acquire) {
                            auth_ref.with_external_auth(|ext| {
                                if let Some((claim, val)) = &ext.admin_claim {
                                    assert_eq!(claim, "role");
                                    assert!(val.starts_with("gen-"));
                                    seen_ext += 1;
                                }
                            });
                            auth_ref.with_rbac(|rbac| {
                                if let Some(policy) = rbac {
                                    assert!(!policy.revision().is_empty());
                                    seen_rbac += 1;
                                }
                            });
                        }
                        assert!(seen_ext > 0 || seen_rbac > 0);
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
            authority.with_external_auth(|ext| ext.admin_claim.clone()),
            Some(("role".to_owned(), "gen-15".to_owned()))
        );
        assert!(authority.has_rbac());
        Ok(())
    }
}
