#![allow(clippy::unwrap_used)]
use auth::{
    Authority, Config, ExternalAuthState, OidcConfig, ScimConfig, WorkloadOidcConfig,
    parse_saml_idp_metadata_xml,
};
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for Memory {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Into::into))
    }
    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let data = self.0.lock().unwrap();
        let mut keys: Vec<_> = data
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage {
            keys,
            next_cursor: next,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut data = self.0.lock().unwrap();
        for change in changes {
            let current = data.get(&change.key);
            if !match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(rev) => {
                    current.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                }
            } {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for change in changes {
            match &change.value {
                Some(value) => {
                    data.insert(change.key.clone(), value.clone());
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
async fn authority_live_external_auth_reload_and_saml_xml_validation() -> Result<()> {
    let mut cfg = Config::new("http://127.0.0.1:39000")?;
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(Zeroizing::new("reload-test-pass-123".into()));
    let authority = Authority::new(Arc::new(Memory::default()), cfg).await?;

    assert!(authority.active_external_auth().oidc.is_none());
    assert!(authority.active_external_auth().saml.is_none());
    assert!(!authority.active_external_auth().scim.enabled);

    let saml_xml = r#"<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/saml">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing">
      <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
        <X509Data><X509Certificate>MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=</X509Certificate></X509Data>
      </KeyInfo>
    </KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:9443/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;

    let saml_cfg = parse_saml_idp_metadata_xml(saml_xml, Some("urn:gamja:sp".into()), true)?;
    assert_eq!(saml_cfg.entity_id, "https://idp.example.com/saml");
    assert_eq!(saml_cfg.sso_url, "http://127.0.0.1:9443/sso");

    let mut workload_cfg = WorkloadOidcConfig::new(
        "k8s-dev",
        "http://127.0.0.1:9445",
        vec!["sts.gamja.internal".into()],
    );
    workload_cfg.jwks_uri_override = Some("http://127.0.0.1:9445/openid/v1/jwks".into());

    let mut oidc_cfg = OidcConfig::new("http://127.0.0.1:9444", "gamja-console");
    oidc_cfg.client_secret = Some(Zeroizing::new("secret-val-12345".into()));
    let next = ExternalAuthState {
        oidc: Some(oidc_cfg),
        saml: Some(saml_cfg),
        scim: ScimConfig {
            enabled: true,
            static_bearer_token: Some(Zeroizing::new("scim_live_token_abc".into())),
            ..ScimConfig::new()
        },
        admin_claim: Some(("gamja_role".into(), "cluster-admin".into())),
        workload_oidc: vec![workload_cfg],
    };
    authority.reload_external_auth(next).await?;

    let active = authority.active_external_auth();
    assert!(active.oidc.is_some());
    assert!(active.saml.is_some());
    assert!(active.scim.enabled);
    assert_eq!(active.workload_oidc.len(), 1);
    assert_eq!(active.workload_oidc[0].name, "k8s-dev");
    assert_eq!(
        active.admin_claim,
        Some(("gamja_role".to_owned(), "cluster-admin".to_owned()))
    );

    // Invalid workload_oidc rejected without clobbering active state.
    let mut dup = active.workload_oidc[0].clone();
    dup.name = "K8S-DEV".into();
    let bad_workload = ExternalAuthState {
        workload_oidc: vec![active.workload_oidc[0].clone(), dup],
        ..(*active).clone()
    };
    assert!(authority.reload_external_auth(bad_workload).await.is_err());
    assert_eq!(authority.active_external_auth().workload_oidc.len(), 1);

    // Invalid admin_claim rejected without clobbering active state.
    let bad = ExternalAuthState {
        admin_claim: Some(("groups".into(), String::new())),
        ..(*active).clone()
    };
    assert!(authority.reload_external_auth(bad).await.is_err());
    assert_eq!(
        authority.active_external_auth().admin_claim,
        Some(("gamja_role".to_owned(), "cluster-admin".to_owned()))
    );

    // Non-routable/missing OIDC discovery fails cleanly without panic.
    let disc = authority.test_oidc_discovery("not a url").await;
    assert!(!disc.ok);
    assert!(disc.error.is_some());
    Ok(())
}
