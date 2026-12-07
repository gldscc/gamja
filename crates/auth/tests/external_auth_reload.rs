#![allow(clippy::unwrap_used)]
mod common;
use auth::{Authority, ExternalAuthState, OidcConfig, ScimConfig, parse_saml_idp_metadata_xml};
use common::{loopback_cfg, mem_tables, secret};
use contracts::ops::WorkloadOidcIssuerConfig;
use model::Result;

#[tokio::test]
async fn authority_live_external_auth_reload_and_saml_xml_validation() -> Result<()> {
    let authority = Authority::new(
        mem_tables(),
        loopback_cfg("http://127.0.0.1:39000", Some("reload-test-pass-123")),
    )
    .await?;
    assert!(
        authority.active_external_auth().oidc.is_none()
            && authority.active_external_auth().saml.is_none()
            && !authority.active_external_auth().scim.enabled
            && authority.list_workload_oidc_issuers().await?.is_empty()
    );

    let saml_xml = r#"<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/saml">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://127.0.0.1:9443/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>"#;
    let saml_cfg = parse_saml_idp_metadata_xml(saml_xml, Some("urn:gamja:sp".into()), true)?;
    assert_eq!(
        (
            saml_cfg.core.entity_id.as_str(),
            saml_cfg.core.sso_url.as_str()
        ),
        ("https://idp.example.com/saml", "http://127.0.0.1:9443/sso")
    );

    let wl = WorkloadOidcIssuerConfig {
        name: "k8s-dev".into(),
        issuer_url: "http://127.0.0.1:9445".into(),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: Vec::new(),
        jwks_uri_override: Some("http://127.0.0.1:9445/openid/v1/jwks".into()),
        enabled: true,
    };
    let mut oidc = OidcConfig::new("http://127.0.0.1:9444", "gamja-console");
    oidc.client_secret = Some(secret("secret-val-12345"));
    authority
        .reload_external_auth(ExternalAuthState {
            oidc: Some(oidc),
            saml: Some(saml_cfg),
            scim: ScimConfig {
                enabled: true,
                static_bearer_token: Some(secret("scim_live_token_abc")),
                ..ScimConfig::new()
            },
        })
        .await?;
    let saved_wl = authority
        .replace_workload_oidc_issuers(vec![wl.clone()])
        .await?;

    let active = authority.active_external_auth();
    assert!(
        active.oidc.is_some()
            && active.saml.is_some()
            && active.scim.enabled
            && saved_wl.len() == 1
            && saved_wl[0].name == "k8s-dev"
    );

    // Invalid workload issuer replacement fails closed without clobbering _gamja.idp.oidc.
    let mut dup = wl.clone();
    dup.name = "K8S-DEV".into();
    assert!(
        authority
            .replace_workload_oidc_issuers(vec![wl, dup])
            .await
            .is_err()
    );
    assert_eq!(authority.list_workload_oidc_issuers().await?.len(), 1);

    let disc = authority.test_oidc_discovery("not a url").await;
    assert!(!disc.ok && disc.error.is_some());
    Ok(())
}
