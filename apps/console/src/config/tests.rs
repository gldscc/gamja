use super::*;

#[test]
fn parses_and_validates_saml_scim_autopilot_and_workload_oidc_config() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvQ==\n-----END CERTIFICATE-----";
    let mut cfg: ConsoleConfig = toml::from_str(&format!(
        "allow_insecure_loopback = true\npublic_origin = \"http://localhost:8080/\"\n[auth.saml]\nentity_id = \"https://idp.example.com/saml\"\nsso_url = \"https://idp.example.com/sso\"\nidp_certificate_pem = \"\"\"{pem}\"\"\"\nlabel = \"Corp SAML\"\n[auth.scim]\nenabled = true\n[[auth.workload_oidc_issuers]]\nname = \"k8s-prod\"\nissuer_url = \"https://kubernetes.default.svc.cluster.local\"\naudiences = [\"gamja-sts\"]\nallowed_algorithms = [\"RS256\", \"ES256\", \"EdDSA\"]\njwks_uri_override = \"https://10.96.0.1:443/openid/v1/jwks\"\nenabled = true\n"
    )).unwrap();
    assert!(
        cfg.auth.saml.as_ref().unwrap().label.as_deref() == Some("Corp SAML")
            && cfg.auth.scim.as_ref().unwrap().enabled
    );
    cfg.auth.saml = None;
    let ac = cfg.build_auth_config().unwrap();
    assert!(
        ac.workload_oidc[0].audiences == ["gamja-sts"]
            && ac.workload_oidc[0].jwks_uri_override.as_deref()
                == Some("https://10.96.0.1:443/openid/v1/jwks")
    );

    let bad: ConsoleConfig = toml::from_str("allow_insecure_loopback = false\npublic_origin = \"https://console.example.com\"\ntrusted_proxy_cidrs = [\"10.0.0.0/8\"]\n[[auth.workload_oidc_issuers]]\nname = \"insecure-k8s\"\nissuer_url = \"http://kubernetes.default.svc.cluster.local\"\naudiences = [\"gamja-sts\"]\nenabled = true\n").unwrap();
    assert!(bad.validate().is_err());

    let def = ConsoleConfig::default();
    let env = ConsoleConfig::from_env_with(|k| match k {
        "GAMJA_AUTOPILOT_URL" => Some("http://127.0.0.1:8082/".into()),
        "GAMJA_AUTOPILOT_API_TOKEN" => Some("ap-token-123".into()),
        _ => None,
    })
    .unwrap();
    assert!(
        def.autopilot_url.is_none()
            && def.autopilot_api_token.is_none()
            && env.autopilot_url.as_deref() == Some("http://127.0.0.1:8082/")
            && env.autopilot_api_token.as_deref() == Some("ap-token-123")
    );
    for u in [
        "not-a-url",
        "ftp://127.0.0.1:8082",
        "https://127.0.0.1:8082",
        "http://user:pass@127.0.0.1:8082",
        "http://127.0.0.1:8082?foo=bar",
        "http://127.0.0.1:8082#frag",
    ] {
        assert!(
            ConsoleConfig {
                autopilot_url: Some(u.into()),
                ..Default::default()
            }
            .validate()
            .is_err(),
            "{u}"
        );
    }
}
