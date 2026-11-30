use super::*;

#[test]
fn parses_saml_and_scim_settings_from_toml() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvQ==\n-----END CERTIFICATE-----";
    let toml_cfg = format!(
        r#"
allow_insecure_loopback = true
public_origin = "http://localhost:8080/"

[auth.saml]
entity_id = "https://idp.example.com/saml"
sso_url = "https://idp.example.com/sso"
idp_certificate_pem = """{pem}"""
label = "Corp SAML"

[auth.scim]
enabled = true
"#
    );
    let cfg: ConsoleConfig = toml::from_str(&toml_cfg).unwrap();
    assert_eq!(
        cfg.auth.saml.as_ref().unwrap().label.as_deref(),
        Some("Corp SAML")
    );
    assert!(cfg.auth.scim.as_ref().unwrap().enabled);
}

#[test]
fn parses_and_validates_standalone_autopilot_proxy_config() {
    let default_cfg = ConsoleConfig::default();
    assert_eq!(default_cfg.autopilot_url, None);
    assert_eq!(default_cfg.autopilot_api_token, None);

    let env_cfg = ConsoleConfig::from_env_with(|k| match k {
        "GAMJA_AUTOPILOT_URL" => Some("http://127.0.0.1:8082/".to_owned()),
        "GAMJA_AUTOPILOT_API_TOKEN" => Some("ap-token-123".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(
        env_cfg.autopilot_url.as_deref(),
        Some("http://127.0.0.1:8082/")
    );
    assert_eq!(env_cfg.autopilot_api_token.as_deref(), Some("ap-token-123"));

    for bad_url in [
        "not-a-url",
        "ftp://127.0.0.1:8082",
        "https://127.0.0.1:8082",
        "http://user:pass@127.0.0.1:8082",
        "http://127.0.0.1:8082?foo=bar",
        "http://127.0.0.1:8082#frag",
    ] {
        let bad = ConsoleConfig {
            autopilot_url: Some(bad_url.to_owned()),
            ..Default::default()
        };
        assert!(bad.validate().is_err(), "expected invalid URL: {bad_url}");
    }
}

#[test]
fn parses_and_validates_workload_oidc_issuers_from_toml() {
    let toml_cfg = r#"
allow_insecure_loopback = true
public_origin = "http://127.0.0.1:8080"

[[auth.workload_oidc_issuers]]
name = "k8s-prod"
issuer_url = "https://kubernetes.default.svc.cluster.local"
audiences = ["gamja-sts"]
allowed_algorithms = ["RS256", "ES256", "EdDSA"]
jwks_uri_override = "https://10.96.0.1:443/openid/v1/jwks"
enabled = true
"#;
    let cfg: ConsoleConfig = toml::from_str(toml_cfg).unwrap();
    assert_eq!(cfg.auth.workload_oidc_issuers.len(), 1);
    assert_eq!(cfg.auth.workload_oidc_issuers[0].name, "k8s-prod");
    let auth_cfg = cfg.build_auth_config().unwrap();
    assert_eq!(auth_cfg.workload_oidc.len(), 1);
    assert_eq!(
        auth_cfg.workload_oidc[0].audiences,
        vec!["gamja-sts".to_owned()]
    );
    assert_eq!(
        auth_cfg.workload_oidc[0].jwks_uri_override.as_deref(),
        Some("https://10.96.0.1:443/openid/v1/jwks")
    );

    let bad_toml = r#"
allow_insecure_loopback = false
public_origin = "https://console.example.com"
trusted_proxy_cidrs = ["10.0.0.0/8"]

[[auth.workload_oidc_issuers]]
name = "insecure-k8s"
issuer_url = "http://kubernetes.default.svc.cluster.local"
audiences = ["gamja-sts"]
enabled = true
"#;
    let bad_cfg: ConsoleConfig = toml::from_str(bad_toml).unwrap();
    assert!(bad_cfg.validate().is_err());
}
