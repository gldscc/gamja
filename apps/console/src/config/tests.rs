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
