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
