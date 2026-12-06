#![allow(clippy::disallowed_methods)]
use super::*;

#[test]
fn parses_and_validates_saml_scim_autopilot_and_workload_oidc_config() {
    let pem = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAvQ==\n-----END CERTIFICATE-----";
    let mut cfg: ConsoleConfig = toml::from_str(&format!(
        "allow_insecure_loopback = true\npublic_origin = \"http://localhost:8080/\"\n[auth.saml]\nentity_id = \"https://idp.example.com/saml\"\nsso_url = \"https://idp.example.com/sso\"\nidp_certificate_pem = \"\"\"{pem}\"\"\"\nlabel = \"Corp SAML\"\n[auth.scim]\nenabled = true\n[[auth.workload_oidc_issuers]]\nname = \"k8s-prod\"\nissuer_url = \"https://kubernetes.default.svc.cluster.local\"\naudiences = [\"gamja-sts\"]\nallowed_algorithms = [\"RS256\", \"ES256\", \"EdDSA\"]\njwks_uri_override = \"https://10.96.0.1:443/openid/v1/jwks\"\nenabled = true\n"
    )).unwrap();
    assert!(
        cfg.auth.saml.as_ref().unwrap().core.label.as_deref() == Some("Corp SAML")
            && cfg.auth.scim.as_ref().unwrap().enabled
    );
    cfg.auth.saml = None;
    let ac = cfg.build_auth_config().unwrap();
    assert!(
        ac.providers.workload_oidc[0].audiences == ["gamja-sts"]
            && ac.providers.workload_oidc[0].jwks_uri_override.as_deref()
                == Some("https://10.96.0.1:443/openid/v1/jwks")
    );

    let bad: ConsoleConfig = toml::from_str("allow_insecure_loopback = false\npublic_origin = \"https://console.example.com\"\ntrusted_proxy_cidrs = [\"10.0.0.0/8\"]\n[[auth.workload_oidc_issuers]]\nname = \"insecure-k8s\"\nissuer_url = \"http://kubernetes.default.svc.cluster.local\"\naudiences = [\"gamja-sts\"]\nenabled = true\n").unwrap();
    assert!(bad.validate().is_err());

    let def = ConsoleConfig::default();
    let env = ConsoleConfig::from_env_with(|k| match k {
        gamja_env::AUTOPILOT_URL => Some("http://127.0.0.1:8082/".into()),
        gamja_env::AUTOPILOT_OPERATOR_TOKEN => Some("ap-ops-123".into()),
        gamja_env::AUTOPILOT_INGEST_TOKEN => Some("ap-ing-456".into()),
        _ => None,
    })
    .unwrap();
    assert!(
        def.autopilot_url.is_none()
            && def.autopilot_operator_token.is_none()
            && def.autopilot_ingest_token.is_none()
            && env.autopilot_url.as_deref() == Some("http://127.0.0.1:8082/")
            && env.autopilot_operator_token.as_deref() == Some("ap-ops-123")
            && env.autopilot_ingest_token.as_deref() == Some("ap-ing-456")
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

#[test]
fn console_domain_sub_configs_validate_and_round_trip() {
    let telemetry = ConsoleTelemetryConfig {
        interval_seconds: 10,
        history_samples: 60,
        allow_direct_admin: true,
    };
    telemetry.validate().unwrap();
    let bad_telemetry = ConsoleTelemetryConfig {
        interval_seconds: 0,
        ..telemetry
    };
    assert!(bad_telemetry.validate().is_err());

    let uploads = ConsoleUploadLimits {
        max_upload_bytes: 1024,
        max_pending_upload_bytes: 2048,
        max_upload_sessions: 16,
        upload_ttl_seconds: 120,
        ..ConsoleUploadLimits::default()
    };
    uploads.validate().unwrap();

    let origin = gateway_kit::OriginSecurity {
        public_origin: "https://console.example.com".into(),
        trusted_proxy_cidrs: vec!["10.0.0.0/8".into()],
        ..gateway_kit::OriginSecurity::default()
    };
    let cfg = ConsoleConfig::default()
        .with_origin_security(origin.clone())
        .with_telemetry(telemetry)
        .with_upload_limits(uploads.clone());
    assert_eq!(cfg.origin_security(), origin);
    assert_eq!(cfg.telemetry(), telemetry);
    assert_eq!(cfg.upload_limits(), uploads);
    assert_eq!(cfg.base().bind, cfg.bind);
    cfg.validate().unwrap();
}

#[test]
fn console_config_preserves_toml_and_env_json_parse_context() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("console.toml");
    std::fs::write(&cfg_path, "bind = \"127.0.0.1:8080\"\nbogus_key = true\n").unwrap();
    let toml_err = ConsoleConfig::read(&cfg_path).unwrap_err();
    assert!(matches!(toml_err, Error::InvalidArgument(_)));
    let toml_msg = toml_err.to_string();
    assert!(toml_msg.contains("bogus_key"), "{toml_msg}");

    let json_err = ConsoleConfig::from_env_with(|k| match k {
        "GAMJA_CONSOLE_REGISTRY_ROLES_JSON" => Some("{bad json".into()),
        _ => None,
    })
    .unwrap_err();
    assert!(matches!(json_err, Error::InvalidArgument(_)));
    let json_msg = json_err.to_string();
    assert!(
        json_msg.contains("invalid GAMJA_CONSOLE_REGISTRY_ROLES_JSON:"),
        "{json_msg}"
    );
    assert!(json_msg.contains("line 1"), "{json_msg}");
}
