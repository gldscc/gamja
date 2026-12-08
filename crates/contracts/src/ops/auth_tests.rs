use super::*;

fn issuer(i: usize) -> WorkloadOidcIssuerConfig {
    WorkloadOidcIssuerConfig {
        name: format!("issuer-{i}"),
        issuer_url: format!("https://issuer-{i}.example.com"),
        audiences: vec!["sts.gamja.internal".into()],
        allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
        jwks_uri_override: None,
        enabled: true,
    }
}

fn req_with(items: Vec<WorkloadOidcIssuerConfig>) -> ExternalAuthUpsertReq {
    ExternalAuthUpsertReq {
        workload_oidc_issuers: items,
        ..Default::default()
    }
}

#[test]
fn external_auth_validation_redaction_and_legacy_compat() {
    let mut req = ExternalAuthUpsertReq::default();
    assert!(req.validate().is_ok());
    req.oidc.enabled = true;
    assert!(req.validate().is_err());
    req.oidc.issuer_url = "https://idp.example.com".into();
    req.oidc.client_id = "gamja-console".into();
    req.oidc.client_secret = Some("super-secret-value-1234".into());
    assert!(req.validate().is_ok() && !format!("{req:?}").contains("super-secret-value-1234"));
    req.saml.enabled = true;
    assert!(req.validate().is_err());
    req.saml.idp_metadata_url = Some("https://idp.example.com/saml/metadata".into());
    assert!(req.validate().is_ok());

    let cfg: ExternalAuthConfig = serde_json::from_str(
        r#"{"oidc":{"enabled":false},"saml":{"enabled":false},"scim":{"enabled":false},"updated_at_ms":42}"#,
    )
    .unwrap();
    assert!(cfg.workload_oidc_issuers.is_empty() && cfg.updated_at_ms == 42);
    let lreq: ExternalAuthUpsertReq = serde_json::from_str(
        r#"{"oidc":{"enabled":false},"saml":{"enabled":false},"scim":{"enabled":false}}"#,
    )
    .unwrap();
    assert!(lreq.workload_oidc_issuers.is_empty() && lreq.validate().is_ok());

    let empty_runtime = ExternalAuthRuntimeConfig::default();
    assert!(empty_runtime.is_uninitialized());

    let runtime = ExternalAuthRuntimeConfig {
        config: cfg,
        oidc_client_secret: Some(SecretString::new("oidc-runtime-secret-9876")),
        scim_static_bearer_token: Some(SecretString::new("scim_runtime_token_5432")),
    };
    assert!(!runtime.is_uninitialized());
    let dbg = format!("{runtime:?}");
    assert!(!dbg.contains("oidc-runtime-secret-9876") && !dbg.contains("scim_runtime_token_5432"));
    let wire = serde_json::to_string(&runtime).unwrap();
    assert!(wire.contains("oidc-runtime-secret-9876") && wire.contains("scim_runtime_token_5432"));
    let decoded: ExternalAuthRuntimeConfig = serde_json::from_str(&wire).unwrap();
    assert_eq!(decoded, runtime);
    let masked_json = serde_json::to_string(&runtime.masked()).unwrap();
    assert!(
        !masked_json.contains("oidc-runtime-secret-9876")
            && !masked_json.contains("scim_runtime_token_5432")
    );
}

#[test]
fn workload_oidc_issuer_validation_enforces_limits_uniqueness_and_formats() {
    let mut max_req = req_with((0..MAX_WORKLOAD_OIDC_ISSUERS).map(issuer).collect());
    assert!(max_req.validate().is_ok());
    max_req
        .workload_oidc_issuers
        .push(issuer(MAX_WORKLOAD_OIDC_ISSUERS));
    assert!(max_req.validate().is_err());

    for mutate_second in [
        (|s: &mut WorkloadOidcIssuerConfig| s.name = "  ISSUER-0 ".into())
            as fn(&mut WorkloadOidcIssuerConfig),
        |s| s.issuer_url = " https://issuer-0.example.com ".into(),
    ] {
        let mut second = issuer(1);
        mutate_second(&mut second);
        assert!(req_with(vec![issuer(0), second]).validate().is_err());
    }

    for bad_url in [
        "",
        "   ",
        "ftp://issuer.example.com",
        "https://",
        "https://bad host.example.com",
        "https://issuer.example.com/\npath",
    ] {
        let mut it = issuer(0);
        it.issuer_url = bad_url.into();
        assert!(req_with(vec![it]).validate().is_err());
    }

    let mut all_algs = issuer(0);
    all_algs.allowed_algorithms = WorkloadOidcAlgorithm::ALL
        .iter()
        .map(|alg| alg.as_str().to_owned())
        .collect();
    assert!(req_with(vec![all_algs]).validate().is_ok());
    for bad_alg in ["HS256", "none", "rs256", "PS256"] {
        let mut it = issuer(0);
        it.allowed_algorithms = vec![bad_alg.into()];
        assert!(req_with(vec![it]).validate().is_err());
    }

    for bad_mutate in [
        (|it: &mut WorkloadOidcIssuerConfig| it.name = "k8s\0sa".into())
            as fn(&mut WorkloadOidcIssuerConfig),
        |it| it.name = "a".repeat(65),
        |it| {
            it.audiences.clear();
            it.enabled = true;
        },
        |it| {
            it.enabled = false;
            it.audiences = vec!["aud\tbad".into()];
        },
        |it| it.jwks_uri_override = Some("not-a-url".into()),
    ] {
        let mut it = issuer(0);
        bad_mutate(&mut it);
        assert!(req_with(vec![it]).validate().is_err());
    }

    let mut disabled_empty = issuer(0);
    disabled_empty.audiences.clear();
    disabled_empty.enabled = false;
    assert!(req_with(vec![disabled_empty]).validate().is_ok());

    let mut blank_jwks = issuer(0);
    blank_jwks.jwks_uri_override = Some("   ".into());
    assert_eq!(blank_jwks.normalized().jwks_uri_override, None);
    assert!(req_with(vec![blank_jwks.clone()]).validate().is_ok());
    blank_jwks.jwks_uri_override = Some("https://keys.example.com/.well-known/jwks.json".into());
    assert!(req_with(vec![blank_jwks]).validate().is_ok());
}

#[test]
fn public_upsert_rejects_scim_token_and_bootstrap_while_controller_dto_validates_bootstrap() {
    let from_ui: ExternalAuthUpsertReq =
        serde_json::from_str(r#"{"scim":{"enabled":true}}"#).unwrap();
    assert!(from_ui.scim.enabled);
    assert!(from_ui.validate().is_ok());

    // Public Console PUT DTO must reject caller-supplied SCIM static bearer tokens and bootstrap_secrets.
    assert!(
        serde_json::from_str::<ExternalAuthUpsertReq>(
            r#"{"scim":{"enabled":true,"static_bearer_token":"scim_caller_supplied_0123456789"}}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ExternalAuthUpsertReq>(
            r#"{"scim":{"enabled":true},"bootstrap_secrets":{"scim_static_bearer_token":"scim_caller_supplied_0123456789"}}"#
        )
        .is_err()
    );

    // Internal Controller DTO accepts and validates bootstrap_secrets with redacted Debug.
    let with_bootstrap = ControllerExternalAuthUpsertReq::from_public(
        from_ui,
        Some(ExternalAuthBootstrapSecrets {
            oidc_client_secret: Some(SecretString::new("oidc-bootstrap-secret-1234")),
            scim_static_bearer_token: Some(SecretString::new("scim_static_token_0123456789")),
        }),
    );
    assert!(with_bootstrap.validate().is_ok());
    let dbg = format!("{with_bootstrap:?}");
    assert!(
        !dbg.contains("oidc-bootstrap-secret-1234")
            && !dbg.contains("scim_static_token_0123456789"),
        "Debug must redact bootstrap secrets"
    );
    let wire = serde_json::to_string(&with_bootstrap).unwrap();
    assert!(wire.contains("oidc-bootstrap-secret-1234"));
    assert!(wire.contains("scim_static_token_0123456789"));

    let mut too_short = with_bootstrap.clone();
    too_short
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .scim_static_bearer_token = Some(SecretString::new("short"));
    assert!(too_short.validate().is_err());

    let mut with_ctrl = with_bootstrap.clone();
    with_ctrl
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .scim_static_bearer_token = Some(SecretString::new("scim_token_with_\nnewline_1234"));
    assert!(with_ctrl.validate().is_err());

    let mut huge_oidc = with_bootstrap;
    huge_oidc
        .bootstrap_secrets
        .as_mut()
        .unwrap()
        .oidc_client_secret = Some(SecretString::new("x".repeat(1025)));
    assert!(huge_oidc.validate().is_err());
}
