use super::*;

fn valid_tls_config(role: EdgeRole) -> EdgeConfig {
    let mut cfg = EdgeConfig::for_role(role);
    cfg.upstream_ca_path = Some(PathBuf::from("/etc/gamja/ca.crt"));
    cfg.upstream_cert_path = Some(PathBuf::from("/etc/gamja/edge.crt"));
    cfg.upstream_key_path = Some(PathBuf::from("/etc/gamja/edge.key"));
    cfg
}

#[test]
fn default_config_requires_upstream_pems_when_tls_enabled() {
    assert!(EdgeConfig::for_role(EdgeRole::Control).validate().is_err());
    assert!(EdgeConfig::for_role(EdgeRole::Data).validate().is_err());
    assert!(valid_tls_config(EdgeRole::Control).validate().is_ok());
    assert!(valid_tls_config(EdgeRole::Data).validate().is_ok());
}

#[test]
fn reject_plaintext_upstream_outside_loopback() {
    let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
    cfg.upstream_tls = false;
    // Default service DNS endpoints must be rejected in plaintext mode.
    assert!(cfg.validate().is_err());

    // Switching every upstream to loopback allows plaintext test mode.
    let lp = UpstreamTarget::new("127.0.0.1:18080", "localhost");
    cfg.upstreams = UpstreamEndpoints {
        admin_console: lp.clone(),
        user_console: lp.clone(),
        id_vault: lp.clone(),
        gw_s3: lp.clone(),
        gw_registry: lp.clone(),
        gw_webdav: lp.clone(),
        gw_table: lp.clone(),
        gw_sqs: lp.clone(),
        gw_function: lp.clone(),
        gw_rdb: lp,
        gw_kvstore: None,
        gw_rdb_mgmt: None,
    };
    assert!(cfg.validate().is_ok());

    // A single non-loopback IP or remote DNS name must fail.
    cfg.upstreams.gw_s3 = UpstreamTarget::new("10.0.0.5:9000", "gamja-gw-s3");
    assert!(cfg.validate().is_err());
}

#[test]
fn reject_malformed_upstream_addr() {
    let mut cfg = valid_tls_config(EdgeRole::Data);
    cfg.upstreams.gw_s3 = UpstreamTarget::new("not-a-host-port", "gamja-gw-s3");
    assert!(cfg.validate().is_err());

    cfg.upstreams.gw_s3 = UpstreamTarget::new("127.0.0.1:0", "gamja-gw-s3");
    assert!(cfg.validate().is_err());
}

#[test]
fn reject_same_bind_and_metrics_port() {
    let mut cfg = valid_tls_config(EdgeRole::Control);
    cfg.metrics_bind = Some(cfg.bind);
    assert!(cfg.validate().is_err());
}

#[test]
fn env_override_parses_cidrs_and_plaintext_mode() {
    let mut cfg = EdgeConfig::for_role(EdgeRole::Control);
    cfg.apply_env(|k| match k {
        "GAMJA_EDGE_TLS_MODE" => Some("plaintext".into()),
        "GAMJA_EDGE_CONTROL_ALLOWED_CIDRS" => Some("10.0.0.0/8, 192.168.1.0/24".into()),
        "GAMJA_EDGE_TRUSTED_OUTER_CIDRS" => Some("10.42.0.0/16".into()),
        _ => None,
    })
    .expect("apply_env");
    assert_eq!(cfg.downstream_tls, DownstreamTlsMode::Plaintext);
    assert_eq!(cfg.control_allowed_cidrs.len(), 2);
    assert_eq!(cfg.trusted_outer_cidrs.len(), 1);
}
