#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::disallowed_types)]
use crate::{TableGatewayConfig, error::DynamoErrorCode};
use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    sts::VerifiedWebIdentityInput,
};
use contracts::{
    security_shield::QuarantinedPrincipal,
    table::{
        PartitionDirectoryPort, PlatformTableClient, PlatformTableEnsurePort, TablePort,
        platform_specs::shield_quarantine_spec,
    },
    test_support::MemTable,
};
use gateway_kit::http::{
    ClusterTlsReloader, ClusterTlsSlot,
    test_support::{SignedCall, h2_send, signed_h2_request},
};
use http::Method;
use model::Result;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

struct Creds(String, String, Option<String>);

fn now_secs() -> u64 {
    model::time::now_secs()
}

/// Send a SigV4 (`ASIA...` + session token) DynamoDB call to gw-table over its only listener
/// path: cluster mTLS HTTP/2, dialed as `client` (a `PeerRole::Edge` leaf, like `gamja-edge`).
async fn ddb(
    client: &ClusterTlsSlot,
    addr: SocketAddr,
    op: &str,
    c: &Creds,
    body: &Value,
) -> (u16, Value) {
    let tgt = format!("DynamoDB_20120810.{op}");
    let body = serde_json::to_vec(body).unwrap();
    let mut headers = vec![
        ("content-type", "application/x-amz-json-1.0"),
        ("x-amz-target", tgt.as_str()),
    ];
    if let Some(t) = c.2.as_deref() {
        headers.push(("x-amz-security-token", t));
    }
    let call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "dynamodb",
        region: "us-east-1",
        headers: &headers,
        body: &body,
    };
    let resp = h2_send(
        client,
        addr,
        signed_h2_request(addr.port(), &c.0, &c.1, &call),
    )
    .await;
    (
        resp.status().as_u16(),
        serde_json::from_slice(resp.body()).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn table_gateway_syncs_quarantine_for_sts_role_session_and_rejects_requests() -> Result<()> {
    let mem_tables = Arc::new(MemTable::new());
    let platform = PlatformTableClient::from_unified(Arc::clone(&mem_tables));
    let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;

    // Seed pure role-only IAM policy + role and issue `ASIA...` STS session credentials
    // via `Authority::issue_verified_web_identity` (matching `gamja-id` `:8084 /sts`).
    let mut seed_cfg = Config::new("http://127.0.0.1:8080")?;
    seed_cfg.network.allow_insecure_loopback = true;
    let seed_auth = Authority::new(platform, seed_cfg).await?;
    let actor = ActorAuthority::root();
    seed_auth.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: Some("Root".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;
    seed_auth.authz_store().upsert_policy(
        &actor,
        UpsertPolicyInput {
            namespace: "root".into(),
            name: "tbl-rw".into(),
            description: None,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem"],"Resource":"*"}]}"#.into(),
        },
    )?;
    seed_auth.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "tbl-workload".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec!["root/tbl-rw".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let issued = seed_auth
        .issue_verified_web_identity(VerifiedWebIdentityInput {
            identity: Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.gamja.test".into(),
                tenant: None,
                local_idp_kind: None,
                subject: "workload-tbl-1".into(),
                display_name: Some("workload-tbl-1".into()),
                email: None,
                groups: Vec::new(),
                roles: Vec::new(),
                claims: BTreeMap::new(),
                aud: vec!["gamja-sts".into()],
                tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                source_identity: None,
            },
            token_exp: now_secs() + 3600,
            email_verified: Some(true),
            role_arn: "arn:gamja:iam::root:role/tbl-workload",
            session_name: "tbl-quarantine-session",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?;
    assert!(issued.credentials.access_key_id.starts_with("ASIA"));
    let sts_creds = Creds(
        issued.credentials.access_key_id.clone(),
        issued
            .credentials
            .secret_access_key
            .expose_secret()
            .to_owned(),
        Some(issued.credentials.session_token.clone()),
    );
    seed_auth.quiesce(Duration::from_secs(2)).await?;

    // Start a mock Agent exposing `/v1/platform-table/{rpc,ensure}` over mTLS.
    let now = pki::now_secs();
    let (mat, ca_auth) = pki::CaAuthority::generate("gw-table-sts-test", now)?;
    let ca = mat.cert_pem.into_bytes();
    let dns = ["localhost".to_owned()];
    let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let issue = |serial: u64, role: pki::PeerRole, node_id: &str| -> Result<(Vec<u8>, Vec<u8>)> {
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca_auth.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    };
    let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1")?;
    let (cli_cert, cli_key) = issue(11, pki::PeerRole::GatewayTable, "gw-table-1")?;
    // gw-table serves its API only over cluster mTLS (allowlist `Edge`, `GatewayFunction`);
    // the SigV4 client reaches it the way `gamja-edge` does.
    let (edge_cert, edge_key) = issue(12, pki::PeerRole::Edge, "edge-1")?;
    let edge = ClusterTlsReloader::new().install_material(&edge_cert, &edge_key, &ca)?;
    let tls_dir_guard = tempfile::tempdir().map_err(model::Error::backend)?;
    let client_tls_dir = tls_dir_guard.path().join("client-tls");
    transport::bootstrap::write_pki_files_atomic(&client_tls_dir, &ca, &cli_cert, &cli_key)?;
    let mut table_svc =
        transport::TableServices::new(Arc::clone(&mem_tables) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&mem_tables) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&mem_tables) as Arc<dyn PlatformTableEnsurePort>);
    let svcs = transport::MultiplexServices::default().with_table(table_svc);
    let agent = transport::start_multiplex_tls(
        transport::ServerConfig::mtls(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        ))),
        svcs,
        &srv_cert,
        &srv_key,
        &ca,
    )?;

    let mut cfg = TableGatewayConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        metrics_bind: None,
        bootstrap: Some(transport::BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(client_tls_dir),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        }),
        ..TableGatewayConfig::default()
    };
    cfg.auth.public_origin = "http://127.0.0.1:8080".into();
    cfg.auth.allow_insecure_loopback = true;

    let gw = crate::TableGatewayNode::start(cfg).await?;
    let addr = gw.http_addr();
    let put_body = json!({"TableName":"orders","Item":{"pk":{"S":"k1"},"sk":{"N":"1"}}});
    let deny = Some(format!(
        "com.amazonaws.dynamodb.v20120810#{}",
        DynamoErrorCode::AccessDeniedException.as_str()
    ));

    // 1. Before quarantine: SigV4 + IAM passes (request reaches table backend rather than AccessDeniedException).
    let (_, pre_body) = ddb(&edge, addr, "PutItem", &sts_creds, &put_body).await;
    assert_ne!(pre_body["__type"].as_str(), deny.as_deref());

    // 2. Agent publishes principal in `_gamja.shield.quarantine` -> gw-table syncs & denies!
    let q = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: sts_creds.0.clone(),
            reason: "ransomware suspected".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-tbl-1".into(),
        quarantined_at_ms: now_secs() * 1000,
        quarantined_by: "controller".into(),
    };
    mem_tables.transact_write(&contracts::shield::put_quarantine_record_transact(
        quarantine_tid,
        &q,
        None,
    )?)?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined(&sts_creds.0));

    let (q_st, q_body) = ddb(&edge, addr, "PutItem", &sts_creds, &put_body).await;
    assert_eq!(q_st, 400);
    assert_eq!(q_body["__type"].as_str(), deny.as_deref());

    // 3. Clearing quarantine entry on agent and re-syncing restores access immediately.
    mem_tables.transact_write(&contracts::shield::delete_quarantine_record_transact(
        quarantine_tid,
        &sts_creds.0,
    ))?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined(&sts_creds.0));
    let (_, post_body) = ddb(&edge, addr, "PutItem", &sts_creds, &put_body).await;
    assert_ne!(post_body["__type"].as_str(), deny.as_deref());

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
