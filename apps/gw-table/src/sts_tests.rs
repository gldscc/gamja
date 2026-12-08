#![allow(clippy::unwrap_used, clippy::expect_used)]
#![allow(clippy::disallowed_types)]
use crate::{TableGatewayConfig, error::DynamoErrorCode, test_support::format_amz_date};
use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    sigv4::{SigV4Credentials, sha256_hex, sign_v4 as auth_sign_v4},
    sts::VerifiedWebIdentityInput,
};
use contracts::{
    security_shield::QuarantinedPrincipal,
    table::{
        AttributeValue, DeleteItemReq, KeyScalar, PartitionDirectoryPort, PlatformTableClient,
        PlatformTableEnsurePort, PutItemReq, ReturnValues, TableKey, TablePort,
        platform_specs::shield_quarantine_spec,
    },
    test_support::MemTable,
};
use model::Result;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

struct Creds(String, String, Option<String>);

fn now_secs() -> u64 {
    model::time::now_secs()
}

async fn http(
    addr: SocketAddr,
    m: &str,
    path: &str,
    hdrs: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    let mut req = format!(
        "{m} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in hdrs {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut raw = vec![];
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let st = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let rh = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().into()))
        })
        .collect();
    (st, rh, resp.into())
}

async fn signed(
    addr: SocketAddr,
    path: &str,
    ct: &str,
    tgt: Option<&str>,
    svc: &str,
    c: &Creds,
    body: &[u8],
) -> (u16, String) {
    let (host, dt, hash) = (
        addr.to_string(),
        format_amz_date(now_secs()),
        sha256_hex(body),
    );
    let mut sh = vec![
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, &hash),
        (contracts::headers::amz::DATE, &dt),
    ];
    if let Some(t) = c.2.as_deref() {
        sh.push((contracts::headers::amz::SECURITY_TOKEN, t));
    }
    if let Some(t) = tgt {
        sh.push((contracts::headers::amz::TARGET, t));
    }
    sh.sort_by_key(|a| a.0);
    let az = auth_sign_v4(
        SigV4Credentials {
            access_key: &c.0,
            secret_key: &c.1,
            region: "us-east-1",
            service: svc,
        },
        "POST",
        path,
        "",
        &sh,
        &dt,
        &hash,
    );
    let mut h = vec![
        ("Content-Type", ct),
        ("X-Amz-Date", &dt),
        ("X-Amz-Content-Sha256", &hash),
        ("Authorization", &az),
    ];
    if let Some(t) = tgt {
        h.push(("X-Amz-Target", t));
    }
    if let Some(t) = c.2.as_deref() {
        h.push(("X-Amz-Security-Token", t));
    }
    let (st, _, resp) = http(addr, "POST", path, &h, body).await;
    (st, resp)
}

async fn ddb(addr: SocketAddr, op: &str, c: &Creds, body: &Value) -> (u16, Value) {
    let tgt = format!("DynamoDB_20120810.{op}");
    let (st, s) = signed(
        addr,
        "/",
        "application/json",
        Some(&tgt),
        "dynamodb",
        c,
        &serde_json::to_vec(body).unwrap(),
    )
    .await;
    (st, serde_json::from_str(&s).unwrap_or(Value::Null))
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
    let (_, pre_body) = ddb(addr, "PutItem", &sts_creds, &put_body).await;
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
    mem_tables.put_item(&PutItemReq {
        table_id: quarantine_tid,
        item: BTreeMap::from([
            (
                "principal_id".into(),
                AttributeValue::S(sts_creds.0.clone()),
            ),
            (
                "record".into(),
                AttributeValue::B(serde_json::to_vec(&q).unwrap()),
            ),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    gw.sync_quarantine_now()?;
    assert!(gw.authority().unwrap().is_quarantined(&sts_creds.0));

    let (q_st, q_body) = ddb(addr, "PutItem", &sts_creds, &put_body).await;
    assert_eq!(q_st, 400);
    assert_eq!(q_body["__type"].as_str(), deny.as_deref());

    // 3. Clearing quarantine entry on agent and re-syncing restores access immediately.
    mem_tables.delete_item(&DeleteItemReq {
        table_id: quarantine_tid,
        key: TableKey {
            pk: KeyScalar::String(sts_creds.0.clone()),
            sk: None,
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    gw.sync_quarantine_now()?;
    assert!(!gw.authority().unwrap().is_quarantined(&sts_creds.0));
    let (_, post_body) = ddb(addr, "PutItem", &sts_creds, &put_body).await;
    assert_ne!(post_body["__type"].as_str(), deny.as_deref());

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
