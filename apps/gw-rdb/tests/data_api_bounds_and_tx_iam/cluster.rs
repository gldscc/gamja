//! gw-rdb Data API over cluster HTTP/2 mTLS: the shared listener contract (SigV4 `:authority`
//! without `Host`, `Host`/`:authority` mismatch `400`, unauthorized `PeerRole` `403`), with the
//! `secretArn` lookup going gw-rdb -> id-vault over cluster mTLS as `PeerRole::GatewayRdb`.

use super::NoopRdbPort;
use bytes::Bytes;
use gamja_gw_rdb::{
    auth::RdsDataVerifier,
    data_api::{
        DataApiOptions, RdsDataApiApp,
        secret::{HttpSecretsManagerResolver, SecretResolver},
        serve_data_api,
    },
};
use gateway_kit::http::test_support::{
    ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
    static_key_authority,
};
use gateway_kit::http::{HttpServerConfig, PeerRole, serve_api_http, verified_peer};
use gateway_kit::{PlaneIsolation, PlaneIsolationLimits};
use http::{Method, Response, StatusCode};
use http_body_util::Full;
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};
use zeroize::Zeroizing;

const SECRET_JSON: &str = r#"{"SecretString":"{\"username\":\"app\",\"password\":\"pw\"}"}"#;

/// Mock id-vault on the real id-vault listener allowlist; records each verified peer role.
async fn mock_id_vault(
    pki: &ClusterTestPki,
    roles: Arc<Mutex<Vec<PeerRole>>>,
    stopping: watch::Receiver<bool>,
) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = move |req: http::Request<hyper::body::Incoming>, _| {
        let roles = Arc::clone(&roles);
        async move {
            if let Some(peer) = verified_peer(req.extensions()) {
                roles.lock().push(peer.role);
            }
            Response::new(Full::new(Bytes::from_static(SECRET_JSON.as_bytes())))
        }
    };
    tokio::spawn(serve_api_http(
        listener,
        Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
        HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayRdb, PeerRole::GatewayS3]),
        stopping,
        handler,
    ));
    port
}

#[tokio::test]
async fn cluster_h2_listener_contract_and_id_vault_peer() {
    let (authority, ak, sk) = static_key_authority(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["rds-data:*","secretsmanager:GetSecretValue"],"Resource":"*"}]}"#,
    )
    .await;
    let pki = ClusterTestPki::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let vault_roles = Arc::new(Mutex::new(Vec::new()));
    let vault_port = mock_id_vault(&pki, Arc::clone(&vault_roles), stop_rx.clone()).await;
    let resolver: Arc<dyn SecretResolver> = Arc::new(
        HttpSecretsManagerResolver::new(
            &format!("https://localhost:{vault_port}"),
            "us-east-1",
            Some(pki.slot(PeerRole::GatewayRdb, "gw-rdb-0")),
        )
        .unwrap(),
    );
    let app = RdsDataApiApp::new(
        Arc::new(NoopRdbPort),
        Arc::new(RdsDataVerifier::new("us-east-1", 300, Some(authority))),
        Some(resolver),
        DataApiOptions {
            default_cluster: "default".into(),
            tx_token_key: Zeroizing::new([0x44u8; 32]),
            plane: PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap(),
            max_body_bytes: 64 * 1024,
            max_inflight_body_bytes: 1024 * 1024,
            body_read_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_data_api(
        listener,
        Some(pki.slot(PeerRole::GatewayRdb, "gw-rdb-0")),
        app,
        8,
        Duration::from_secs(5),
        Duration::from_millis(200),
        stop_rx,
    ));
    let body = serde_json::to_vec(&serde_json::json!({
        "resourceArn": "arn:aws:rds:us-east-1:000000000000:cluster:default",
        "secretArn": "arn:aws:secretsmanager:us-east-1:000000000000:secret:rdb/app",
        "database": "postgres",
        "sql": "SELECT 1"
    }))
    .unwrap();
    let call = SignedCall {
        method: Method::POST,
        path: "/Execute",
        service: "rds-data",
        region: "us-east-1",
        headers: &[("content-type", "application/json")],
        body: &body,
    };
    // Verified = SigV4 + IAM passed, the secret resolved from id-vault over mTLS, and the request
    // reached the backend role lookup (`NoopRdbPort` knows no database roles).
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayS3,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| {
            resp.status() == StatusCode::FORBIDDEN
                && String::from_utf8_lossy(resp.body())
                    .contains("database role from secretArn does not exist")
        },
    )
    .await;
    let roles = vault_roles.lock().clone();
    assert!(!roles.is_empty(), "secretArn lookup must reach id-vault");
    assert!(
        roles.iter().all(|r| *r == PeerRole::GatewayRdb),
        "gw-rdb must dial id-vault as PeerRole::GatewayRdb: {roles:?}"
    );
    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
}
