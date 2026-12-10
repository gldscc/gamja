//! id-vault over cluster HTTP/2 mTLS: the shared listener contract (SigV4 `:authority` without
//! `Host`, `Host`/`:authority` mismatch `400`, unauthorized `PeerRole` `403`) on the same
//! `serve_api_http` + `handle_hyper_request` composition and peer allowlist
//! (`listener_peer_roles()`) as the id-vault node.

use crate::{
    crypto::StaticAutoUnseal,
    http::{handle_hyper_request, listener_peer_roles},
    tests::open_test_vault,
};
use bytes::Bytes;
use gateway_kit::http::test_support::{
    ClusterTestPki, SignedCall, assert_cluster_api_contract, signed_h2_request,
};
use gateway_kit::http::{HttpServerConfig, PeerRole, serve_api_http, verified_peer};
use http::{HeaderMap, HeaderValue};
use http::{Method, StatusCode};
use http_body_util::BodyExt;
use std::{sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

#[tokio::test]
async fn cluster_h2_listener_contract() {
    let handle = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32])))
        .await
        .unwrap();
    handle.svc.bootstrap_auto_unseal().unwrap();
    let svc = Arc::clone(&handle.svc);
    let mut admin = HeaderMap::new();
    admin.insert("authorization", HeaderValue::from_static("Bearer adm-tok"));
    let minted = svc
        .handle_raw(
            &Method::POST,
            "/v1/sys/authz/static-key",
            &admin,
            Bytes::from(
                serde_json::to_vec(&serde_json::json!({
                    "name": "cluster-contract",
                    "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:*","Resource":"*"}]}"#
                }))
                .unwrap(),
            ),
            None,
        )
        .await;
    assert_eq!(minted.status(), StatusCode::OK);
    let minted: serde_json::Value =
        serde_json::from_slice(&minted.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ak = minted["access_key"].as_str().unwrap().to_owned();
    let sk = minted["secret_access_key"].as_str().unwrap().to_owned();
    let pki = ClusterTestPki::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(serve_api_http(
        listener,
        Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
        HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
            .with_allowed_roles(listener_peer_roles()),
        stop_rx,
        move |req: http::Request<hyper::body::Incoming>, peer: Option<std::net::SocketAddr>| {
            let svc = Arc::clone(&svc);
            async move {
                let principal = verified_peer(req.extensions()).cloned();
                handle_hyper_request(svc, req, peer.map(|p| p.ip()), principal.as_ref()).await
            }
        },
    ));
    let body = b"Action=GetCallerIdentity&Version=2011-06-15";
    let call = SignedCall {
        method: Method::POST,
        path: "/",
        service: "sts",
        region: "us-east-1",
        headers: &[("content-type", "application/x-www-form-urlencoded")],
        body,
    };
    assert_cluster_api_contract(
        &pki,
        addr,
        PeerRole::Edge,
        PeerRole::GatewayTable,
        || signed_h2_request(addr.port(), &ak, &sk, &call),
        |resp| {
            resp.status() == StatusCode::OK && String::from_utf8_lossy(resp.body()).contains(&ak)
        },
    )
    .await;
    stop_tx.send(true).unwrap();
    server.await.unwrap().unwrap();
}
