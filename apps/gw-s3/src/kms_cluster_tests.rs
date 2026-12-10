//! `gw-s3` -> `gamja-id` SSE-KMS roundtrip over cluster HTTP/2 mTLS: the production
//! [`HttpSseKmsAdapter`] (`PeerRole::GatewayS3` leaf) dials an `https://` id-vault-shaped
//! `serve_api_http` listener (`PeerRole::IdVault` leaf, id-vault's `[Edge, GatewayRdb,
//! GatewayS3]` allowlist) and roundtrips `GenerateDataKey` + `Decrypt` with SigV4 `kms` scope.

use crate::{config::KmsSettings, kms::HttpSseKmsAdapter};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use contracts::SecretString;
use gateway_kit::http::{
    HttpServerConfig, PeerRole, serve_api_http, test_support::ClusterTestPki, verified_peer,
};
use http::{Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use s3::SseKmsPort;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch};

const DEK: [u8; 32] = [0x7a; 32];

#[tokio::test]
async fn sse_kms_roundtrips_to_id_vault_over_cluster_h2_mtls() {
    let pki = ClusterTestPki::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop_tx, stop_rx) = watch::channel(false);
    let seen = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen);
    let server = tokio::spawn(serve_api_http(
        listener,
        Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
        HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
            .with_allowed_roles([PeerRole::Edge, PeerRole::GatewayRdb, PeerRole::GatewayS3]),
        stop_rx,
        move |req: http::Request<hyper::body::Incoming>, _peer| {
            let seen = Arc::clone(&seen_srv);
            async move {
                let role = verified_peer(req.extensions()).map(|p| p.role);
                assert_eq!(role, Some(PeerRole::GatewayS3));
                assert_eq!(req.version(), Version::HTTP_2, "cluster client must use h2");
                let target = req.headers()["x-amz-target"].to_str().unwrap().to_owned();
                let auth = req.headers()["authorization"].to_str().unwrap().to_owned();
                assert!(auth.contains("/us-east-1/kms/aws4_request"), "{auth}");
                let body: Value =
                    serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes())
                        .unwrap();
                let resp = match target.as_str() {
                    "TrentService.GenerateDataKey" => json!({
                        "KeyId": "arn:gamja:kms:us-east-1:0001:key/k1",
                        "Plaintext": STANDARD.encode(DEK),
                        "CiphertextBlob": STANDARD.encode(b"wrapped-dek"),
                    }),
                    "TrentService.Decrypt" => {
                        assert_eq!(body["CiphertextBlob"], STANDARD.encode(b"wrapped-dek"));
                        json!({
                            "KeyId": "arn:gamja:kms:us-east-1:0001:key/k1",
                            "Plaintext": STANDARD.encode(DEK),
                        })
                    }
                    other => panic!("unexpected KMS target {other}"),
                };
                seen.lock().push(target);
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/x-amz-json-1.1")
                    .body(Full::new(Bytes::from(resp.to_string())))
                    .unwrap()
            }
        },
    ));

    let settings = KmsSettings {
        endpoint: Some(format!("https://localhost:{port}")),
        region: Some("us-east-1".into()),
        default_key_id: Some("alias/gamja/s3".into()),
        access_key_id: Some("AKIA_KMS_TEST".into()),
        secret_access_key: Some(SecretString::new("secret-kms-key")),
        session_token: None,
    };
    let adapter =
        HttpSseKmsAdapter::from_settings(&settings, Some(pki.slot(PeerRole::GatewayS3, "gw-s3-0")))
            .unwrap()
            .unwrap();
    let ctx = BTreeMap::from([("bucket".into(), "b1".into())]);
    let dk = adapter.generate_data_key(None, &ctx).await.unwrap();
    assert_eq!(dk.plaintext.as_slice(), &DEK);
    let pt = adapter
        .decrypt(Some(&dk.key_id), &dk.ciphertext_blob, &ctx)
        .await
        .unwrap();
    assert_eq!(pt.as_slice(), &DEK);
    assert_eq!(
        *seen.lock(),
        ["TrentService.GenerateDataKey", "TrentService.Decrypt"]
    );

    // A peer role outside id-vault's allowlist never reaches the KMS handler.
    let outsider = HttpSseKmsAdapter::from_settings(
        &settings,
        Some(pki.slot(PeerRole::GatewayTable, "gw-table-0")),
    )
    .unwrap()
    .unwrap();
    assert!(outsider.generate_data_key(None, &ctx).await.is_err());
    assert_eq!(seen.lock().len(), 2);

    let _ = stop_tx.send(true);
    let _ = server.await;
}
