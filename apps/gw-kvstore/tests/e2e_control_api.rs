//! Cross-boundary E2E integration tests for `gamja-gw-kvstore` `:8088` HTTP/2 + mTLS control
//! plane (Gamja native `/v1/kvstore/clusters` JSON + AWS ElastiCache Query/JSON compatibility)
//! and `:6379` RESP2/RESP3 data plane with strict tenant isolation.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use auth::sigv4::{SIGV4_ALGORITHM, derive_signing_key};
use bytes::Bytes;
use common::{
    LiveKvStoreStack, PresignTokenParams, create_oidc_role_in_ns, generate_kvstore_auth_token,
    mint_akia_key_in_ns,
};
use contracts::authz::Arn;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kvstore::RespValue;
use model::time::{format_amz_date, now_secs};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type HmacSha256 = Hmac<Sha256>;

struct SigV4Creds<'a> {
    service: &'a str,
    ak: &'a str,
    sk: &'a str,
}

struct MtlsMaterial<'a> {
    ca_pem: &'a [u8],
    cert_pem: &'a [u8],
    key_pem: &'a [u8],
}

fn build_mtls_connector(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    alpn: &[&[u8]],
) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    let mut cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    TlsConnector::from(Arc::new(cfg))
}

fn sign_sigv4_headers(
    method: &str,
    path: &str,
    host: &str,
    body: &[u8],
    creds: &SigV4Creds<'_>,
    extra_headers: &[(&str, &str)],
) -> HeaderMap {
    let amz_date = format_amz_date(now_secs());
    let date_stamp = &amz_date[..8];
    let payload_hash = model::hex::encode(&Sha256::digest(body));

    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_str(host).unwrap());
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date).unwrap(),
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&payload_hash).unwrap(),
    );
    for &(k, v) in extra_headers {
        headers.insert(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }

    let mut signed: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_ascii_lowercase(),
                v.to_str().unwrap().trim().to_owned(),
            )
        })
        .collect();
    signed.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = signed
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_req =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let req_hash = model::hex::encode(&Sha256::digest(canonical_req.as_bytes()));
    let scope = format!("{date_stamp}/us-east-1/{}/aws4_request", creds.service);
    let string_to_sign = format!("{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{req_hash}");
    let key = derive_signing_key(creds.sk, date_stamp, "us-east-1", creds.service);
    let mut mac = HmacSha256::new_from_slice(key.as_slice()).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = model::hex::encode(&mac.finalize().into_bytes());
    let auth_val = format!(
        "{SIGV4_ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.ak
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&auth_val).unwrap(),
    );
    headers
}

async fn send_h2_mtls(
    addr: SocketAddr,
    tls_mat: &MtlsMaterial<'_>,
    method: Method,
    uri: &str,
    headers: HeaderMap,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let connector =
        build_mtls_connector(tls_mat.ca_pem, tls_mat.cert_pem, tls_mat.key_pem, &[b"h2"]);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req = Request::builder()
        .method(method)
        .uri(format!("https://{addr}{uri}"))
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    for (k, v) in headers {
        if let Some(name) = k
            && name != header::HOST
        {
            req.headers_mut().insert(name, v);
        }
    }
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn cross_protocol_native_elasticache_resp_and_tenant_isolation() {
    let stack = LiveKvStoreStack::start().await;
    let api_addr = stack.pod_a.api_addr();
    let host = api_addr.to_string();
    let edge_tls = MtlsMaterial {
        ca_pem: &stack.ca_pem,
        cert_pem: &stack.edge_cert_pem,
        key_pem: &stack.edge_key_pem,
    };

    // Tenant A uses an AWS `elasticache:*` / `arn:aws:elasticache:...` policy.
    let acme_aws_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["elasticache:*"],
            "Resource": ["arn:aws:elasticache:us-east-1:*:cluster:*", "arn:aws:elasticache:us-east-1:*:user:*"]
        }]
    }"#;
    let (acme_ak, acme_sk) =
        mint_akia_key_in_ns(&stack.id_authority, "acme", "acme-kv", acme_aws_policy).await;

    // Tenant A OIDC role uses a Gamja native `kvstore:*` / `arn:gamja:kvstore:...` policy.
    let acme_native_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*"],
            "Resource": ["arn:gamja:kvstore:us-east-1:acme:cluster:*", "arn:gamja:kvstore:us-east-1:acme:user:*"]
        }]
    }"#;
    let acme_oidc_role = create_oidc_role_in_ns(
        &stack.id_authority,
        "acme",
        "acme-oidc",
        "alice@acme.test",
        acme_native_policy,
    );
    let acme_jwt = stack.oidc.sign_jwt("alice@acme.test", &acme_oidc_role);

    // Tenant B has full permissions inside `beta` only.
    let beta_policy = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kvstore:*"],
            "Resource": ["arn:gamja:kvstore:us-east-1:beta:cluster:*", "arn:gamja:kvstore:us-east-1:beta:user:*"]
        }]
    }"#;
    let (beta_ak, beta_sk) =
        mint_akia_key_in_ns(&stack.id_authority, "beta", "beta-kv", beta_policy).await;
    stack.sync_all_pods_authz();

    let acme_ec = SigV4Creds {
        service: "elasticache",
        ak: &acme_ak,
        sk: &acme_sk,
    };
    let acme_kv = SigV4Creds {
        service: "kvstore",
        ak: &acme_ak,
        sk: &acme_sk,
    };
    let beta_ec = SigV4Creds {
        service: "elasticache",
        ak: &beta_ak,
        sk: &beta_sk,
    };

    // 1. mTLS PeerRole::Edge allowlist: wrong role (GatewayS3) is rejected fail-closed with 403.
    {
        let wrong_tls = MtlsMaterial {
            ca_pem: &stack.ca_pem,
            cert_pem: &stack.wrong_role_cert_pem,
            key_pem: &stack.wrong_role_key_pem,
        };
        let (st, _) = send_h2_mtls(
            api_addr,
            &wrong_tls,
            Method::GET,
            "/v1/kvstore/clusters",
            HeaderMap::new(),
            Vec::new(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "wrong PeerRole must be rejected with 403 by mTLS allowlist"
        );
    }

    // 2. Create cluster via Gamja native POST /v1/kvstore/clusters using Bearer OIDC JWT over H2+mTLS.
    let create_body = serde_json::to_vec(&json!({
        "cluster_id": "native-c1",
        "tags": { "env": "prod" }
    }))
    .unwrap();
    let mut bearer_hdrs = HeaderMap::new();
    bearer_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {acme_jwt}")).unwrap(),
    );
    bearer_hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let (st, raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::POST,
        "/v1/kvstore/clusters",
        bearer_hdrs.clone(),
        create_body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "body={}",
        String::from_utf8_lossy(&raw)
    );
    let created: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        created["arn"],
        "arn:gamja:kvstore:us-east-1:acme:cluster:native-c1"
    );
    assert_eq!(created["engine"], "kvstore");

    // 3. Immediately visible via AWS ElastiCache Query XML DescribeCacheClusters (SigV4 "elasticache").
    let query_body = b"Action=DescribeCacheClusters&CacheClusterId=native-c1".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &query_body,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, xml_bytes) =
        send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, query_body).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "xml={}",
        String::from_utf8_lossy(&xml_bytes)
    );
    let xml = String::from_utf8(xml_bytes).unwrap();
    let expected_aws_arn = Arn::kvstore_cluster("us-east-1", "acme", "native-c1").to_aws_arn();
    assert!(
        xml.contains(&format!("<ARN>{expected_aws_arn}</ARN>")),
        "xml={xml}"
    );
    assert!(xml.contains("<Engine>valkey</Engine>"), "xml={xml}");

    // 4. Create cluster via AWS ElastiCache X-Amz-Target JSON (SigV4 "kvstore" against AWS policy).
    let ec_create = serde_json::to_vec(&json!({
        "CacheClusterId": "ec-c2",
        "Engine": "valkey",
        "TransitEncryptionEnabled": true,
        "Tags": [{ "Key": "tier", "Value": "gold" }]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &ec_create,
        &acme_kv,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.CreateCacheCluster"),
        ],
    );
    let (st, ec_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, ec_create).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "body={}",
        String::from_utf8_lossy(&ec_raw)
    );
    let ec_json: Value = serde_json::from_slice(&ec_raw).unwrap();
    let ec_c2_aws_arn = ec_json["CacheCluster"]["ARN"].as_str().unwrap().to_owned();
    assert_eq!(
        ec_c2_aws_arn,
        Arn::kvstore_cluster("us-east-1", "acme", "ec-c2").to_aws_arn()
    );

    // 5. Immediately visible via Gamja native GET /v1/kvstore/clusters/ec-c2 with canonical ARN.
    let (st, get_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::GET,
        "/v1/kvstore/clusters/ec-c2",
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let get_json: Value = serde_json::from_slice(&get_raw).unwrap();
    assert_eq!(
        get_json["arn"],
        "arn:gamja:kvstore:us-east-1:acme:cluster:ec-c2"
    );
    assert_eq!(get_json["tags"]["tier"], "gold");

    // 6. Modify via PATCH /v1/kvstore/clusters/native-c1 and ElastiCache ModifyCacheCluster.
    let patch_body = serde_json::to_vec(&json!({ "tls_enabled": false })).unwrap();
    let (st, patch_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::PATCH,
        "/v1/kvstore/clusters/native-c1",
        bearer_hdrs.clone(),
        patch_body,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let patch_json: Value = serde_json::from_slice(&patch_raw).unwrap();
    assert_eq!(patch_json["tls_enabled"], false);

    let mod_ec =
        b"Action=ModifyCacheCluster&CacheClusterId=native-c1&TransitEncryptionEnabled=true"
            .to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &mod_ec,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, mod_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, mod_ec).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&mod_raw)
            .contains("<TransitEncryptionEnabled>true</TransitEncryptionEnabled>")
    );

    // 7. ElastiCache Tag lifecycle: AddTagsToResource, ListTagsForResource, RemoveTagsFromResource.
    let add_tags = serde_json::to_vec(&json!({
        "ResourceName": ec_c2_aws_arn,
        "Tags": [{ "Key": "owner", "Value": "platform" }]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &add_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.AddTagsToResource"),
        ],
    );
    let (st, tag_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, add_tags).await;
    assert_eq!(st, StatusCode::OK);
    let tag_val: Value = serde_json::from_slice(&tag_raw).unwrap();
    assert_eq!(tag_val["TagList"].as_array().unwrap().len(), 2);

    let list_tags = serde_json::to_vec(&json!({ "ResourceName": ec_c2_aws_arn })).unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &list_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.ListTagsForResource"),
        ],
    );
    let (st, lt_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, list_tags).await;
    assert_eq!(st, StatusCode::OK);
    let lt_val: Value = serde_json::from_slice(&lt_raw).unwrap();
    assert_eq!(lt_val["TagList"].as_array().unwrap().len(), 2);

    let rm_tags = serde_json::to_vec(&json!({
        "ResourceName": ec_c2_aws_arn,
        "TagKeys": ["tier"]
    }))
    .unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &rm_tags,
        &acme_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.RemoveTagsFromResource"),
        ],
    );
    let (st, rm_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, rm_tags).await;
    assert_eq!(st, StatusCode::OK);
    let rm_val: Value = serde_json::from_slice(&rm_raw).unwrap();
    assert_eq!(rm_val["TagList"].as_array().unwrap().len(), 1);
    assert_eq!(rm_val["TagList"][0]["Key"], "owner");

    // 8. Unsupported ElastiCache action fails closed with UnsupportedOperation.
    let unsup = b"Action=CreateSnapshot&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &unsup,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, unsup_raw) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, unsup).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8_lossy(&unsup_raw).contains("<Code>UnsupportedOperation</Code>"));

    // 9. Cross-tenant isolation: Tenant B cannot see or tag Tenant A's clusters.
    let beta_desc = b"Action=DescribeCacheClusters&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &beta_desc,
        &beta_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, beta_raw) =
        send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, beta_desc).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(String::from_utf8_lossy(&beta_raw).contains("CacheClusterNotFoundFault"));

    let beta_tags = serde_json::to_vec(&json!({ "ResourceName": ec_c2_aws_arn })).unwrap();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &beta_tags,
        &beta_ec,
        &[
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonElastiCache.ListTagsForResource"),
        ],
    );
    let (st, _) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, beta_tags).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 10. Data plane (:6379 RESP2/RESP3) works for Tenant A and is isolated from Tenant B.
    let resp_host = stack.pod_a.resp_addr().to_string();
    let acme_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: &resp_host,
        region: "us-east-1",
        service: "elasticache",
        user: "app-a",
        access_key: &acme_ak,
        secret_key: &acme_sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 300,
    });
    let beta_tok = generate_kvstore_auth_token(&PresignTokenParams {
        host_port: &resp_host,
        region: "us-east-1",
        service: "kvstore",
        user: "app-b",
        access_key: &beta_ak,
        secret_key: &beta_sk,
        session_token: None,
        epoch_secs: now_secs(),
        expires_secs: 300,
    });
    let mut cli_a = stack.connect_pod_a_tls().await;
    assert_eq!(
        cli_a.cmd(&["AUTH", "app-a", &acme_tok]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    assert_eq!(
        cli_a.cmd(&["SET", "shared-key", "acme-secret"]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    let mut cli_b = stack.connect_pod_a_tls().await;
    assert_eq!(
        cli_b.cmd(&["AUTH", "app-b", &beta_tok]).await,
        RespValue::SimpleString(Bytes::from_static(b"OK"))
    );
    assert_eq!(cli_b.cmd(&["GET", "shared-key"]).await, RespValue::Null);

    // 11. Delete clusters via DeleteCacheCluster and native DELETE /v1/kvstore/clusters/{id}.
    let del_ec = b"Action=DeleteCacheCluster&CacheClusterId=ec-c2".to_vec();
    let hdrs = sign_sigv4_headers(
        "POST",
        "/",
        &host,
        &del_ec,
        &acme_ec,
        &[("content-type", "application/x-www-form-urlencoded")],
    );
    let (st, _) = send_h2_mtls(api_addr, &edge_tls, Method::POST, "/", hdrs, del_ec).await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::DELETE,
        "/v1/kvstore/clusters/native-c1",
        bearer_hdrs.clone(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, list_raw) = send_h2_mtls(
        api_addr,
        &edge_tls,
        Method::GET,
        "/v1/kvstore/clusters",
        bearer_hdrs,
        Vec::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_json: Value = serde_json::from_slice(&list_raw).unwrap();
    assert_eq!(list_json["clusters"].as_array().unwrap().len(), 0);

    stack.shutdown().await;
}
