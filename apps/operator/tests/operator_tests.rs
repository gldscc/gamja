//! Deterministic unit and in-process integration tests for `gamja-operator`.
//!
//! Covers:
//! 1. Lease-based leader election (`tower-test` mocked API server): two replicas, single leader,
//!    and failover within one lease duration.
//! 2. `TokenRequest` (`tower-test` mocked API server): strictly for SA `gamja-stack` with the
//!    configured audience and 15-minute expiry, plus 404/403 error mapping and 1h idle eviction.
//! 3. End-to-end per-namespace web-identity exchange against an in-process `id-vault` STS:
//!    allowed namespace succeeds with `ASIA...` session credentials, and a role whose trust
//!    names another namespace fails with `IdentityError::Denied`.
//! 4. Config parsing/jitter and `:8080` `/healthz`, `/readyz`, `/metrics` HTTP endpoints.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used)]

use auth::{
    Authority, Config as AuthConfig, OidcConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    oidc::JwtAlgorithm,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    table::{PlatformTableClient, PlatformTableEnsurePort, TablePort},
    test_support::MemTable,
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use gamja_operator::{
    ElectionState, IDLE_EVICTION_SECS, IdentityError, LeaderElectionConfig, LeaseElector,
    NamespaceCredentials, OPERATOR_SERVICE_ACCOUNT, OperatorConfig, OperatorMetrics,
    TOKEN_EXPIRATION_SECONDS, server::OperatorHttpServer,
};
use gateway_kit::http::{HttpServerConfig, serve_api_http};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::StaticAutoUnseal,
    idp::InMemoryMailSender,
    tables::{VaultStore, ensure_vault_tables},
};
use k8s_openapi::api::{
    authentication::v1::{TokenRequest, TokenRequestStatus},
    coordination::v1::Lease,
};
use kube::{Client, client::Body as KubeBody};
use model::{
    Result,
    time::{Clock, now_ms, now_secs},
};
use parking_lot::Mutex;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;
use tower_test::mock;
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest};

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new_ms(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    fn advance_secs(&self, secs: u64) {
        self.0
            .fetch_add(secs.saturating_mul(1000), Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct MockLeaseStore {
    lease: Option<Lease>,
    version: u64,
}

impl MockLeaseStore {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            lease: None,
            version: 0,
        }))
    }
}

fn spawn_mock_lease_api(
    store: Arc<Mutex<MockLeaseStore>>,
) -> (Client, tokio::task::JoinHandle<()>) {
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let client = Client::new(mock_service, "gamja-system");
    let task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            let body_bytes = req
                .into_body()
                .collect()
                .await
                .expect("collect mock request body")
                .to_bytes();

            let resp = handle_lease_request(&store, &method, &path, &body_bytes);
            send.send_response(resp);
        }
    });
    (client, task)
}

fn handle_lease_request(
    store: &Arc<Mutex<MockLeaseStore>>,
    method: &Method,
    path: &str,
    body: &[u8],
) -> Response<KubeBody> {
    let mut state = store.lock();
    match (method, path) {
        (
            &Method::GET,
            "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases/gamja-operator-leader",
        ) => {
            if let Some(lease) = &state.lease {
                json_response(StatusCode::OK, lease)
            } else {
                k8s_status(StatusCode::NOT_FOUND, "NotFound", "lease not found")
            }
        }
        (&Method::POST, "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases") => {
            if state.lease.is_some() {
                return k8s_status(StatusCode::CONFLICT, "AlreadyExists", "lease exists");
            }
            let mut lease: Lease = serde_json::from_slice(body).expect("valid Lease JSON");
            state.version += 1;
            lease.metadata.resource_version = Some(state.version.to_string());
            state.lease = Some(lease.clone());
            json_response(StatusCode::CREATED, &lease)
        }
        (
            &Method::PUT,
            "/apis/coordination.k8s.io/v1/namespaces/gamja-system/leases/gamja-operator-leader",
        ) => {
            let mut incoming: Lease = serde_json::from_slice(body).expect("valid Lease JSON");
            let current_rv = state
                .lease
                .as_ref()
                .and_then(|l| l.metadata.resource_version.as_deref());
            let incoming_rv = incoming.metadata.resource_version.as_deref();
            if current_rv != incoming_rv {
                return k8s_status(StatusCode::CONFLICT, "Conflict", "resourceVersion mismatch");
            }
            state.version += 1;
            incoming.metadata.resource_version = Some(state.version.to_string());
            state.lease = Some(incoming.clone());
            json_response(StatusCode::OK, &incoming)
        }
        _ => k8s_status(
            StatusCode::NOT_FOUND,
            "NotFound",
            &format!("unexpected path: {method} {path}"),
        ),
    }
}

fn json_response<T: serde::Serialize>(status: StatusCode, value: &T) -> Response<KubeBody> {
    let bytes = serde_json::to_vec(value).expect("serialize JSON");
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(KubeBody::from(bytes))
        .expect("build response")
}

fn k8s_status(status: StatusCode, reason: &str, message: &str) -> Response<KubeBody> {
    json_response(
        status,
        &json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": message,
            "reason": reason,
            "code": status.as_u16(),
        }),
    )
}

#[tokio::test]
async fn leader_election_single_leader_and_failover_within_one_lease() {
    let store = MockLeaseStore::new();
    let clock = FakeClock::new_ms(1_700_000_000_000);
    let (client_a, task_a) = spawn_mock_lease_api(store.clone());
    let (client_b, task_b) = spawn_mock_lease_api(store.clone());

    let cfg_a = LeaderElectionConfig {
        lease_name: "gamja-operator-leader".to_owned(),
        namespace: "gamja-system".to_owned(),
        holder_identity: "replica-a".to_owned(),
        lease_duration: Duration::from_secs(15),
        renew_period: Duration::from_secs(5),
    };
    let cfg_b = LeaderElectionConfig {
        holder_identity: "replica-b".to_owned(),
        ..cfg_a.clone()
    };

    let elector_a = LeaseElector::with_clock(client_a, cfg_a, clock.clone());
    let elector_b = LeaseElector::with_clock(client_b, cfg_b, clock.clone());

    // Replica A acquires first; replica B sees an active lease and stays follower.
    assert_eq!(elector_a.step().await, ElectionState::Leader);
    assert_eq!(elector_b.step().await, ElectionState::Follower);

    // At +5s (one renew period), replica A renews; replica B still cannot take over.
    clock.advance_secs(5);
    assert_eq!(elector_a.step().await, ElectionState::Leader);
    assert_eq!(elector_b.step().await, ElectionState::Follower);

    // Replica A stops renewing. Before the 15s lease expires (+14s), B stays follower.
    clock.advance_secs(14);
    assert_eq!(elector_b.step().await, ElectionState::Follower);

    // At +15s (within one lease duration), replica B takes over cleanly.
    clock.advance_secs(1);
    assert_eq!(elector_b.step().await, ElectionState::Leader);

    // Lease metadata records the new holder and incremented transition count.
    let lease = store.lock().lease.clone().expect("lease exists");
    let spec = lease.spec.expect("lease spec");
    assert_eq!(spec.holder_identity.as_deref(), Some("replica-b"));
    assert_eq!(spec.lease_transitions, Some(1));

    // Stale replica A now observes B's active lease and steps down to follower.
    assert_eq!(elector_a.step().await, ElectionState::Follower);

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn token_request_targets_gamja_stack_with_audience_and_maps_errors() {
    #[derive(Clone)]
    struct RecordedTokenRequest {
        path: String,
        audiences: Vec<String>,
        expiration_seconds: Option<i64>,
    }

    let recorded: Arc<Mutex<Vec<RecordedTokenRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = recorded.clone();
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let kube_client = Client::new(mock_service, "gamja-system");

    let api_task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            let body_bytes = req
                .into_body()
                .collect()
                .await
                .expect("read body")
                .to_bytes();

            assert_eq!(method, Method::POST);
            let parsed: TokenRequest = serde_json::from_slice(&body_bytes).expect("TokenRequest");
            recorded_srv.lock().push(RecordedTokenRequest {
                path: path.clone(),
                audiences: parsed.spec.audiences.clone(),
                expiration_seconds: parsed.spec.expiration_seconds,
            });

            if path.contains("/namespaces/missing-sa/") {
                send.send_response(k8s_status(
                    StatusCode::NOT_FOUND,
                    "NotFound",
                    "serviceaccounts \"gamja-stack\" not found",
                ));
            } else if path.contains("/namespaces/untrusted-ns/") {
                send.send_response(k8s_status(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "cannot create resource serviceaccounts/token",
                ));
            } else {
                let mut reply = parsed;
                reply.status = Some(TokenRequestStatus {
                    token: "mock-projected-token".to_owned(),
                    expiration_timestamp: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                        k8s_openapi::jiff::Timestamp::UNIX_EPOCH,
                    ),
                });
                send.send_response(json_response(StatusCode::CREATED, &reply));
            }
        }
    });

    // Local stub STS server returning 403 AccessDenied so TokenRequest succeeds first and we can
    // inspect the exact TokenRequest payload sent to Kubernetes.
    let sts_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind stub STS");
    let sts_endpoint = format!("http://{}", sts_listener.local_addr().expect("addr"));
    let (stop_tx, stop_rx) = watch::channel(false);
    let sts_task = tokio::spawn(serve_api_http(
        sts_listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        stop_rx,
        |_req, _| async move {
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(header::CONTENT_TYPE, "text/xml")
                .body(Full::new(Bytes::from_static(
                    b"<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>",
                )))
                .expect("resp")
        },
    ));

    let clock = FakeClock::new_ms(1_700_000_000_000);
    let creds = NamespaceCredentials::with_clock(
        kube_client,
        HttpClient::new(HttpClientConfig::default()).expect("http client"),
        sts_endpoint,
        "custom-gamja-sts",
        clock.clone(),
    );

    // 1. Valid namespace sends TokenRequest strictly for SA `gamja-stack` with configured audience.
    let err = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/Stack")
        .await
        .expect_err("stub STS denies");
    assert!(matches!(err, IdentityError::Denied { .. }), "{err:?}");

    // 2. Missing SA (404) -> IdentityError::MissingServiceAccount.
    let err = creds
        .credentials_for("missing-sa", "arn:gamja:iam::acme:role/Stack")
        .await
        .expect_err("404");
    assert_eq!(
        err,
        IdentityError::MissingServiceAccount {
            namespace: "missing-sa".to_owned(),
            service_account: OPERATOR_SERVICE_ACCOUNT.to_owned(),
        }
    );

    // 3. RBAC 403 -> IdentityError::NamespaceNotEnrolled.
    let err = creds
        .credentials_for("untrusted-ns", "arn:gamja:iam::acme:role/Stack")
        .await
        .expect_err("403");
    assert_eq!(
        err,
        IdentityError::NamespaceNotEnrolled {
            namespace: "untrusted-ns".to_owned(),
        }
    );

    // Verify all TokenRequests targeted SA `gamja-stack` with audience `custom-gamja-sts` and 15m expiry.
    let seen = recorded.lock().clone();
    assert_eq!(seen.len(), 3);
    assert_eq!(
        seen[0].path,
        format!("/api/v1/namespaces/tenant-a/serviceaccounts/{OPERATOR_SERVICE_ACCOUNT}/token")
    );
    for req in &seen {
        assert!(
            req.path.ends_with(&format!(
                "/serviceaccounts/{OPERATOR_SERVICE_ACCOUNT}/token"
            )),
            "unexpected path: {}",
            req.path
        );
        assert_eq!(req.audiences, vec!["custom-gamja-sts".to_owned()]);
        assert_eq!(req.expiration_seconds, Some(TOKEN_EXPIRATION_SECONDS));
    }

    // 4. Cached providers are evicted after 1 hour idle.
    assert_eq!(creds.cached_len(), 3);
    clock.advance_secs(IDLE_EVICTION_SECS - 1);
    assert_eq!(creds.evict_idle(), 0);
    clock.advance_secs(1);
    assert_eq!(creds.evict_idle(), 3);
    assert_eq!(creds.cached_len(), 0);

    let _ = stop_tx.send(true);
    let _ = sts_task.await;
    api_task.abort();
}

#[tokio::test]
async fn web_identity_against_in_process_id_vault_sts_enforces_namespace_trust() -> Result<()> {
    // 1. Start a local Ed25519 OIDC discovery + JWKS endpoint representing Kubernetes' OIDC issuer.
    let signing_key = SigningKey::from_bytes(&[0x37u8; 32]);
    let verifying_key = signing_key.verifying_key();
    let x_b64 = URL_SAFE_NO_PAD.encode(verifying_key.as_bytes());
    let jwks_json = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k8s-key-1",
            "alg": "EdDSA",
            "use": "sig",
            "x": x_b64,
        }]
    });
    let der = signing_key.to_pkcs8_der().expect("pkcs8 der");
    let encoding_key = jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes());

    let jwks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let jwks_addr = jwks_listener.local_addr()?;
    let issuer = format!("http://{jwks_addr}");
    let (jwks_stop, jwks_stopping) = watch::channel(false);
    let iss_for_oidc = issuer.clone();
    let jwks_for_oidc = jwks_json.clone();
    let jwks_task = tokio::spawn(serve_api_http(
        jwks_listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        jwks_stopping,
        move |req, _| {
            let iss = iss_for_oidc.clone();
            let jwks = jwks_for_oidc.clone();
            async move {
                let body = match req.uri().path() {
                    "/.well-known/openid-configuration" => json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/openid/v1/jwks"),
                        "code_challenge_methods_supported": ["S256"],
                    }),
                    "/openid/v1/jwks" => jwks,
                    _ => json!({}),
                };
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(body.to_string())))
                    .expect("oidc resp")
            }
        },
    ));

    // 2. Open an in-process IdVaultService trusting the mock K8s OIDC issuer.
    let mem = Arc::new(MemTable::default());
    let ids = ensure_vault_tables(mem.as_ref(), mem.as_ref())?;
    let table_port: Arc<dyn TablePort> = Arc::clone(&mem) as Arc<dyn TablePort>;
    let platform_tables = PlatformTableClient::new(
        Arc::clone(&table_port),
        Arc::clone(&mem) as Arc<dyn PlatformTableEnsurePort>,
    );
    let mut auth_cfg = AuthConfig::new("http://127.0.0.1:8084")?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.authz.security_max_staleness_secs = 3600;
    let mut oidc = OidcConfig::new(&issuer, "gamja-sts");
    oidc.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
    auth_cfg.providers.oidc = Some(oidc);
    let authority = Authority::new(platform_tables, auth_cfg).await?;
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x22u8; 32]));
    let svc = IdVaultService::new(
        VaultStore::new(table_port, ids),
        authority,
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            ..IdVaultConfig::default()
        },
        Some(Arc::new(InMemoryMailSender::default())),
    );
    svc.bootstrap_auto_unseal()?;

    let root = ActorAuthority::root();
    svc.authority.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".to_owned(),
            name: "stack-rw".to_owned(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": ["s3:*"],
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;
    for (role_name, allowed_ns) in [("TenantARole", "tenant-a"), ("TenantBRole", "tenant-b")] {
        svc.authority.authz_store().upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "acme".to_owned(),
                name: role_name.to_owned(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringEquals": {
                                "gamja:sub": format!("system:serviceaccount:{allowed_ns}:gamja-stack")
                            }
                        }
                    }]
                })
                .to_string(),
                attached_policies: vec!["stack-rw".to_owned()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }
    svc.authority.sync_authz_epoch()?;

    // 3. Serve the in-process IdVaultService over loopback HTTP for WebIdentityProvider.
    let sts_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sts_endpoint = format!("http://{}", sts_listener.local_addr()?);
    let (sts_stop, sts_stopping) = watch::channel(false);
    let sts_svc = svc.clone();
    let sts_task = tokio::spawn(serve_api_http(
        sts_listener,
        None,
        HttpServerConfig::api(4, Duration::from_secs(5), Duration::from_millis(200)),
        sts_stopping,
        move |req, peer| {
            let svc = sts_svc.clone();
            async move {
                id_vault::http::handle_hyper_request(svc, req, peer.map(|a| a.ip()), None).await
            }
        },
    ));

    // 4. Mock Kubernetes API server that mints a real EdDSA JWT for the requested namespace's SA.
    let (mock_service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let kube_client = Client::new(mock_service, "gamja-system");
    let issuer_for_k8s = issuer.clone();
    let k8s_task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let path = req.uri().path().to_owned();
            let ns = path
                .strip_prefix("/api/v1/namespaces/")
                .and_then(|rest| rest.split('/').next())
                .expect("namespace segment");
            let body_bytes = req.into_body().collect().await.expect("body").to_bytes();
            let mut token_req: TokenRequest =
                serde_json::from_slice(&body_bytes).expect("TokenRequest");
            let aud = token_req
                .spec
                .audiences
                .first()
                .cloned()
                .unwrap_or_default();
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.kid = Some("k8s-key-1".to_owned());
            let now = now_secs();
            let claims = json!({
                "iss": issuer_for_k8s,
                "sub": format!("system:serviceaccount:{ns}:{OPERATOR_SERVICE_ACCOUNT}"),
                "aud": aud,
                "iat": now,
                "exp": now + 900,
            });
            let jwt = jsonwebtoken::encode(&header, &claims, &encoding_key).expect("sign jwt");
            token_req.status = Some(TokenRequestStatus {
                token: jwt,
                expiration_timestamp: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
                    k8s_openapi::jiff::Timestamp::from_second(
                        i64::try_from(now + 900).unwrap_or(i64::MAX),
                    )
                    .expect("ts"),
                ),
            });
            send.send_response(json_response(StatusCode::CREATED, &token_req));
        }
    });

    // 5. Allowed namespace receives valid ASIA... session credentials; mismatched namespace is denied.
    let creds = NamespaceCredentials::new(
        kube_client,
        HttpClient::new(HttpClientConfig::default())?,
        sts_endpoint,
        "gamja-sts",
    );

    let session = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/TenantARole")
        .await
        .expect("allowed namespace must receive STS session credentials");
    assert!(
        session.access_key_id.starts_with("ASIA"),
        "expected ASIA temporary key, got {}",
        session.access_key_id
    );
    assert!(session.session_token.is_some());

    let denied = creds
        .credentials_for("tenant-a", "arn:gamja:iam::acme:role/TenantBRole")
        .await
        .expect_err("role trusting another namespace must be denied");
    assert!(
        matches!(denied, IdentityError::Denied { .. }),
        "expected IdentityError::Denied, got {denied:?}"
    );

    let _ = sts_stop.send(true);
    let _ = jwks_stop.send(true);
    let _ = sts_task.await;
    let _ = jwks_task.await;
    k8s_task.abort();
    Ok(())
}

#[tokio::test]
async fn config_validation_jitter_and_probe_metrics_endpoints() -> Result<()> {
    let cfg = OperatorConfig::from_toml_str(
        r#"
        gamja_endpoint = "https://gamja.storage.svc.cluster.local:8443"
        region = "us-east-1"
        sts_audience = "gamja-sts"
        "#,
    )?;
    assert_eq!(cfg.resync_interval_s, 300);
    assert_eq!(cfg.max_concurrent_reconciles, 8);
    assert_eq!(cfg.lease_name, "gamja-operator-leader");
    assert_eq!(cfg.lease_duration_s, 15);
    assert_eq!(cfg.renew_period_s, 5);
    for seed in 0..32u64 {
        let d = cfg.jittered_resync_interval(seed);
        assert!(d >= Duration::from_secs(270) && d <= Duration::from_secs(330));
    }

    // Reject insecure non-loopback endpoint and invalid renew/lease ratio.
    assert!(
        OperatorConfig::from_toml_str(r#"gamja_endpoint = "http://gamja.example.com""#).is_err()
    );
    assert!(
        OperatorConfig::from_toml_str(
            r#"
            gamja_endpoint = "https://gamja.example.com"
            lease_duration_s = 10
            renew_period_s = 10
            "#
        )
        .is_err()
    );

    // Verify /healthz, /readyz, and /metrics (with reconcile_total and reconcile_duration_seconds).
    let metrics = Arc::new(OperatorMetrics::new());
    let server = OperatorHttpServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        metrics.clone(),
    )
    .await?;
    let base = format!("http://{}", server.addr());
    let http = HttpClient::new(HttpClientConfig::default())?;

    let health = http
        .send(HttpRequest::get(format!("{base}/healthz")))
        .await?;
    assert_eq!(health.status, StatusCode::OK);

    let not_ready = http
        .send(HttpRequest::get(format!("{base}/readyz")))
        .await?;
    assert_eq!(not_ready.status, StatusCode::SERVICE_UNAVAILABLE);

    metrics.set_ready(true);
    metrics.set_leader(true);
    metrics.record_reconcile("GamjaStack", "ok", Duration::from_millis(42));

    let ready = http
        .send(HttpRequest::get(format!("{base}/readyz")))
        .await?;
    assert_eq!(ready.status, StatusCode::OK);

    let prom = http
        .send(HttpRequest::get(format!("{base}/metrics")))
        .await?;
    assert_eq!(prom.status, StatusCode::OK);
    let text = String::from_utf8(prom.body.to_vec()).expect("utf8 metrics");
    assert!(text.contains("reconcile_total{kind=\"GamjaStack\",result=\"ok\"} 1"));
    assert!(text.contains("reconcile_duration_seconds_bucket{kind=\"GamjaStack\",le=\"0.05\"} 1"));
    assert!(text.contains("reconcile_duration_seconds_count{kind=\"GamjaStack\"} 1"));
    assert!(text.contains("gamja_operator_leader 1"));

    server.shutdown().await;
    let _ = now_ms();
    Ok(())
}
