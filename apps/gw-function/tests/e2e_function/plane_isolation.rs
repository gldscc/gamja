//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! token-bucket rate exhaustion, Invoke path-variant classification, live CP revocation
//! (`VerificationFreshness::LiveControlPlane`), production `:9090 /metrics` export, and drain
//! in `gamja-gw-function`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status};
use auth::{Authority, Config};
use contracts::table::PlatformTableClient;
use gamja_gw_function::FunctionGatewayConfig;
use gateway_kit::{PlaneBudgetLimitsWire, PlaneClass, PlaneIsolationLimitsWire};
use http::{Method, StatusCode, header};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::http_client::{HttpClient, HttpRequest};

struct FixedClock(u64);

impl model::time::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

async fn fetch_metrics(addr: SocketAddr) -> String {
    let client = HttpClient::new(Default::default()).unwrap();
    let resp = client
        .send(HttpRequest {
            method: Method::GET,
            url: format!("http://{addr}/metrics"),
            headers: Default::default(),
            body: bytes::Bytes::new(),
            timeout: Some(std::time::Duration::from_secs(5)),
            max_response_bytes: Some(1 << 20),
        })
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    String::from_utf8(resp.body.to_vec()).unwrap()
}

fn config_with_plane(wire: PlaneIsolationLimitsWire) -> FunctionGatewayConfig {
    let mut cfg = FunctionGatewayConfig::default();
    cfg.base.metrics_bind = None;
    cfg.base.plane_isolation = Some(wire);
    cfg
}

async fn revoke_fixture_key(fixture: &Fixture) {
    let tables = PlatformTableClient::from_unified(fixture.table().clone());
    let mut auth_cfg = Config::new("http://127.0.0.1:8087").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password = Some("Lambda-E2E-admin-2026!".to_owned().into());
    let admin_auth = Authority::new(tables, auth_cfg).await.unwrap();
    let sess = admin_auth
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            "Lambda-E2E-admin-2026!".to_owned().into(),
        )
        .await
        .unwrap();
    admin_auth
        .revoke_static_key(&sess.cookie, &sess.csrf_token, fixture.access_key())
        .await
        .unwrap();
}

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let cfg = config_with_plane(PlaneIsolationLimitsWire {
        preauth: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        control: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        data: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        concurrency_retry_after_secs: Some(2),
    });

    let fixture = Fixture::start_with_config(cfg).await;
    let create = fixture
        .create(
            "echo",
            ROLE,
            3,
            &[("index.js", "exports.handler = () => ({ ok: true });")],
        )
        .await;
    assert_status(&create, StatusCode::CREATED);

    let plane = Arc::clone(fixture.app.plane());
    let invoke_variants = [
        format!("{FUNCTIONS}/echo/invocations"),
        format!("{FUNCTIONS}/echo/invocations/"),
        format!("{FUNCTIONS}/echo/%69nvocations"),
        format!("{FUNCTIONS}/echo/%69nvocations/"),
    ];

    // 1. Saturate DP (data.max_concurrent = 1) -> every accepted Invoke variant gets 429 + Retry-After,
    //    while CP ListFunctions still gets 200.
    let dp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Data)
        .unwrap();
    for invoke_path in &invoke_variants {
        let dp_overflow = fixture
            .request(Method::POST, invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&dp_overflow, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(dp_overflow.headers[header::RETRY_AFTER], "2");
    }

    let cp_during_dp = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_during_dp, StatusCode::OK);
    drop(dp_permit);

    // 2. Saturate CP (control.max_concurrent = 1) -> CP ListFunctions gets 429 + Retry-After,
    //    while every accepted Invoke variant still gets 200 using Data capacity.
    let cp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Control)
        .unwrap();
    let cp_overflow = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_overflow, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers[header::RETRY_AFTER], "2");

    for invoke_path in &invoke_variants {
        let dp_during_cp = fixture
            .request(Method::POST, invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&dp_during_cp, StatusCode::OK);
    }
    drop(cp_permit);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate (429 + Retry-After) while CP stays free.
    let preauth_permit = plane.try_acquire_preauth().unwrap();
    assert_eq!(plane.snapshot().preauth.inflight, 1);
    assert_eq!(plane.snapshot().control.inflight, 0);
    let unauth = fixture.prepare(Method::GET, FUNCTIONS, None);
    let flood_reject = fixture.send(unauth).await;
    assert_status(&flood_reject, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(flood_reject.headers[header::RETRY_AFTER], "2");
    drop(preauth_permit);

    // 4. Verify exact plane counters on the controller snapshot.
    let snap = plane.snapshot();
    assert_eq!(snap.control.admitted_total, 3);
    assert_eq!(snap.data.admitted_total, 5);
    assert_eq!(snap.preauth.rejected_concurrency_total, 1);
    assert_eq!(snap.control.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_concurrency_total, 4);

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn startup_metrics_listener_exports_plane_counters() {
    use contracts::sqs::{
        CreateQueueResp, ReceiveMessageResp, SqsRpcResponse, encode_rpc_response,
    };
    use contracts::table::{PartitionDirectoryPort, PlatformTableEnsurePort, TablePort};
    use contracts::test_support::MemTable;
    use gateway_kit::http::PeerRole;
    use gateway_kit::http::test_support::{ClusterTestPki, SignedCall, h2_send, signed_h2_request};
    use transport::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, QosTier, RpcServiceExtension,
    };

    struct StaticSqsHandler(bytes::Bytes);

    impl CustomRouteHandler for StaticSqsHandler {
        fn handle(&self, _ctx: ExtensionContext) -> CustomRouteFuture {
            let bytes = self.0.clone();
            Box::pin(async move { Ok(bytes) })
        }
    }

    struct StartupSqsExtension;

    impl RpcServiceExtension for StartupSqsExtension {
        fn name(&self) -> &str {
            "startup-function-sqs-metrics-test"
        }

        fn register(&self, router: &mut MultiplexRouter) -> model::Result<()> {
            let create_bytes =
                encode_rpc_response(&SqsRpcResponse::CreateQueue(CreateQueueResp {
                    queue_url: "http://127.0.0.1:8085/_gamja/function-async".into(),
                    queue_arn: "arn:aws:sqs:us-east-1:_gamja:function-async".into(),
                }))?;
            let recv_bytes =
                encode_rpc_response(&SqsRpcResponse::ReceiveMessage(ReceiveMessageResp {
                    messages: vec![],
                }))?;
            for (path, bytes) in [
                ("/v1/sqs/create_queue", create_bytes),
                ("/v1/sqs/receive_message", recv_bytes),
            ] {
                router.register(
                    ExtensionRoute::new(
                        path,
                        ExtensionRbacPolicy::AnyAuthenticatedPeer,
                        Arc::new(StaticSqsHandler(bytes::Bytes::from(bytes))),
                    )
                    .with_qos(QosTier::P0),
                )?;
            }
            Ok(())
        }
    }

    let mem = Arc::new(MemTable::new());
    let mut auth_cfg = Config::new("http://127.0.0.1:8087").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password =
        Some("GwFunction-Metrics-Admin-1234!".to_owned().into());
    let admin = Authority::new(
        PlatformTableClient::from_unified(Arc::clone(&mem)),
        auth_cfg,
    )
    .await
    .unwrap();
    let sess = admin
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            "GwFunction-Metrics-Admin-1234!".to_owned().into(),
        )
        .await
        .unwrap();
    let created = admin
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-fn-metrics-key".into(),
                description: "startup metrics test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["lambda:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();

    let pki = ClusterTestPki::new();
    let (agent_cert, agent_key) = pki.leaf(PeerRole::Agent, "agent-fn-metrics");
    let (gw_cert, gw_key) = pki.leaf(PeerRole::GatewayFunction, "gw-fn-metrics");
    let edge = pki.slot(PeerRole::Edge, "edge-fn-metrics");
    let tls_dir = tempfile::tempdir().unwrap();
    let client_tls_dir = tls_dir.path().join("client-tls");
    transport::bootstrap::write_pki_files_atomic(
        &client_tls_dir,
        pki.ca_pem().as_bytes(),
        gw_cert.as_bytes(),
        gw_key.as_bytes(),
    )
    .unwrap();

    let mut table_svc = transport::TableServices::new(Arc::clone(&mem) as Arc<dyn TablePort>);
    table_svc.directory = Some(Arc::clone(&mem) as Arc<dyn PartitionDirectoryPort>);
    table_svc.platform_ensure = Some(Arc::clone(&mem) as Arc<dyn PlatformTableEnsurePort>);
    let svcs = transport::MultiplexServices::default()
        .with_table(table_svc)
        .with_extension(&StartupSqsExtension)
        .unwrap();
    let agent = transport::start_multiplex_tls(
        transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
        svcs,
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
        pki.ca_pem().as_bytes(),
    )
    .unwrap();

    let mut cfg = FunctionGatewayConfig::default();
    cfg.base.bind = "127.0.0.1:0".parse().unwrap();
    cfg.base.metrics_bind = Some("127.0.0.1:0".parse().unwrap());
    cfg.base.bootstrap = Some(transport::BootstrapSettings {
        controller_seeds: vec![],
        join_token: None,
        pki_dir: None,
        node_id: None,
        agent_addr: Some(agent.address().to_string()),
        tls_dir: Some(client_tls_dir),
        cert_dns: Vec::new(),
        cert_ips: Vec::new(),
    });
    cfg.auth.public_origin = "http://127.0.0.1:8087".into();
    cfg.auth.allow_insecure_loopback = true;
    cfg.runtime.max_isolates = 1;
    cfg.runtime.max_async_workers = 1;

    let gw = gamja_gw_function::gateway::FunctionGatewayNode::start(cfg)
        .await
        .unwrap();
    let metrics_addr = gw
        .metrics_addr()
        .expect("FunctionGatewayNode::start must bind configured metrics listener");

    let cp_req = signed_h2_request(
        gw.http_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::GET,
            path: FUNCTIONS,
            service: "lambda",
            region: "us-east-1",
            headers: &[],
            body: b"",
        },
    );
    let cp_resp = h2_send(&edge, gw.http_addr(), cp_req).await;
    assert_eq!(cp_resp.status(), StatusCode::OK);

    let dp_req = signed_h2_request(
        gw.http_addr().port(),
        &ak,
        &sk,
        &SignedCall {
            method: Method::POST,
            path: "/2015-03-31/functions/nonexistent/invocations",
            service: "lambda",
            region: "us-east-1",
            headers: &[("content-type", "application/json")],
            body: b"{}",
        },
    );
    let _dp_resp = h2_send(&edge, gw.http_addr(), dp_req).await;

    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"preauth\"} 2"),
        "missing/wrong preauth admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 1"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 1"),
        "missing/wrong DP admitted counter:\n{body}"
    );

    gw.shutdown().await.unwrap();
}

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    // Case A: Exhaust DP rate bucket (burst = 1) with a frozen clock -> second DP gets
    // 429 rate_limit deterministically while CP still admits.
    let dp_fixture = Fixture::start_with_config_and_clock(
        config_with_plane(PlaneIsolationLimitsWire {
            preauth: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            control: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            data: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1),
                burst: Some(1),
            }),
            concurrency_retry_after_secs: Some(3),
        }),
        Arc::new(FixedClock(1_000)),
    )
    .await;
    assert_status(
        &dp_fixture
            .create(
                "rate-dp",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let dp_invoke = format!("{FUNCTIONS}/rate-dp/invocations");
    let dp_a = dp_fixture
        .request(Method::POST, &dp_invoke, Some(json!({})), &[])
        .await;
    assert_status(&dp_a, StatusCode::OK);
    let dp_b = dp_fixture
        .request(Method::POST, &dp_invoke, Some(json!({})), &[])
        .await;
    assert_status(&dp_b, StatusCode::TOO_MANY_REQUESTS);
    assert!(dp_b.headers.contains_key(header::RETRY_AFTER));
    assert_status(
        &dp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        StatusCode::OK,
    );
    assert_eq!(
        dp_fixture
            .app
            .plane()
            .snapshot()
            .data
            .rejected_rate_limit_total,
        1
    );

    // Case B: Exhaust CP rate bucket (burst = 2: create + 1 list) with a frozen clock -> next CP
    // gets 429 rate_limit deterministically while DP Invoke still admits.
    let cp_fixture = Fixture::start_with_config_and_clock(
        config_with_plane(PlaneIsolationLimitsWire {
            preauth: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            control: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1),
                burst: Some(2),
            }),
            data: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            concurrency_retry_after_secs: Some(3),
        }),
        Arc::new(FixedClock(1_000)),
    )
    .await;
    assert_status(
        &cp_fixture
            .create(
                "rate-cp",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let cp_a = cp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_a, StatusCode::OK);
    let cp_b = cp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_b, StatusCode::TOO_MANY_REQUESTS);
    assert!(cp_b.headers.contains_key(header::RETRY_AFTER));
    assert_status(
        &cp_fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/rate-cp/invocations"),
                Some(json!({})),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    assert_eq!(
        cp_fixture
            .app
            .plane()
            .snapshot()
            .control
            .rejected_rate_limit_total,
        1
    );
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_while_invoke_variants_use_cached_verification() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let create = fixture
        .create(
            "doomed",
            ROLE,
            3,
            &[("index.js", "exports.handler = () => true;")],
        )
        .await;
    assert_status(&create, StatusCode::CREATED);

    // Warm gateway's cached session via ListFunctions (CachedDataPlane).
    let warm = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&warm, StatusCode::OK);

    // Revoke the key through a separate Authority sharing the same backing MemTable,
    // without syncing the gateway's Authority cache.
    revoke_fixture_key(&fixture).await;

    // All accepted Invoke path variants must remain on CachedDataPlane (succeed before sync).
    for invoke_path in [
        format!("{FUNCTIONS}/doomed/invocations"),
        format!("{FUNCTIONS}/doomed/invocations/"),
        format!("{FUNCTIONS}/doomed/%69nvocations"),
        format!("{FUNCTIONS}/doomed/%69nvocations/"),
    ] {
        let inv = fixture
            .request(Method::POST, &invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&inv, StatusCode::OK);
    }

    // At t = 0ms (no sync), DeleteFunction MUST fail immediately via LiveControlPlane!
    let del = fixture
        .request(Method::DELETE, &format!("{FUNCTIONS}/doomed"), None, &[])
        .await;
    assert_status(&del, StatusCode::FORBIDDEN);
}
