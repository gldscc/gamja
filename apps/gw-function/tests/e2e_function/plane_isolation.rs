//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! live CP revocation (`VerificationFreshness::LiveControlPlane`), OpenMetrics export on
//! `:9090 /metrics`, and graceful drain in `gamja-gw-function`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status};
use auth::{Authority, Config};
use contracts::table::PlatformTableClient;
use gamja_gw_function::FunctionGatewayConfig;
use gateway_kit::{PlaneBudgetLimitsWire, PlaneClass, PlaneIsolation, PlaneIsolationLimitsWire};
use http::{Method, StatusCode, header};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::http_client::{HttpClient, HttpRequest};

struct TestPlaneMetricsSource {
    plane: Arc<PlaneIsolation>,
}

impl transport::MetricsSource for TestPlaneMetricsSource {
    fn snapshot(&self) -> transport::MetricsSnapshot {
        transport::MetricsSnapshot {
            ready: !self.plane.is_draining(),
            fenced: false,
            node_state: contracts::agent::NodeState::Active,
            telemetry: None,
            rpc: None,
            table: None,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        Some(self.plane.render_openmetrics())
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

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let mut cfg = FunctionGatewayConfig::default();
    cfg.plane_isolation = Some(PlaneIsolationLimitsWire {
        preauth: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(0),
            burst: Some(0),
        }),
        control: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(0),
            burst: Some(0),
        }),
        data: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(0),
            burst: Some(0),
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
    let metrics_handle = transport::start_metrics_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(TestPlaneMetricsSource {
            plane: Arc::clone(&plane),
        }),
    )
    .unwrap();
    let metrics_addr = metrics_handle.address();

    let invoke_path = format!("{FUNCTIONS}/echo/invocations");

    // 1. Saturate DP (data.max_concurrent = 1) -> DP Invoke gets 429 + Retry-After, CP ListFunctions gets 200.
    let dp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Data)
        .unwrap();
    let dp_overflow = fixture
        .request(Method::POST, &invoke_path, Some(json!({})), &[])
        .await;
    assert_status(&dp_overflow, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(dp_overflow.headers[header::RETRY_AFTER], "2");

    let cp_during_dp = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_during_dp, StatusCode::OK);
    drop(dp_permit);

    // 2. Saturate CP (control.max_concurrent = 1) -> CP ListFunctions gets 429 + Retry-After, DP Invoke gets 200.
    let cp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Control)
        .unwrap();
    let cp_overflow = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_overflow, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers[header::RETRY_AFTER], "2");

    let dp_during_cp = fixture
        .request(Method::POST, &invoke_path, Some(json!({})), &[])
        .await;
    assert_status(&dp_during_cp, StatusCode::OK);
    drop(cp_permit);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate (429 + Retry-After) while CP slots stay 100% free.
    let preauth_permit = plane.try_acquire_preauth().unwrap();
    assert_eq!(plane.snapshot().preauth.inflight, 1);
    assert_eq!(
        plane.snapshot().control.inflight,
        0,
        "CP slots must remain 100% available during pre-auth flood"
    );
    let unauth = fixture.prepare(Method::GET, FUNCTIONS, None);
    let flood_reject = fixture.send(unauth).await;
    assert_status(&flood_reject, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(flood_reject.headers[header::RETRY_AFTER], "2");
    drop(preauth_permit);

    // 4. Verify :9090 /metrics exports exact gamja_gateway_plane_* counters.
    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 3"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 2"),
        "missing/wrong DP admitted counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"preauth\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong preauth rejected counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"control\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong CP rejected counter:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"} 1"
        ),
        "missing/wrong DP rejected counter:\n{body}"
    );

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
    drop(metrics_handle);
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_function_immediately_at_t0() {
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

    // At t = 0ms (no sync), DeleteFunction MUST fail immediately via LiveControlPlane!
    let del = fixture
        .request(Method::DELETE, &format!("{FUNCTIONS}/doomed"), None, &[])
        .await;
    assert_status(&del, StatusCode::FORBIDDEN);
}
