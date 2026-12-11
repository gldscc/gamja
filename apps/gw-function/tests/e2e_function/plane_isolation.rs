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
    cfg.base.metrics_bind = Some("127.0.0.1:0".parse().unwrap());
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
    let metrics_addr = fixture
        .metrics_addr()
        .expect("production metrics listener must be bound");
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

    // 4. Scrape production gateway metrics listener for exact gamja_gateway_plane_* counters.
    let body = fetch_metrics(metrics_addr).await;
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"control\"} 3"),
        "missing/wrong CP admitted counter:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_admitted_total{plane=\"data\"} 5"),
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
            "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"} 4"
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
}

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    // Case A: Exhaust DP rate bucket (burst = 1) -> next DP gets 429 rate_limit while CP admits.
    let dp_fixture = Fixture::start_with_config(config_with_plane(PlaneIsolationLimitsWire {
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
    }))
    .await;
    let dp_metrics_addr = dp_fixture.metrics_addr().expect("metrics bound");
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
    let (dp_a, dp_b) = tokio::join!(
        dp_fixture.request(Method::POST, &dp_invoke, Some(json!({})), &[]),
        dp_fixture.request(Method::POST, &dp_invoke, Some(json!({})), &[]),
    );
    let dp_statuses = [dp_a.status, dp_b.status];
    assert_eq!(
        dp_statuses.iter().filter(|&&s| s == StatusCode::OK).count(),
        1,
        "expected exactly one DP request to succeed: {dp_statuses:?}"
    );
    let dp_rate_limited = [&dp_a, &dp_b]
        .into_iter()
        .find(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
        .expect("expected one DP request to be rate-limited");
    assert!(dp_rate_limited.headers.contains_key(header::RETRY_AFTER));
    assert_status(
        &dp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        StatusCode::OK,
    );
    let dp_metrics = fetch_metrics(dp_metrics_addr).await;
    assert!(
        dp_metrics
            .contains("gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"rate_limit\"} 1"),
        "missing DP rate_limit rejection in production /metrics:\n{dp_metrics}"
    );

    // Case B: Exhaust CP rate bucket (burst = 2) -> excess CP gets 429 rate_limit while DP
    // Invoke still admits.
    let cp_fixture = Fixture::start_with_config(config_with_plane(PlaneIsolationLimitsWire {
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
    }))
    .await;
    let cp_metrics_addr = cp_fixture.metrics_addr().expect("metrics bound");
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
    let (cp_a, cp_b, cp_c) = tokio::join!(
        cp_fixture.request(Method::GET, FUNCTIONS, None, &[]),
        cp_fixture.request(Method::GET, FUNCTIONS, None, &[]),
        cp_fixture.request(Method::GET, FUNCTIONS, None, &[]),
    );
    let cp_resps = [&cp_a, &cp_b, &cp_c];
    let cp_ok = cp_resps
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    let cp_rejected: Vec<_> = cp_resps
        .iter()
        .filter(|r| r.status == StatusCode::TOO_MANY_REQUESTS)
        .collect();
    assert!(cp_ok >= 1, "expected at least one CP request to succeed");
    assert!(
        !cp_rejected.is_empty(),
        "expected at least one CP request to be rate-limited"
    );
    assert_eq!(cp_ok + cp_rejected.len(), cp_resps.len());
    for resp in &cp_rejected {
        assert!(resp.headers.contains_key(header::RETRY_AFTER));
    }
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
    let cp_metrics = fetch_metrics(cp_metrics_addr).await;
    let expected_cp = format!(
        "gamja_gateway_plane_rejected_total{{plane=\"control\",reason=\"rate_limit\"}} {}",
        cp_rejected.len()
    );
    assert!(
        cp_metrics.contains(&expected_cp),
        "missing {expected_cp} in production /metrics:\n{cp_metrics}"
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
