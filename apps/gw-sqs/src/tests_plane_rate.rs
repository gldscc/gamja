//! Deterministic CP and DP rate-exhaustion isolation tests for `gamja-gw-sqs`.

use super::*;

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    let backend: Arc<dyn SqsPort> = Arc::new(StubSqsBackend::default());
    let created_q = backend
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: "rate-orders".into(),
            attributes: Default::default(),
            tags: Default::default(),
        })
        .await
        .unwrap();
    let send_body = serde_json::to_vec(&serde_json::json!({
        "QueueUrl": created_q.queue_url,
        "MessageBody": "hello",
    }))
    .unwrap();

    let (_admin, gw_auth, _cookie, _csrf, ak, sk) = make_shared_authorities().await;

    for (dp_rps, dp_burst, cp_rps, cp_burst, exhaust_dp) in
        [(1, 1, 1_000, 1_000, true), (1_000, 1_000, 1, 1, false)]
    {
        let verifier =
            Arc::new(SigV4Verifier::new("us-east-1", 300, Some(Arc::clone(&gw_auth))).unwrap());
        let plane = PlaneIsolation::new(PlaneIsolationLimits {
            preauth: PlaneBudgetLimits {
                max_concurrent: 4,
                rate_limit_rps: 1_000,
                burst: 1_000,
            },
            control: PlaneBudgetLimits {
                max_concurrent: 4,
                rate_limit_rps: cp_rps,
                burst: cp_burst,
            },
            data: PlaneBudgetLimits {
                max_concurrent: 4,
                rate_limit_rps: dp_rps,
                burst: dp_burst,
            },
            concurrency_retry_after_secs: 3,
        })
        .unwrap();
        let app = SqsGatewayApp::new(
            Arc::clone(&backend),
            verifier,
            Arc::clone(&plane),
            SqsGatewayLimits {
                max_body_bytes: 1 << 20,
                max_inflight_body_bytes: 4 << 20,
                max_inflight_response_bytes: 4 << 20,
                body_read_timeout: Duration::from_secs(5),
                request_timeout: Duration::from_secs(5),
            },
        );
        let (_metrics, metrics_addr) = crate::gateway::start_metrics_listener(
            Some("127.0.0.1:0".parse().unwrap()),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            None,
            Arc::clone(&plane),
        )
        .unwrap();
        let metrics_addr = metrics_addr.unwrap();

        let (exhaust_op, exhaust_body, opp_op, opp_body, label) = if exhaust_dp {
            (
                "SendMessage",
                send_body.as_slice(),
                "ListQueues",
                &b"{}"[..],
                "data",
            )
        } else {
            (
                "ListQueues",
                &b"{}"[..],
                "SendMessage",
                send_body.as_slice(),
                "control",
            )
        };

        let r1 = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r2.headers().contains_key(header::RETRY_AFTER));

        let opp = Arc::clone(&app)
            .handle_http_body(signed_sqs_json_req(opp_op, opp_body, &ak, &sk))
            .await;
        assert_eq!(opp.status(), StatusCode::OK);

        let body = fetch_metrics(metrics_addr).await;
        let expected = format!(
            "gamja_gateway_plane_rejected_total{{plane=\"{label}\",reason=\"rate_limit\"}} 1"
        );
        assert!(body.contains(&expected), "missing {expected} in:\n{body}");
    }
}
