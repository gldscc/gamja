//! Deterministic CP and DP rate-exhaustion isolation tests for `gamja-gw-table`.

use super::*;

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    let schema = make_schema(1, "orders", false, 100, 100);
    let dir = split_dir(TableId(1), 1, &[]);
    let port = Arc::new(GatedTablePort {
        dp_gate: Arc::new(BlockingGate::new()),
    });
    let cluster = MapCluster::with_ports(
        Some(schema),
        Some(dir),
        BTreeMap::from([(PartitionId(1), port)]),
    );
    let get_body = br#"{"TableName":"orders","Key":{"pk":{"S":"k1"}}}"#;

    for (dp_rps, dp_burst, cp_rps, cp_burst, exhaust_dp) in
        [(1, 1, 1_000, 1_000, true), (1_000, 1_000, 1, 1, false)]
    {
        let (verifier, ak, sk) = make_auth_verifier(None).await;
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
        let app = GatewayApp::new(
            cluster.clone(),
            cluster.clone(),
            cluster.clone(),
            Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap()),
            Arc::clone(&plane),
            verifier,
            GatewayLimits::new(4 << 20, Duration::from_secs(5)),
        );
        let (_metrics, metrics_addr) = super::super::start_metrics_listener(
            Some("127.0.0.1:0".parse().unwrap()),
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            None,
            Arc::clone(&plane),
        )
        .unwrap();
        let metrics_addr = metrics_addr.unwrap();

        let (exhaust_op, exhaust_body, opp_op, opp_body, label) = if exhaust_dp {
            (
                "DynamoDB_20120810.GetItem",
                &get_body[..],
                "DynamoDB_20120810.ListTables",
                &b"{}"[..],
                "data",
            )
        } else {
            (
                "DynamoDB_20120810.ListTables",
                &b"{}"[..],
                "DynamoDB_20120810.GetItem",
                &get_body[..],
                "control",
            )
        };

        let r1 = Arc::clone(&app)
            .handle_http_body(signed_dynamo_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = Arc::clone(&app)
            .handle_http_body(signed_dynamo_req(exhaust_op, exhaust_body, &ak, &sk))
            .await;
        assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(r2.headers().contains_key(header::RETRY_AFTER));

        let opp = Arc::clone(&app)
            .handle_http_body(signed_dynamo_req(opp_op, opp_body, &ak, &sk))
            .await;
        assert_eq!(opp.status(), StatusCode::OK);

        let body = fetch_metrics(metrics_addr).await;
        let expected = format!(
            "gamja_gateway_plane_rejected_total{{plane=\"{label}\",reason=\"rate_limit\"}} 1"
        );
        assert!(body.contains(&expected), "missing {expected} in:\n{body}");
    }
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_table_immediately_at_t0() {
    let mem = Arc::new(contracts::test_support::MemTable::new());
    let make_authority = || async {
        let tables = contracts::table::PlatformTableClient::from_unified(Arc::clone(&mem));
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("GwTable-Revoke-Admin-1234!".into()));
        auth::Authority::new(tables, cfg).await.unwrap()
    };
    let admin_auth = make_authority().await;
    let gw_auth = make_authority().await;

    let sess = admin_auth
        .local_login(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            "admin",
            zeroize::Zeroizing::new("GwTable-Revoke-Admin-1234!".into()),
        )
        .await
        .unwrap();
    let created = admin_auth
        .create_static_key(
            &sess.cookie,
            &sess.csrf_token,
            auth::static_key::CreateStaticKeyRequest {
                name: "gw-table-live-revoke".into(),
                description: "live cp revocation test".into(),
                namespace: None,
                role_arn: None,
                policy_json: Some(
                    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*"],"Resource":"*"}]}"#
                        .into(),
                ),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    let ak = created.access_key;
    let sk = created.secret_access_key.expose_secret().to_owned();

    let schema = make_schema(1, "doomed", false, 100, 100);
    let dir = split_dir(TableId(1), 1, &[]);
    let port = Arc::new(GatedTablePort {
        dp_gate: Arc::new(BlockingGate::new()),
    });
    let cluster = MapCluster::with_ports(
        Some(schema),
        Some(dir),
        BTreeMap::from([(PartitionId(1), port)]),
    );
    let plane = PlaneIsolation::new(PlaneIsolationLimits::default()).unwrap();
    let app = GatewayApp::new(
        cluster.clone(),
        cluster.clone(),
        cluster,
        Arc::new(TableAdmissionController::new(4 << 20, 0, 0, 5).unwrap()),
        plane,
        Arc::new(SigV4Verifier::new("us-east-1", 300, Some(gw_auth)).unwrap()),
        GatewayLimits::new(4 << 20, Duration::from_secs(5)),
    );

    // Warm gw_auth's cached session via a read-only CP call (ListTables).
    let warm = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.ListTables",
            b"{}",
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(warm.status(), StatusCode::OK);

    // Revoke the key on admin_auth WITHOUT notifying gw_auth.
    admin_auth
        .revoke_static_key(&sess.cookie, &sess.csrf_token, &ak)
        .await
        .unwrap();

    // At t = 0ms (no sync), DeleteTable MUST fail immediately via LiveControlPlane!
    let del = Arc::clone(&app)
        .handle_http_body(signed_dynamo_req(
            "DynamoDB_20120810.DeleteTable",
            br#"{"TableName":"doomed"}"#,
            &ak,
            &sk,
        ))
        .await;
    assert_eq!(
        del.status(),
        StatusCode::BAD_REQUEST,
        "revoked key must fail DeleteTable at t=0ms with DynamoDB UnrecognizedClientException (400)"
    );
}
