#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! End-to-end integration tests for `crates/autopilot` 2-plane architecture.

use autopilot::{
    AlertEvent, ApprovalCardStatus, AuditIntegrityError, AuditLog, AutopilotConfig,
    AutopilotEngine, BoxFuture, ClusterBackend, DecisionPrescription, LlmProvider, MAX_AGENT_STEPS,
    MIN_SCRUB_IOPS, MaintenanceKind, MaintenanceMarker, PlaybookKind, PrescriptionStatus,
    SecretString, TicketOutcome, Tier0Tool, Tier1Action, Tier2Action, ToolRegistry,
    VerificationCheck, VerificationOutcome,
};
use contracts::events::EventSeverity;
use serde_json::json;
use std::{
    collections::{HashMap, VecDeque},
    io::ErrorKind,
    sync::{Arc, Mutex},
};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
struct CapturedHttpRequest {
    headers: HashMap<String, String>,
    raw_body: String,
    json_body: serde_json::Value,
}

struct MockLlmServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedHttpRequest>>>,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl MockLlmServer {
    async fn start(responses: Vec<serde_json::Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let queue = Arc::new(Mutex::new(VecDeque::from(responses)));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else { break; };
                        let q = Arc::clone(&queue);
                        let cap = Arc::clone(&captured_clone);
                        tokio::spawn(async move {
                            if let Some(req) = read_http_request(&mut stream).await {
                                cap.lock().unwrap().push(req);
                                let resp_json = q
                                    .lock()
                                    .unwrap()
                                    .pop_front()
                                    .unwrap_or_else(|| json!({
                                        "id": "chatcmpl-default",
                                        "choices": [{
                                            "index": 0,
                                            "message": { "role": "assistant", "content": "ok" },
                                            "finish_reason": "stop"
                                        }]
                                    }));
                                let body = resp_json.to_string();
                                let http_resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                write_all_stream(&mut stream, http_resp.as_bytes()).await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            base_url: format!("http://{addr}/v1"),
            captured,
            _shutdown_tx: shutdown_tx,
        }
    }

    fn captured_requests(&self) -> Vec<CapturedHttpRequest> {
        self.captured.lock().unwrap().clone()
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedHttpRequest> {
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let header_end;

    loop {
        stream.readable().await.ok()?;
        match stream.try_read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
    }

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < header_end + content_length {
        stream.readable().await.ok()?;
        match stream.try_read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
    }

    let body_slice = &buf[header_end..buf.len().min(header_end + content_length)];
    let raw_body = String::from_utf8_lossy(body_slice).into_owned();
    let json_body = serde_json::from_str(&raw_body).unwrap_or(serde_json::Value::Null);
    Some(CapturedHttpRequest {
        headers,
        raw_body,
        json_body,
    })
}

async fn write_all_stream(stream: &mut TcpStream, mut data: &[u8]) {
    while !data.is_empty() {
        if stream.writable().await.is_err() {
            return;
        }
        match stream.try_write(data) {
            Ok(0) => return,
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return,
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[derive(Default)]
struct RecordingBackend {
    tier0_calls: Mutex<Vec<String>>,
    tier1_calls: Mutex<Vec<Tier1Action>>,
    tier2_approved_calls: Mutex<Vec<Tier2Action>>,
    rollback_calls: Mutex<Vec<(Tier1Action, Option<Tier1Action>, String)>>,
    injected_diag: Mutex<Option<String>>,
    simulate_regression: Mutex<Option<String>>,
}

impl ClusterBackend for RecordingBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            self.tier0_calls
                .lock()
                .unwrap()
                .push(tool.name().to_owned());
            let extra = self.injected_diag.lock().unwrap().clone();
            Ok(json!({
                "tool": tool.name(),
                "status": "degraded",
                "nvme_p99_ms": 240,
                "diag": extra.unwrap_or_else(|| "clean metadata".to_owned()),
            }))
        })
    }

    fn execute_tier1<'a>(
        &'a self,
        action: &'a Tier1Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            self.tier1_calls.lock().unwrap().push(action.clone());
            Ok(json!({ "ok": true, "action": action.name() }))
        })
    }

    fn execute_tier2_approved<'a>(
        &'a self,
        action: &'a Tier2Action,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            self.tier2_approved_calls
                .lock()
                .unwrap()
                .push(action.clone());
            Ok(json!({ "ok": true, "approved_action": action.name() }))
        })
    }

    fn verify_tier1<'a>(
        &'a self,
        _action: &'a Tier1Action,
        _pre_features: &'a autopilot::ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            if let Some(reason) = self.simulate_regression.lock().unwrap().clone() {
                return Ok(VerificationCheck {
                    passed: false,
                    reason,
                });
            }
            Ok(VerificationCheck {
                passed: true,
                reason: "telemetry stable after tier1 action".to_owned(),
            })
        })
    }

    fn execute_rollback<'a>(
        &'a self,
        action: &'a Tier1Action,
        rollback_action: Option<&'a Tier1Action>,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            self.rollback_calls.lock().unwrap().push((
                action.clone(),
                rollback_action.cloned(),
                reason.to_owned(),
            ));
            if let Some(rb) = rollback_action {
                self.tier1_calls.lock().unwrap().push(rb.clone());
            }
            Ok(json!({ "rolled_back": true, "reason": reason }))
        })
    }
}

fn openrouter_config(base_url: String) -> AutopilotConfig {
    AutopilotConfig {
        provider: LlmProvider::OpenRouter,
        api_key: Some(SecretString::new("sk-or-v1-test-openrouter-key")),
        base_url,
        ..AutopilotConfig::default()
    }
}

fn sample_alert(id: &str, event_type: &str, ts: u64, summary: &str) -> AlertEvent {
    AlertEvent {
        event_id: id.to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "node-03".to_owned(),
        event_type: event_type.to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: ts,
        summary: summary.to_owned(),
        details: json!({ "nvme_dev": "/dev/nvme0n1" }),
    }
}

#[tokio::test]
async fn scenario_1_handle_ticket_and_decide_now_make_zero_llm_calls_and_work_offline() {
    let mock = MockLlmServer::start(vec![json!({
        "choices": [{
            "message": { "role": "assistant", "content": "should never be called by plane 1" }
        }]
    })])
    .await;

    let backend = Arc::new(RecordingBackend::default());

    // 1A: Even with LLM configured, handle_ticket + decide_now make 0 LLM HTTP calls.
    let mut configured_engine =
        AutopilotEngine::new(openrouter_config(mock.base_url.clone()), backend.clone()).unwrap();
    let alert1 = sample_alert(
        "evt-zero-llm-1",
        "io.gamja.scrub.checksum_mismatch",
        1_700_000_000_000,
        "scrub lag 35%",
    );
    let out1 = configured_engine.handle_ticket(alert1).await.unwrap();
    match out1 {
        TicketOutcome::Completed {
            model_used,
            steps_taken,
            executed_tier1,
            prescription,
            evidence,
            ..
        } => {
            assert_eq!(model_used, "native-decision-engine");
            assert_eq!(steps_taken, 0);
            assert_eq!(executed_tier1, vec!["AdjustScrubIops"]);
            assert!(evidence.as_ref().unwrap().zero_data_payload_reads);
            assert_eq!(
                evidence.as_ref().unwrap().playbook,
                PlaybookKind::ScrubChecksumMismatch
            );
            let rx = *prescription.expect("prescription attached");
            assert_eq!(rx.status, PrescriptionStatus::Executed);
            assert_eq!(rx.rule_id, "builtin-scrub-lag-remediation");
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    let decide_alert = AlertEvent {
        event_id: "evt-decide-now-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "pool-0".to_owned(),
        event_type: "io.gamja.rebalance.pressure".to_owned(),
        severity: EventSeverity::Warning,
        timestamp_ms: 1_700_000_002_000,
        summary: "rebalance contention".to_owned(),
        details: json!({ "max_disk_pressure_pct": 88 }),
    };
    let eval = configured_engine.decide_now(decide_alert).await.unwrap();
    assert_eq!(eval.executed_tier1, vec!["SetRebalanceThrottle"]);
    assert_eq!(eval.prescription.status, PrescriptionStatus::Executed);
    assert_eq!(configured_engine.list_prescriptions().len(), 2);
    assert!(
        mock.captured_requests().is_empty(),
        "Plane 1 handle_ticket/decide_now must make 0 LLM calls"
    );

    // 1B: Works cleanly with api_key: None and supports hot-reloading JSON rules with clamped bounds.
    let mut offline_engine =
        AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    assert!(!offline_engine.is_llm_enabled());
    let custom_rules = json!({
        "version": 1,
        "rules": [{
            "rule_id": "custom-scrub-clamp",
            "title": "Custom clamped scrub rule",
            "root_cause": "scrub lag",
            "priority": 99,
            "confidence_pct": 95,
            "condition": { "op": "metric_threshold", "metric": "scrub_lag_pct", "cmp": ">=", "value": 10 },
            "action": {
                "tier": "tier1",
                "action": { "kind": "adjust_scrub_iops", "iops_limit": 1 },
                "verify_after_exec": true
            }
        }]
    })
    .to_string();
    assert_eq!(
        offline_engine
            .reload_decision_rules_json(&custom_rules)
            .unwrap(),
        1
    );

    let offline_alert = AlertEvent {
        event_id: "evt-offline-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "node-07".to_owned(),
        event_type: "io.gamja.scrub.lag".to_owned(),
        severity: EventSeverity::Warning,
        timestamp_ms: 1_700_000_010_000,
        summary: "scrub lag 22%".to_owned(),
        details: json!({ "scrub_lag_pct": 22 }),
    };
    let offline_out = offline_engine.ingest_ticket(offline_alert).await.unwrap();
    assert!(matches!(offline_out, TicketOutcome::Completed { .. }));
    let last_t1 = backend.tier1_calls.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        last_t1,
        Tier1Action::AdjustScrubIops {
            node_id: "node-07".to_owned(),
            iops_limit: MIN_SCRUB_IOPS,
        }
    );
    assert!(offline_engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn scenario_2_coalescer_60s_dedup_and_maintenance_conflict_guard() {
    let backend = Arc::new(RecordingBackend::default());
    let mut engine = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();

    // First ticket opens root incident & runs Plane 1 decision.
    let first = engine
        .handle_ticket(sample_alert(
            "e-coal-1",
            "io.gamja.disk.io_slow",
            100_000,
            "p99 spike",
        ))
        .await
        .unwrap();
    assert!(matches!(first, TicketOutcome::Completed { .. }));
    assert_eq!(backend.tier1_calls.lock().unwrap().len(), 1);

    // Duplicate within 60s window is coalesced without re-executing Tier-1.
    let dup = engine
        .handle_ticket(sample_alert(
            "e-coal-2",
            "io.gamja.disk.io_slow",
            145_000,
            "p99 still high",
        ))
        .await
        .unwrap();
    assert!(matches!(
        dup,
        TicketOutcome::CoalescedDuplicate {
            suppressed_duplicates: 1,
            ..
        }
    ));
    assert_eq!(backend.tier1_calls.lock().unwrap().len(), 1);

    // Active maintenance suppresses conflicting actions on both handle_ticket and decide_now.
    engine
        .maintenance_guard_mut()
        .register_marker(MaintenanceMarker {
            marker_id: "maint-upgrade-1".to_owned(),
            kind: MaintenanceKind::RollingUpgrade,
            cluster: "prod-kr".to_owned(),
            zone: Some("az-a".to_owned()),
            subject: Some("node-03".to_owned()),
            started_at_ms: 200_000,
            expires_at_ms: Some(300_000),
            reason: "rolling upgrade".to_owned(),
        });

    let maint_ticket = engine
        .handle_ticket(sample_alert(
            "e-maint-1",
            "io.gamja.quorum.degraded",
            210_000,
            "peer restarting",
        ))
        .await
        .unwrap();
    assert!(matches!(
        maint_ticket,
        TicketOutcome::SuppressedByMaintenance {
            kind: MaintenanceKind::RollingUpgrade,
            ..
        }
    ));

    let maint_decide = engine
        .decide_now(sample_alert(
            "e-maint-2",
            "io.gamja.disk.io_slow",
            220_000,
            "disk spike during rolling upgrade",
        ))
        .await
        .unwrap();
    assert!(maint_decide.suppressed_by_maintenance);
    assert_eq!(
        maint_decide.maintenance_marker_id.as_deref(),
        Some("maint-upgrade-1")
    );
    assert_eq!(
        maint_decide.prescription.status,
        PrescriptionStatus::SuppressedByMaintenance
    );
    assert_eq!(backend.tier1_calls.lock().unwrap().len(), 1);
    assert!(engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn scenario_3_tier1_regression_triggers_auto_rollback_and_tier2_card_approval_sync() {
    let backend = Arc::new(RecordingBackend::default());
    *backend.simulate_regression.lock().unwrap() =
        Some("p99 latency regressed from 240ms to 480ms".to_owned());

    let mut engine = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    let scrub_alert = AlertEvent {
        event_id: "evt-rb-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "node-05".to_owned(),
        event_type: "io.gamja.scrub.checksum_mismatch".to_owned(),
        severity: EventSeverity::Warning,
        timestamp_ms: 1_700_000_000_000,
        summary: "scrub lag 40%".to_owned(),
        details: json!({ "scrub_lag_pct": 40 }),
    };

    let out = engine.handle_ticket(scrub_alert).await.unwrap();
    let TicketOutcome::Completed { prescription, .. } = out else {
        panic!("expected Completed outcome");
    };
    let rx: DecisionPrescription = *prescription.expect("prescription");
    assert_eq!(rx.status, PrescriptionStatus::RolledBack);
    assert_eq!(
        rx.verification,
        Some(VerificationOutcome::RolledBack {
            reason: "p99 latency regressed from 240ms to 480ms".to_owned()
        })
    );
    assert_eq!(backend.rollback_calls.lock().unwrap().len(), 1);
    assert!(
        engine
            .audit_log()
            .entries()
            .iter()
            .any(|e| e.status == "rolled_back" && e.action == "rollback:AdjustScrubIops")
    );

    // Tier-2 sub-quorum failover creates HumanApprovalCard & NEVER auto-executes.
    *backend.simulate_regression.lock().unwrap() = None;
    let quorum_alert = AlertEvent {
        event_id: "evt-quorum-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "rg-99".to_owned(),
        event_type: "io.gamja.quorum.degraded".to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: 1_700_000_010_000,
        summary: "sub-quorum fail-closed".to_owned(),
        details: json!({ "sub_quorum_groups": 1, "group_id": "rg-99", "target_replica_id": "rep-2" }),
    };
    let q_out = engine.handle_ticket(quorum_alert).await.unwrap();
    let TicketOutcome::Completed {
        blocked_cards,
        prescription: q_rx,
        ..
    } = q_out
    else {
        panic!("expected Completed outcome");
    };
    assert_eq!(blocked_cards.len(), 1);
    assert_eq!(blocked_cards[0].action_name, "ForceFailover");
    assert_eq!(blocked_cards[0].status, ApprovalCardStatus::Pending);
    assert!(backend.tier2_approved_calls.lock().unwrap().is_empty());
    let q_rx = *q_rx.unwrap();
    assert_eq!(q_rx.status, PrescriptionStatus::PendingApproval);
    assert_eq!(
        q_rx.approval_card_id.as_deref(),
        Some(blocked_cards[0].card_id.as_str())
    );

    // Approve Tier-2 card -> syncs prescription status & records human BLAKE3 audit.
    let approved = engine
        .approve_card(&blocked_cards[0].card_id, "bob", 1_700_000_020_000)
        .await
        .unwrap();
    assert_eq!(approved.card.status, ApprovalCardStatus::Approved);
    assert_eq!(backend.tier2_approved_calls.lock().unwrap().len(), 1);
    assert_eq!(
        engine
            .list_prescriptions()
            .iter()
            .find(|p| p.prescription_id == q_rx.prescription_id)
            .unwrap()
            .status,
        PrescriptionStatus::Approved
    );

    // Verify BLAKE3 audit chain & tamper detection.
    assert!(engine.audit_log().verify_chain().is_ok());
    let mut tampered = engine.audit_log().entries().to_vec();
    tampered[0].status = "tampered_status".to_owned();
    let err = AuditLog::from_entries(tampered).verify_chain().unwrap_err();
    assert!(matches!(
        err,
        AuditIntegrityError::EntryHashMismatch { seq: 1, .. }
    ));
}

#[tokio::test]
async fn scenario_4_ask_operator_grounded_llm_and_native_fallback() {
    let backend = Arc::new(RecordingBackend::default());

    // 4A: LLM disabled -> graceful native prescription-feed fallback.
    let mut offline_engine =
        AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    let q_alert = AlertEvent {
        event_id: "evt-fb-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "rg-07".to_owned(),
        event_type: "io.gamja.quorum.degraded".to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: 1_700_000_000_000,
        summary: "group rg-07 sub-quorum".to_owned(),
        details: json!({ "sub_quorum_groups": 1, "group_id": "rg-07" }),
    };
    offline_engine.handle_ticket(q_alert).await.unwrap();

    let fallback_ans = offline_engine
        .ask_operator(
            "What prescriptions are active?",
            "cluster ctx",
            1_700_000_005_000,
        )
        .await
        .unwrap();
    assert_eq!(fallback_ans.model_used, "native-decision-fallback");
    assert_eq!(fallback_ans.steps_taken, 0);
    assert!(fallback_ans.answer.contains("rx-000001"));
    assert!(fallback_ans.answer.contains("confirm card-000001"));

    // 4B: LLM enabled -> gets scrubbed DecisionPrescription & audit context, cites prescription,
    // scrubs secrets over wire, rejects forbidden data-body tools, and enforces step cap + 2-tier routing.
    let mock = MockLlmServer::start(vec![
        json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [
                        { "id": "c1", "type": "function", "function": { "name": "get_object", "arguments": "{\"bucket\":\"b\",\"key\":\"k\"}" } },
                        { "id": "c2", "type": "function", "function": { "name": "get_node_metrics", "arguments": "{\"node_id\":\"node-04\"}" } },
                        { "id": "c3", "type": "function", "function": { "name": "escalate_deep_rca", "arguments": "{\"reason\":\"deep check\"}" } }
                    ]
                }
            }]
        }),
        json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "Prescription rx-000001 queued card-000001; run `confirm card-000001` to authorize ForceFailover."
                }
            }]
        }),
    ])
    .await;

    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsupersecretkeymaterial\n-----END RSA PRIVATE KEY-----";
    *backend.injected_diag.lock().unwrap() = Some(format!(
        "Authorization: Bearer leaked-bearer-token-999 api_key=sk-or-v1-secret1234567890 \
         {pem} db=https://admin:hunter2@db.internal:5432/prod email=ops-lead@example.com"
    ));

    let mut llm_cfg = openrouter_config(mock.base_url.clone());
    llm_cfg.tier2_approval_mode = autopilot::Tier2ApprovalMode::ManualOnly;
    let mut llm_engine = AutopilotEngine::new(llm_cfg, backend.clone()).unwrap();
    let tier2_alert = AlertEvent {
        event_id: "evt-llm-ctx-1".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "rg-12".to_owned(),
        event_type: "io.gamja.quorum.degraded".to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: 1_700_000_010_000,
        summary: "Bearer topsecret_in_summary ops@example.com".to_owned(),
        details: json!({ "sub_quorum_groups": 1, "group_id": "rg-12" }),
    };
    llm_engine.handle_ticket(tier2_alert).await.unwrap();
    assert!(
        mock.captured_requests().is_empty(),
        "handle_ticket must not touch LLM"
    );

    let ans = llm_engine
        .ask_operator(
            "Explain active prescriptions; token=secret_tok_value_42",
            "dsn=https://svc:pass987@pg.internal/gamja",
            1_700_000_020_000,
        )
        .await
        .unwrap();

    assert!(ans.escalated_to_deep);
    assert_eq!(ans.model_used, "anthropic/claude-sonnet-4");
    assert_eq!(ans.rejected_forbidden_tools, vec!["get_object"]);
    assert!(ans.answer.contains("rx-000001"));
    assert!(ans.answer.contains("confirm card-000001"));

    let reqs = mock.captured_requests();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].json_body["model"], "google/gemini-2.5-flash");
    assert_eq!(reqs[1].json_body["model"], "anthropic/claude-sonnet-4");
    assert_eq!(
        reqs[0].headers.get("http-referer").map(String::as_str),
        Some("https://gamja.local")
    );
    let combined_wire: String = reqs.iter().map(|r| r.raw_body.as_str()).collect();
    assert!(combined_wire.contains("rx-000001"));
    assert!(combined_wire.contains("card-000001"));
    assert!(combined_wire.contains("BLAKE3 Audit Context:"));
    for forbidden in [
        "leaked-bearer-token-999",
        "sk-or-v1-secret1234567890",
        "MIIEowIBAAKCAQEAsupersecretkeymaterial",
        "admin:hunter2",
        "svc:pass987",
        "secret_tok_value_42",
        "ops-lead@example.com",
        "ops@example.com",
        "topsecret_in_summary",
    ] {
        assert!(
            !combined_wire.contains(forbidden),
            "secret leaked over HTTP wire: {forbidden}"
        );
    }
    assert!(llm_engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn test_data_body_exfiltration_blocked_and_step_cap_in_ask_operator() {
    for def in ToolRegistry::allowed_tool_definitions() {
        assert!(!ToolRegistry::is_forbidden_data_body_tool(
            &def.function.name
        ));
    }

    let mock = MockLlmServer::start(vec![
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"1","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"2","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"3","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"4","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"5","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"6","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"7","type":"function","function":{"name":"get_cluster_health","arguments":"{}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"id":"8","type":"function","function":{"name":"read_block","arguments":"{\"block_id\":42}"}}]}}]}),
        json!({"choices": [{"message": {"role": "assistant", "content": "step 9 unreachable"}}]}),
    ])
    .await;

    let backend = Arc::new(RecordingBackend::default());
    let ollama_cfg = AutopilotConfig {
        provider: LlmProvider::OpenAiCompat,
        api_key: None,
        base_url: mock.base_url.clone(),
        allow_keyless_local: true,
        ..AutopilotConfig::default()
    };
    let mut engine = AutopilotEngine::new(ollama_cfg, backend).unwrap();
    let ans = engine
        .ask_operator("Why is node-03 slow?", "node-03 diag", 1_700_000_000_000)
        .await
        .unwrap();

    assert_eq!(ans.steps_taken, MAX_AGENT_STEPS);
    assert!(ans.step_cap_reached);
    assert_eq!(ans.rejected_forbidden_tools, vec!["read_block"]);
    assert_eq!(mock.captured_requests().len(), 8);
    assert!(
        !mock.captured_requests()[0]
            .headers
            .contains_key("authorization")
    );
    assert!(engine.audit_log().verify_chain().is_ok());
}
