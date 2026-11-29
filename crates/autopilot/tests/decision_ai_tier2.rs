#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
//! Comprehensive tests for PR #43 Wave 1:
//! Decision AI Tier-2 Ultra-Detailed Evidence Dossier, OpenRouter Auto-Approve,
//! Safe Fallbacks, Hourly Circuit Breaker, Advisory/ManualOnly modes, and Tier-1 0ms bypass.

use autopilot::{
    AlertEvent, ApprovalCardStatus, AutopilotConfig, AutopilotEngine, BoxFuture, ClusterBackend,
    LlmProvider, PrescriptionStatus, ReviewVerdict, SecretString, TicketOutcome, Tier0Tool,
    Tier1Action, Tier2Action, Tier2ApprovalMode, VerificationCheck,
};
use contracts::events::EventSeverity;
use serde_json::json;
use std::{
    collections::VecDeque,
    io::ErrorKind,
    sync::{Arc, Mutex},
};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
struct MockResponse {
    status: u16,
    body: String,
}

impl MockResponse {
    fn ok_json(val: serde_json::Value) -> Self {
        Self {
            status: 200,
            body: val.to_string(),
        }
    }

    fn err_status(status: u16, body: &str) -> Self {
        Self {
            status,
            body: body.to_owned(),
        }
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    raw_body: String,
    json_body: serde_json::Value,
}

struct MockOpenRouterServer {
    base_url: String,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl MockOpenRouterServer {
    async fn start(responses: Vec<MockResponse>) -> Self {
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
                                let resp = q.lock().unwrap().pop_front().unwrap_or_else(|| {
                                    MockResponse::ok_json(json!({
                                        "choices": [{
                                            "message": {
                                                "role": "assistant",
                                                "content": "{\"decision\":\"escalate_to_human\",\"confidence_pct\":50,\"reasoning\":\"default mock\",\"risk_checks\":[]}"
                                            }
                                        }]
                                    }))
                                });
                                let reason = if resp.status == 200 { "OK" } else { "Error" };
                                let http_resp = format!(
                                    "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    resp.status,
                                    reason,
                                    resp.body.len(),
                                    resp.body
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

    fn captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured.lock().unwrap().clone()
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
    let mut buf = Vec::with_capacity(16384);
    let mut tmp = [0u8; 4096];
    let header_end;

    loop {
        stream.readable().await.ok()?;
        match stream.try_read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
    }

    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length = 0usize;
    for line in header_text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().unwrap_or(0);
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
    Some(CapturedRequest {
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

#[derive(Default)]
struct Tier2TestBackend {
    tier1_calls: Mutex<Vec<Tier1Action>>,
    tier2_executed: Mutex<Vec<Tier2Action>>,
    injected_secret_diag: Mutex<Option<String>>,
}

impl ClusterBackend for Tier2TestBackend {
    fn execute_tier0<'a>(
        &'a self,
        tool: &'a Tier0Tool,
    ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
        Box::pin(async move {
            let extra = self.injected_secret_diag.lock().unwrap().clone();
            match tool {
                Tier0Tool::GetClusterHealth => Ok(json!({
                    "cluster_id": "prod-kr",
                    "term": 9,
                    "revision": 128,
                    "quorum_size": 3,
                    "agents_count": 3,
                    "replica_groups_count": 4,
                    "sub_quorum_groups": 1,
                    "diag": extra.unwrap_or_else(|| "quorum check ok".to_owned()),
                })),
                Tier0Tool::GetNodeMetrics { node_id } => {
                    let state = if node_id.as_deref() == Some("node-healthy-01") {
                        "active"
                    } else {
                        "degraded"
                    };
                    Ok(json!({
                        "nodes": [{
                            "node_id": node_id.as_deref().unwrap_or("node-03"),
                            "state": state,
                            "committed_bytes": 750,
                            "capacity_bytes": 1000,
                            "mem_used_bytes": 400,
                            "mem_budget_bytes": 1000,
                            "p99_latency_ms": 220,
                            "lag_orders": 14,
                            "api_key": "sk-or-v1-node-secret-leak-999999"
                        }]
                    }))
                }
                Tier0Tool::GetScrubStatus { .. } => Ok(json!({
                    "scrub": [{ "node_id": "node-03", "scrub_lag_pct": 18 }]
                })),
                Tier0Tool::ListLogMetadata { .. } => Ok(json!({
                    "events": [{
                        "time_ms": 1_700_000_000_500u64,
                        "severity": "critical",
                        "type": "io.gamja.quorum.degraded",
                        "subject": "rg-99",
                        "summary": "leader lost heartbeat; email=admin@example.com"
                    }]
                })),
                Tier0Tool::ExplainPlacement { key_or_group } => {
                    if key_or_group.contains("rg-99") {
                        Ok(json!({
                            "matching_groups": [{ "group_id": "rg-99", "sub_quorum_fail_closed": true }]
                        }))
                    } else {
                        Ok(json!({
                            "matching_groups": [{ "group_id": "rg-01", "sub_quorum_fail_closed": false }]
                        }))
                    }
                }
            }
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
            self.tier2_executed.lock().unwrap().push(action.clone());
            Ok(json!({ "executed": true, "action": action.name() }))
        })
    }

    fn verify_tier1<'a>(
        &'a self,
        _action: &'a Tier1Action,
        _pre_features: &'a autopilot::ClusterFeatureVector,
    ) -> BoxFuture<'a, Result<VerificationCheck, String>> {
        Box::pin(async move {
            Ok(VerificationCheck {
                passed: true,
                reason: "healthy".to_owned(),
            })
        })
    }
}

fn openrouter_cfg(base_url: String) -> AutopilotConfig {
    AutopilotConfig {
        provider: LlmProvider::OpenRouter,
        api_key: Some(SecretString::new("sk-or-v1-test-decision-ai-key")),
        base_url,
        ..AutopilotConfig::default()
    }
}

fn quorum_tier2_alert(id: &str, ts_ms: u64) -> AlertEvent {
    AlertEvent {
        event_id: id.to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "rg-99".to_owned(),
        event_type: "io.gamja.quorum.degraded".to_owned(),
        severity: EventSeverity::Critical,
        timestamp_ms: ts_ms,
        summary: "sub-quorum group Authorization: Bearer secret-summary-token-777".to_owned(),
        details: json!({
            "sub_quorum_groups": 1,
            "group_id": "rg-99",
            "target_replica_id": "rep-2",
            "token": "raw-details-secret-token"
        }),
    }
}

#[tokio::test]
async fn auto_approve_default_scrubs_dossier_executes_tier2_and_writes_blake3_audit() {
    let mock = MockOpenRouterServer::start(vec![
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": json!({
                        "decision": "approve",
                        "confidence_pct": 94,
                        "reasoning": "Quorum healthy standby rep-2 caught up with zero maintenance conflicts.",
                        "risk_checks": ["no_maintenance_conflict", "replica_caught_up"]
                    }).to_string()
                }
            }]
        })),
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": json!({
                        "decision": "reject",
                        "confidence_pct": 91,
                        "reasoning": "Standby replica stale; unsafe to force failover automatically.",
                        "risk_checks": ["repl_lag_elevated"]
                    }).to_string()
                }
            }]
        })),
    ])
    .await;

    let backend = Arc::new(Tier2TestBackend::default());
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsupersecretpemmaterial\n-----END RSA PRIVATE KEY-----";
    *backend.injected_secret_diag.lock().unwrap() = Some(format!(
        "dsn=https://svc:hunter2@db.internal:5432/prod {pem}"
    ));

    let mut engine =
        AutopilotEngine::new(openrouter_cfg(mock.base_url.clone()), backend.clone()).unwrap();
    assert_eq!(engine.tier2_approval_mode(), Tier2ApprovalMode::AutoApprove);

    // 1A: Approve path
    let out = engine
        .handle_ticket(quorum_tier2_alert("evt-auto-1", 1_700_000_000_000))
        .await
        .unwrap();
    let TicketOutcome::Completed {
        blocked_cards,
        prescription,
        ..
    } = out
    else {
        panic!("expected Completed outcome");
    };

    assert_eq!(blocked_cards.len(), 1);
    let card = &blocked_cards[0];
    assert_eq!(card.status, ApprovalCardStatus::Approved);
    assert_eq!(
        card.decided_by.as_deref(),
        Some("decision-ai:openrouter:anthropic/claude-sonnet-4")
    );
    let dossier = card.dossier.as_ref().expect("dossier attached");
    assert!(dossier.verify_evidence_hash());
    assert_eq!(dossier.cluster_summary.cluster_id, "prod-kr");
    assert_eq!(dossier.cluster_summary.term, 9);
    assert_eq!(dossier.cluster_summary.revision, 128);

    let ai_review = card.ai_review.as_ref().expect("ai_review attached");
    assert_eq!(ai_review.decision, ReviewVerdict::Approve);
    assert_eq!(ai_review.confidence_pct, 94);
    assert_eq!(ai_review.fallback_reason, None);
    assert_eq!(ai_review.evidence_hash, dossier.evidence_hash);

    let rx = prescription.expect("prescription attached");
    assert_eq!(rx.status, PrescriptionStatus::Approved);
    assert!(rx.dossier.is_some());
    assert!(rx.ai_review.is_some());

    // Tier-2 backend action actually executed!
    assert_eq!(backend.tier2_executed.lock().unwrap().len(), 1);
    assert_eq!(engine.circuit_breaker_status().count, 1);

    // BLAKE3 AuditLog contains decision-ai:openrouter:<model>, evidence_hash, confidence_pct, and reasoning.
    assert!(engine.audit_log().verify_chain().is_ok());
    let audit_entry = engine
        .audit_log()
        .entries()
        .iter()
        .find(|e| e.actor == "decision-ai:openrouter:anthropic/claude-sonnet-4")
        .expect("Decision AI audit entry");
    assert_eq!(audit_entry.status, "auto_approved_by_decision_ai");
    let detail = audit_entry.detail.as_deref().expect("audit detail");
    assert!(detail.contains(&dossier.evidence_hash));
    assert!(detail.contains("confidence_pct=94"));
    assert!(detail.contains("Quorum healthy standby rep-2 caught up"));

    // Verify zero secrets leaked over HTTP wire to OpenRouter and JSON mode requested.
    let reqs = mock.captured_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].json_body["response_format"]["type"], "json_object");
    for secret in [
        "secret-summary-token-777",
        "raw-details-secret-token",
        "sk-or-v1-node-secret-leak-999999",
        "admin@example.com",
        "svc:hunter2",
        "MIIEowIBAAKCAQEAsupersecretpemmaterial",
    ] {
        assert!(
            !reqs[0].raw_body.contains(secret),
            "secret leaked over HTTP wire: {secret}"
        );
    }

    // 1B: Reject path via Decision AI
    let eval_rej = engine
        .decide_now(quorum_tier2_alert("evt-reject-1", 1_700_000_010_000))
        .await
        .unwrap();
    assert_eq!(eval_rej.blocked_cards.len(), 1);
    assert_eq!(
        eval_rej.blocked_cards[0].status,
        ApprovalCardStatus::Rejected
    );
    assert_eq!(eval_rej.prescription.status, PrescriptionStatus::Rejected);
    assert_eq!(backend.tier2_executed.lock().unwrap().len(), 1);
    assert!(engine.audit_log().entries().iter().any(|e| {
        e.actor == "decision-ai:openrouter:anthropic/claude-sonnet-4"
            && e.status == "rejected_by_decision_ai"
            && e.detail
                .as_deref()
                .is_some_and(|d| d.contains("Standby replica stale"))
    }));
    assert!(engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn safe_fallbacks_to_pending_approval_across_airgapped_low_conf_escalate_and_errors() {
    let backend = Arc::new(Tier2TestBackend::default());

    // (a) No API key (air-gapped) -> PendingApproval with fallback_reason: "llm_unconfigured"
    let mut offline_engine =
        AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
    let offline_eval = offline_engine
        .decide_now(quorum_tier2_alert("evt-airgap", 1_700_000_000_000))
        .await
        .unwrap();
    assert_eq!(
        offline_eval.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        offline_eval.blocked_cards[0].status,
        ApprovalCardStatus::Pending
    );
    assert_eq!(
        offline_eval.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("llm_unconfigured")
    );
    assert!(backend.tier2_executed.lock().unwrap().is_empty());

    // (b) Low confidence (60 < 85), (c) escalate_to_human, (d1) malformed JSON, (d2) HTTP 500
    let mock = MockOpenRouterServer::start(vec![
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "{\"decision\":\"approve\",\"confidence_pct\":60,\"reasoning\":\"Uncertain quorum metrics\",\"risk_checks\":[\"low_sample\"]}"
                }
            }]
        })),
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "{\"decision\":\"escalate_to_human\",\"confidence_pct\":78,\"reasoning\":\"Requires SRE signoff\",\"risk_checks\":[\"cross_rack\"]}"
                }
            }]
        })),
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "not valid json at all"
                }
            }]
        })),
        MockResponse::err_status(500, "internal upstream error"),
    ])
    .await;

    let mut engine =
        AutopilotEngine::new(openrouter_cfg(mock.base_url.clone()), backend.clone()).unwrap();

    let low_conf = engine
        .decide_now(quorum_tier2_alert("evt-low", 1_700_000_001_000))
        .await
        .unwrap();
    assert_eq!(
        low_conf.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        low_conf.blocked_cards[0].status,
        ApprovalCardStatus::Pending
    );
    assert_eq!(
        low_conf.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("low_confidence:60<85")
    );

    let escalated = engine
        .decide_now(quorum_tier2_alert("evt-esc", 1_700_000_002_000))
        .await
        .unwrap();
    assert_eq!(
        escalated.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        escalated.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("escalate_to_human")
    );

    let malformed = engine
        .decide_now(quorum_tier2_alert("evt-badjson", 1_700_000_003_000))
        .await
        .unwrap();
    assert_eq!(
        malformed.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        malformed.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("invalid_json")
    );

    let http_err = engine
        .decide_now(quorum_tier2_alert("evt-500", 1_700_000_004_000))
        .await
        .unwrap();
    assert_eq!(
        http_err.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        http_err.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("llm_error")
    );

    assert!(backend.tier2_executed.lock().unwrap().is_empty());
    assert_eq!(engine.pending_cards().len(), 4);
    assert!(engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn hourly_circuit_breaker_blocks_excess_auto_approvals() {
    let approve_body = || {
        MockResponse::ok_json(json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "{\"decision\":\"approve\",\"confidence_pct\":97,\"reasoning\":\"Safe failover\",\"risk_checks\":[\"quorum_ok\"]}"
                }
            }]
        }))
    };
    let mock =
        MockOpenRouterServer::start(vec![approve_body(), approve_body(), approve_body()]).await;

    let backend = Arc::new(Tier2TestBackend::default());
    let mut cfg = openrouter_cfg(mock.base_url.clone());
    cfg.tier2_max_auto_approvals_per_hour = 2;

    let mut engine = AutopilotEngine::new(cfg, backend.clone()).unwrap();

    let e1 = engine
        .decide_now(quorum_tier2_alert("evt-cb-1", 1_700_000_001_000))
        .await
        .unwrap();
    assert_eq!(e1.blocked_cards[0].status, ApprovalCardStatus::Approved);

    let e2 = engine
        .decide_now(quorum_tier2_alert("evt-cb-2", 1_700_000_002_000))
        .await
        .unwrap();
    assert_eq!(e2.blocked_cards[0].status, ApprovalCardStatus::Approved);

    let st = engine.circuit_breaker_status();
    assert_eq!(st.count, 2);
    assert_eq!(st.limit, 2);
    assert_eq!(st.remaining, 0);
    assert!(st.tripped);

    let e3 = engine
        .decide_now(quorum_tier2_alert("evt-cb-3", 1_700_000_003_000))
        .await
        .unwrap();
    assert_eq!(e3.prescription.status, PrescriptionStatus::PendingApproval);
    assert_eq!(e3.blocked_cards[0].status, ApprovalCardStatus::Pending);
    assert_eq!(
        e3.blocked_cards[0]
            .ai_review
            .as_ref()
            .and_then(|r| r.fallback_reason.as_deref()),
        Some("circuit_breaker_tripped:2/2")
    );
    assert_eq!(backend.tier2_executed.lock().unwrap().len(), 2);
    assert!(engine.audit_log().verify_chain().is_ok());
}

#[tokio::test]
async fn advisory_manual_only_modes_and_tier1_zero_ms_bypass() {
    let mock = MockOpenRouterServer::start(vec![MockResponse::ok_json(json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "{\"decision\":\"approve\",\"confidence_pct\":96,\"reasoning\":\"Advisory approval recommendation; Bearer leaked-in-llm\",\"risk_checks\":[\"quorum_ok\"]}"
            }
        }]
    }))])
    .await;

    let backend = Arc::new(Tier2TestBackend::default());
    let mut engine =
        AutopilotEngine::new(openrouter_cfg(mock.base_url.clone()), backend.clone()).unwrap();

    // 4A: Tier-1 rule stays 0ms / $0 even in default AutoApprove mode with OpenRouter configured!
    let tier1_alert = AlertEvent {
        event_id: "evt-t1-zero".to_owned(),
        cluster: "prod-kr".to_owned(),
        zone: "az-a".to_owned(),
        subject: "node-healthy-01".to_owned(),
        event_type: "io.gamja.scrub.checksum_mismatch".to_owned(),
        severity: EventSeverity::Warning,
        timestamp_ms: 1_700_000_000_000,
        summary: "scrub lag 30%".to_owned(),
        details: json!({ "scrub_lag_pct": 30 }),
    };
    let t1_out = engine.handle_ticket(tier1_alert).await.unwrap();
    assert!(matches!(t1_out, TicketOutcome::Completed { .. }));
    assert_eq!(backend.tier1_calls.lock().unwrap().len(), 1);
    assert!(
        mock.captured_requests().is_empty(),
        "Tier-1 rule must trigger 0 OpenRouter calls"
    );

    // 4B: Advisory mode attaches scrubbed Tier2AiReview but keeps card PendingApproval for human click.
    engine.set_tier2_approval_mode(Tier2ApprovalMode::Advisory);
    assert_eq!(engine.tier2_approval_mode(), Tier2ApprovalMode::Advisory);
    let adv_eval = engine
        .decide_now(quorum_tier2_alert("evt-adv-1", 1_700_000_005_000))
        .await
        .unwrap();
    assert_eq!(
        adv_eval.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        adv_eval.blocked_cards[0].status,
        ApprovalCardStatus::Pending
    );
    let adv_review = adv_eval.blocked_cards[0]
        .ai_review
        .as_ref()
        .expect("advisory review attached");
    assert_eq!(adv_review.decision, ReviewVerdict::Approve);
    assert_eq!(adv_review.confidence_pct, 96);
    assert!(!adv_review.reasoning.contains("leaked-in-llm"));
    assert!(backend.tier2_executed.lock().unwrap().is_empty());
    assert_eq!(mock.captured_requests().len(), 1);

    // 4C: ManualOnly mode skips LLM completely -> PendingApproval with ai_review: None.
    engine.set_tier2_approval_mode(Tier2ApprovalMode::ManualOnly);
    assert_eq!(engine.tier2_approval_mode(), Tier2ApprovalMode::ManualOnly);
    let man_eval = engine
        .decide_now(quorum_tier2_alert("evt-man-1", 1_700_000_010_000))
        .await
        .unwrap();
    assert_eq!(
        man_eval.prescription.status,
        PrescriptionStatus::PendingApproval
    );
    assert_eq!(
        man_eval.blocked_cards[0].status,
        ApprovalCardStatus::Pending
    );
    assert!(man_eval.blocked_cards[0].ai_review.is_none());
    assert_eq!(mock.captured_requests().len(), 1);
    assert!(engine.audit_log().verify_chain().is_ok());
}
