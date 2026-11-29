#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#![forbid(unsafe_code)]

use contracts::events::{
    CloudEvent, EventSeverity, HookDeliveryStatus, HookEventFilter, HookTargetPreset,
    HookUpsertRequest,
};
use hooks::{
    CircuitBreakerConfig, CircuitState, GAMJA_SIGNATURE_HEADER, HookDispatcherConfig, HookEngine,
    HookSecret, derive_dedup_key, format_hook_payload, sign_hmac_sha256, verify_hmac_sha256,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct CapturedRequest {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn spawn_mock_http_server(
    statuses: Vec<u16>,
) -> (
    String,
    Arc<Mutex<Vec<CapturedRequest>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    spawn_mock_http_server_with_delay(statuses, Duration::ZERO).await
}

async fn spawn_mock_http_server_with_delay(
    statuses: Vec<u16>,
    delay: Duration,
) -> (
    String,
    Arc<Mutex<Vec<CapturedRequest>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let cap_clone = Arc::clone(&captured);
    let hits_clone = Arc::clone(&hits);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let idx = hits_clone.fetch_add(1, Ordering::SeqCst);
            let status = *statuses.get(idx).unwrap_or(statuses.last().unwrap_or(&200));
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;

                loop {
                    if stream.readable().await.is_err() {
                        return;
                    }
                    match stream.try_read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                for line in head.lines().skip(1) {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(end) = header_end
                                && buf.len() >= end + content_len
                            {
                                break;
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => return,
                    }
                }

                if let Some(end) = header_end {
                    let head = String::from_utf8_lossy(&buf[..end - 4]);
                    let mut headers = BTreeMap::new();
                    for line in head.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let body = buf[end..(end + content_len).min(buf.len())].to_vec();
                    cap.lock().unwrap().push(CapturedRequest { headers, body });
                }

                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }

                let reason = match status {
                    200 => "OK",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let bytes = resp.as_bytes();
                let mut written = 0usize;
                while written < bytes.len() {
                    if stream.writable().await.is_err() {
                        break;
                    }
                    match stream.try_write(&bytes[written..]) {
                        Ok(0) => break,
                        Ok(n) => written += n,
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => break,
                    }
                }
            });
        }
    });

    (format!("http://{addr}"), captured, hits, handle)
}

fn sample_event(event_type: &str, subject: &str, severity: EventSeverity) -> CloudEvent {
    CloudEvent::new(
        "evt-100",
        "gamja-controller/ctrl-1",
        event_type,
        1_700_000_000_000,
        subject,
        severity,
        json!({"detail": "latency spike", "p99_ms": 42}),
    )
}

#[test]
fn hook_secret_redacts_debug_and_signs_hmac_sha256() {
    let secret = HookSecret::new("top-secret-signing-key-9876");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.masked(), "****9876");

    let payload = br#"{"hello":"world"}"#;
    let sig = sign_hmac_sha256(secret.as_bytes(), payload);
    assert!(sig.starts_with("sha256="));
    assert_eq!(sig.len(), 7 + 64);
    assert!(verify_hmac_sha256(secret.as_bytes(), payload, &sig));
    assert!(!verify_hmac_sha256(b"wrong-key", payload, &sig));
    assert!(!verify_hmac_sha256(secret.as_bytes(), b"tampered", &sig));
}

#[test]
fn all_six_presets_format_valid_payloads() {
    let trigger_evt = sample_event("io.gamja.node.degraded", "node-42", EventSeverity::Critical);
    let resolve_evt = sample_event(
        "io.gamja.node.degraded.resolved",
        "node-42",
        EventSeverity::Info,
    );

    let webhook = format_hook_payload(HookTargetPreset::Webhook, &trigger_evt).unwrap();
    assert_eq!(webhook["specversion"], "1.0");
    assert_eq!(webhook["type"], "io.gamja.node.degraded");

    let slack = format_hook_payload(HookTargetPreset::Slack, &trigger_evt).unwrap();
    assert!(slack["blocks"].is_array());
    assert!(
        slack["text"]
            .as_str()
            .unwrap()
            .contains("io.gamja.node.degraded")
    );

    let discord = format_hook_payload(HookTargetPreset::Discord, &trigger_evt).unwrap();
    assert_eq!(discord["embeds"][0]["title"], "io.gamja.node.degraded");
    assert_eq!(discord["embeds"][0]["color"], 0xEB5757);

    let teams = format_hook_payload(HookTargetPreset::Teams, &trigger_evt).unwrap();
    assert_eq!(teams["type"], "message");
    assert_eq!(teams["attachments"][0]["content"]["type"], "AdaptiveCard");

    let pd_trigger = format_hook_payload(HookTargetPreset::PagerDuty, &trigger_evt).unwrap();
    let pd_resolve = format_hook_payload(HookTargetPreset::PagerDuty, &resolve_evt).unwrap();
    assert_eq!(pd_trigger["event_action"], "trigger");
    assert_eq!(pd_resolve["event_action"], "resolve");
    assert_eq!(pd_trigger["dedup_key"], pd_resolve["dedup_key"]);
    assert_eq!(pd_trigger["dedup_key"], derive_dedup_key(&trigger_evt));

    let opsgenie = format_hook_payload(HookTargetPreset::Opsgenie, &trigger_evt).unwrap();
    assert_eq!(opsgenie["priority"], "P1");
    assert_eq!(opsgenie["alias"], derive_dedup_key(&trigger_evt));
}

#[tokio::test]
async fn dispatch_hmac_presets_and_filter_dedup_via_mock_http() {
    let (url, captured, _hits, srv) = spawn_mock_http_server(vec![200]).await;
    let engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 1,
        base_backoff_ms: 5,
        max_backoff_ms: 20,
        request_timeout: Duration::from_secs(2),
        circuit_breaker: CircuitBreakerConfig::default(),
        max_dlq_entries: 16,
        max_delivery_history: 32,
        max_dedup_entries: 10_000,
    })
    .unwrap();

    for (id, preset) in [
        ("h-webhook", HookTargetPreset::Webhook),
        ("h-slack", HookTargetPreset::Slack),
        ("h-discord", HookTargetPreset::Discord),
        ("h-teams", HookTargetPreset::Teams),
        ("h-pd", HookTargetPreset::PagerDuty),
        ("h-og", HookTargetPreset::Opsgenie),
    ] {
        let cfg = engine
            .upsert_hook(&HookUpsertRequest {
                id: id.into(),
                name: format!("hook-{id}"),
                preset,
                url: format!("{url}/{id}"),
                secret: Some("hmac-secret-key-abcd".into()),
                enabled: true,
                dedup_window_secs: 30,
                filter: HookEventFilter {
                    event_types: vec!["io.gamja.node.*".into()],
                    min_severity: EventSeverity::Warning,
                    subjects: vec!["node-*".into()],
                },
            })
            .unwrap();
        assert_eq!(cfg.secret_masked.as_deref(), Some("****abcd"));
    }

    // Info event below min_severity should be filtered out.
    let low_evt = sample_event("io.gamja.node.heartbeat", "node-1", EventSeverity::Info);
    let low_reports = engine.dispatch_event_at(&low_evt, 1_000).await.unwrap();
    assert_eq!(low_reports.len(), 6);
    assert!(low_reports.iter().all(|r| r.skipped_filter));
    assert_eq!(captured.lock().unwrap().len(), 0);

    // Matching Warning event hits all 6 presets with valid HMAC signature.
    let warn_evt = sample_event("io.gamja.node.slow", "node-1", EventSeverity::Warning);
    let reports = engine.dispatch_event_at(&warn_evt, 2_000).await.unwrap();
    assert_eq!(reports.len(), 6);
    for r in &reports {
        let rec = r.record.as_ref().unwrap();
        assert_eq!(rec.status, HookDeliveryStatus::Delivered);
        assert_eq!(rec.http_status, Some(200));
    }

    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 6);
        let sig_header_key = GAMJA_SIGNATURE_HEADER.to_ascii_lowercase();
        for req in reqs.iter() {
            let sig = req.headers.get(&sig_header_key).unwrap();
            assert!(verify_hmac_sha256(b"hmac-secret-key-abcd", &req.body, sig));
        }
    }

    // Immediate duplicate within 30s dedup window is suppressed.
    let dedup_reports = engine.dispatch_event_at(&warn_evt, 10_000).await.unwrap();
    assert!(dedup_reports.iter().all(|r| r.suppressed_dedup));
    assert_eq!(captured.lock().unwrap().len(), 6);

    // After 30s dedup window expires, event delivers again.
    let after_reports = engine.dispatch_event_at(&warn_evt, 33_000).await.unwrap();
    assert!(after_reports.iter().all(|r| !r.suppressed_dedup
        && r.record.as_ref().unwrap().status == HookDeliveryStatus::Delivered));
    assert_eq!(captured.lock().unwrap().len(), 12);

    srv.abort();
}

#[tokio::test]
async fn circuit_breaker_retries_dlq_and_replay() {
    // Attempt 1..=6 fail with 503 (2 events * 3 attempts each => 2 failures trip breaker threshold=2),
    // then 7th request (after cooldown half-open probe & DLQ replay) succeeds with 200!
    let (url, _captured, hits, srv) =
        spawn_mock_http_server(vec![503, 503, 503, 503, 503, 503, 200, 200]).await;

    let engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 2, // 3 attempts per dispatch
        base_backoff_ms: 2,
        max_backoff_ms: 10,
        request_timeout: Duration::from_secs(2),
        circuit_breaker: CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown_ms: 5_000,
        },
        max_dlq_entries: 16,
        max_delivery_history: 32,
        max_dedup_entries: 10_000,
    })
    .unwrap();

    engine
        .upsert_hook(&HookUpsertRequest {
            id: "pager".into(),
            name: "PagerDuty".into(),
            preset: HookTargetPreset::PagerDuty,
            url,
            secret: None,
            enabled: true,
            dedup_window_secs: 0,
            filter: HookEventFilter::default(),
        })
        .unwrap();

    let evt1 = sample_event(
        "io.gamja.quorum.degraded",
        "ctrl-1",
        EventSeverity::Critical,
    );
    let r1 = engine.dispatch_event_at(&evt1, 1_000).await.unwrap();
    assert_eq!(
        r1[0].record.as_ref().unwrap().status,
        HookDeliveryStatus::DeadLetter
    );
    assert_eq!(r1[0].record.as_ref().unwrap().attempt, 3);
    assert_eq!(engine.circuit_state("pager"), Some(CircuitState::Closed));

    // Second failure trips circuit breaker to Open.
    let evt2 = sample_event("io.gamja.quorum.lost", "ctrl-2", EventSeverity::Critical);
    let r2 = engine.dispatch_event_at(&evt2, 2_000).await.unwrap();
    assert_eq!(
        r2[0].record.as_ref().unwrap().status,
        HookDeliveryStatus::DeadLetter
    );
    assert!(matches!(
        engine.circuit_state("pager"),
        Some(CircuitState::Open {
            opened_at_ms: 2_000
        })
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 6);

    // While circuit is Open (< cooldown_ms), dispatch is short-circuited with zero HTTP traffic.
    let evt3 = sample_event("io.gamja.quorum.blocked", "ctrl-3", EventSeverity::Critical);
    let r3 = engine.dispatch_event_at(&evt3, 4_000).await.unwrap();
    assert!(r3[0].skipped_circuit_open);
    assert_eq!(hits.load(Ordering::SeqCst), 6);

    let dlq = engine.list_dlq();
    assert_eq!(dlq.len(), 2);

    // After cooldown_ms (2_000 + 5_000 = 7_000), replay_dlq_at probes HalfOpen -> succeeds (200) -> Closed!
    let replayed1 = engine.replay_dlq_at(&dlq[0].entry_id, 7_500).await.unwrap();
    assert_eq!(replayed1.status, HookDeliveryStatus::Delivered);
    assert_eq!(engine.circuit_state("pager"), Some(CircuitState::Closed));

    let replayed2 = engine.replay_dlq_at(&dlq[1].entry_id, 8_000).await.unwrap();
    assert_eq!(replayed2.status, HookDeliveryStatus::Delivered);
    assert!(engine.list_dlq().is_empty());

    srv.abort();
}

#[tokio::test]
async fn dedup_cache_prunes_expired_and_evicts_oldest_at_capacity() {
    let (url, _captured, _hits, srv) = spawn_mock_http_server(vec![200]).await;

    // Part (a): expired entries are pruned accurately across hooks with different windows.
    let prune_engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 0,
        request_timeout: Duration::from_secs(2),
        max_dedup_entries: 10,
        ..HookDispatcherConfig::default()
    })
    .unwrap();

    for (id, window_secs) in [("h-short", 5), ("h-long", 60)] {
        prune_engine
            .upsert_hook(&HookUpsertRequest {
                id: id.into(),
                name: id.into(),
                preset: HookTargetPreset::Webhook,
                url: format!("{url}/{id}"),
                secret: None,
                enabled: true,
                dedup_window_secs: window_secs,
                filter: HookEventFilter::default(),
            })
            .unwrap();
    }

    let evt1 = sample_event("io.gamja.node.slow", "node-1", EventSeverity::Warning);
    prune_engine.dispatch_event_at(&evt1, 1_000).await.unwrap();
    assert_eq!(prune_engine.dedup_cache_len(), 2);

    // At t=7_000, h-short's evt1 entry (expires at 6_000) is pruned while h-long's (61_000) stays.
    let evt2 = sample_event("io.gamja.node.slow", "node-2", EventSeverity::Warning);
    prune_engine.dispatch_event_at(&evt2, 7_000).await.unwrap();
    assert_eq!(prune_engine.dedup_cache_len(), 3);

    let recheck = prune_engine.dispatch_event_at(&evt1, 8_000).await.unwrap();
    assert!(recheck[0].suppressed_dedup); // h-long (alphabetically before h-short) is still active
    assert!(recheck[0].record.is_none());
    assert!(!recheck[1].suppressed_dedup); // h-short expired and re-delivered
    assert_eq!(
        recheck[1].record.as_ref().unwrap().status,
        HookDeliveryStatus::Delivered
    );

    // Part (b): exceeding max_dedup_entries evicts the oldest entry and bounds cache size.
    let capped_engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 0,
        request_timeout: Duration::from_secs(2),
        max_dedup_entries: 2,
        ..HookDispatcherConfig::default()
    })
    .unwrap();

    capped_engine
        .upsert_hook(&HookUpsertRequest {
            id: "capped".into(),
            name: "capped".into(),
            preset: HookTargetPreset::Webhook,
            url: format!("{url}/capped"),
            secret: None,
            enabled: true,
            dedup_window_secs: 60,
            filter: HookEventFilter::default(),
        })
        .unwrap();

    let evt_a = sample_event("io.gamja.node.slow", "node-a", EventSeverity::Warning);
    let evt_b = sample_event("io.gamja.node.slow", "node-b", EventSeverity::Warning);
    let evt_c = sample_event("io.gamja.node.slow", "node-c", EventSeverity::Warning);

    capped_engine
        .dispatch_event_at(&evt_a, 1_000)
        .await
        .unwrap();
    assert_eq!(capped_engine.dedup_cache_len(), 1);
    capped_engine
        .dispatch_event_at(&evt_b, 2_000)
        .await
        .unwrap();
    assert_eq!(capped_engine.dedup_cache_len(), 2);
    // Inserting evt_c must evict evt_a (oldest) and keep length <= 2.
    capped_engine
        .dispatch_event_at(&evt_c, 3_000)
        .await
        .unwrap();
    assert_eq!(capped_engine.dedup_cache_len(), 2);

    // evt_b and evt_c are still cached and suppressed.
    let rep_b = capped_engine
        .dispatch_event_at(&evt_b, 4_000)
        .await
        .unwrap();
    assert!(rep_b[0].suppressed_dedup);
    let rep_c = capped_engine
        .dispatch_event_at(&evt_c, 4_500)
        .await
        .unwrap();
    assert!(rep_c[0].suppressed_dedup);

    // evt_a was evicted so it delivers again without exceeding max_dedup_entries.
    let rep_a = capped_engine
        .dispatch_event_at(&evt_a, 5_000)
        .await
        .unwrap();
    assert!(!rep_a[0].suppressed_dedup);
    assert_eq!(
        rep_a[0].record.as_ref().unwrap().status,
        HookDeliveryStatus::Delivered
    );
    assert_eq!(capped_engine.dedup_cache_len(), 2);

    // Part (c): max_dedup_entries == 0 never stores entries and never panics.
    let zero_cap_engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 0,
        request_timeout: Duration::from_secs(2),
        max_dedup_entries: 0,
        ..HookDispatcherConfig::default()
    })
    .unwrap();

    zero_cap_engine
        .upsert_hook(&HookUpsertRequest {
            id: "zero".into(),
            name: "zero".into(),
            preset: HookTargetPreset::Webhook,
            url: format!("{url}/zero"),
            secret: None,
            enabled: true,
            dedup_window_secs: 60,
            filter: HookEventFilter::default(),
        })
        .unwrap();

    let r_z1 = zero_cap_engine
        .dispatch_event_at(&evt_a, 1_000)
        .await
        .unwrap();
    let r_z2 = zero_cap_engine
        .dispatch_event_at(&evt_a, 1_500)
        .await
        .unwrap();
    assert!(!r_z1[0].suppressed_dedup);
    assert!(!r_z2[0].suppressed_dedup);
    assert_eq!(zero_cap_engine.dedup_cache_len(), 0);

    srv.abort();
}

#[tokio::test]
async fn dispatch_event_fans_out_in_parallel_preserving_hook_order() {
    let (slow_url, _slow_cap, slow_hits, slow_srv) =
        spawn_mock_http_server_with_delay(vec![200], Duration::from_millis(200)).await;
    let (fast_url, _fast_cap, fast_hits, fast_srv) = spawn_mock_http_server(vec![200]).await;

    let engine = HookEngine::new(HookDispatcherConfig {
        max_retries: 0,
        request_timeout: Duration::from_secs(2),
        ..HookDispatcherConfig::default()
    })
    .unwrap();

    for (id, target_url) in [
        ("a-slow-1", &slow_url),
        ("b-slow-2", &slow_url),
        ("c-fast", &fast_url),
        ("d-slow-3", &slow_url),
    ] {
        engine
            .upsert_hook(&HookUpsertRequest {
                id: id.into(),
                name: id.into(),
                preset: HookTargetPreset::Webhook,
                url: format!("{target_url}/{id}"),
                secret: None,
                enabled: true,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
            })
            .unwrap();
    }

    let evt = sample_event("io.gamja.node.degraded", "node-42", EventSeverity::Critical);
    let started = Instant::now();
    let reports = engine.dispatch_event_at(&evt, 1_000).await.unwrap();
    let elapsed = started.elapsed();

    assert_eq!(reports.len(), 4);
    let ids: Vec<&str> = reports.iter().map(|r| r.hook_id.as_str()).collect();
    assert_eq!(ids, vec!["a-slow-1", "b-slow-2", "c-fast", "d-slow-3"]);
    for report in &reports {
        assert_eq!(
            report.record.as_ref().unwrap().status,
            HookDeliveryStatus::Delivered
        );
    }
    assert_eq!(slow_hits.load(Ordering::SeqCst), 3);
    assert_eq!(fast_hits.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < Duration::from_millis(450),
        "expected parallel fanout under 450ms, took {elapsed:?}"
    );

    slow_srv.abort();
    fast_srv.abort();
}
