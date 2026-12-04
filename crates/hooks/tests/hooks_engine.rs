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
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct Captured {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn mock_http(
    statuses: Vec<u16>,
    delay: Duration,
) -> (
    String,
    Arc<Mutex<Vec<Captured>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let (cap_c, hits_c) = (Arc::clone(&cap), Arc::clone(&hits));
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let idx = hits_c.fetch_add(1, Ordering::SeqCst);
            let status = *statuses.get(idx).unwrap_or(statuses.last().unwrap_or(&200));
            let cap = Arc::clone(&cap_c);
            tokio::spawn(async move {
                let (mut buf, mut tmp) = (Vec::with_capacity(2048), [0u8; 2048]);
                let (mut hdr_end, mut clen) = (None, 0usize);
                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&buf[..pos]).lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                clen = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if hdr_end.is_some_and(|e| buf.len() >= e + clen) {
                        break;
                    }
                }
                if let Some(end) = hdr_end {
                    let headers = String::from_utf8_lossy(&buf[..end - 4])
                        .lines()
                        .skip(1)
                        .filter_map(|l| l.split_once(':'))
                        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                        .collect();
                    let body = buf[end..(end + clen).min(buf.len())].to_vec();
                    cap.lock().unwrap().push(Captured { headers, body });
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{addr}"), cap, hits, handle)
}

fn evt(ty: &str, subj: &str, sev: EventSeverity) -> CloudEvent {
    CloudEvent::new(
        "evt-100",
        "gamja-controller/ctrl-1",
        ty,
        1_700_000_000_000,
        subj,
        sev,
        json!({"detail": "latency spike", "p99_ms": 42}),
    )
}

fn mk_engine(retries: u32, cb: CircuitBreakerConfig, max_dedup: usize) -> HookEngine {
    HookEngine::new(HookDispatcherConfig {
        max_retries: retries,
        base_backoff_ms: 2,
        max_backoff_ms: 10,
        request_timeout: Duration::from_secs(2),
        circuit_breaker: cb,
        max_dlq_entries: 16,
        max_delivery_history: 32,
        max_dedup_entries: max_dedup,
        allow_loopback: true,
    })
    .unwrap()
}

fn add_hook(
    eng: &HookEngine,
    id: &str,
    preset: HookTargetPreset,
    url: String,
    secret: Option<&str>,
    dedup: u64,
    filter: HookEventFilter,
) -> contracts::events::HookConfig {
    eng.upsert_hook(&HookUpsertRequest {
        id: id.into(),
        name: id.into(),
        preset,
        url,
        secret: secret.map(contracts::SecretString::from),
        enabled: true,
        dedup_window_secs: dedup,
        filter,
    })
    .unwrap()
}

#[test]
fn hmac_secret_redaction_and_all_six_preset_payloads() {
    let secret = HookSecret::new("top-secret-signing-key-9876");
    assert_eq!(
        (format!("{secret:?}"), format!("{secret}"), secret.masked()),
        ("[REDACTED]".into(), "[REDACTED]".into(), "****9876".into())
    );
    let payload = br#"{"hello":"world"}"#;
    let sig = sign_hmac_sha256(secret.as_bytes(), payload);
    assert!(sig.starts_with("sha256=") && sig.len() == 71);
    assert!(verify_hmac_sha256(secret.as_bytes(), payload, &sig));
    assert!(!verify_hmac_sha256(b"wrong-key", payload, &sig));
    assert!(!verify_hmac_sha256(secret.as_bytes(), b"tampered", &sig));

    let trig = evt("io.gamja.node.degraded", "node-42", EventSeverity::Critical);
    let res = evt(
        "io.gamja.node.degraded.resolved",
        "node-42",
        EventSeverity::Info,
    );
    let wh = format_hook_payload(HookTargetPreset::Webhook, &trig).unwrap();
    assert_eq!(
        (&wh["specversion"], &wh["type"]),
        (&json!("1.0"), &json!("io.gamja.node.degraded"))
    );
    let sl = format_hook_payload(HookTargetPreset::Slack, &trig).unwrap();
    assert!(
        sl["blocks"].is_array()
            && sl["text"]
                .as_str()
                .unwrap()
                .contains("io.gamja.node.degraded")
    );
    let dc = format_hook_payload(HookTargetPreset::Discord, &trig).unwrap();
    assert_eq!(
        (&dc["embeds"][0]["title"], &dc["embeds"][0]["color"]),
        (&json!("io.gamja.node.degraded"), &json!(0xEB5757))
    );
    let tm = format_hook_payload(HookTargetPreset::Teams, &trig).unwrap();
    assert_eq!(
        (&tm["type"], &tm["attachments"][0]["content"]["type"]),
        (&json!("message"), &json!("AdaptiveCard"))
    );
    let pd_t = format_hook_payload(HookTargetPreset::PagerDuty, &trig).unwrap();
    let pd_r = format_hook_payload(HookTargetPreset::PagerDuty, &res).unwrap();
    assert_eq!(
        (&pd_t["event_action"], &pd_r["event_action"]),
        (&json!("trigger"), &json!("resolve"))
    );
    assert_eq!(pd_t["dedup_key"], pd_r["dedup_key"]);
    assert_eq!(pd_t["dedup_key"], derive_dedup_key(&trig));
    let og = format_hook_payload(HookTargetPreset::Opsgenie, &trig).unwrap();
    assert_eq!(
        (&og["priority"], &og["alias"]),
        (&json!("P1"), &json!(derive_dedup_key(&trig)))
    );
}

#[tokio::test]
async fn dispatch_hmac_presets_filter_dedup_and_parallel_fanout() {
    let (url, cap, _hits, srv) = mock_http(vec![200], Duration::ZERO).await;
    let eng = mk_engine(1, CircuitBreakerConfig::default(), 10_000);
    let filter = HookEventFilter {
        event_types: vec!["io.gamja.node.*".into()],
        min_severity: EventSeverity::Warning,
        subjects: vec!["node-*".into()],
    };
    for (id, preset) in [
        ("h-webhook", HookTargetPreset::Webhook),
        ("h-slack", HookTargetPreset::Slack),
        ("h-discord", HookTargetPreset::Discord),
        ("h-teams", HookTargetPreset::Teams),
        ("h-pd", HookTargetPreset::PagerDuty),
        ("h-og", HookTargetPreset::Opsgenie),
    ] {
        let cfg = add_hook(
            &eng,
            id,
            preset,
            format!("{url}/{id}"),
            Some("hmac-secret-key-abcd"),
            30,
            filter.clone(),
        );
        assert_eq!(cfg.secret_masked.as_deref(), Some("****abcd"));
    }

    let low = evt("io.gamja.node.heartbeat", "node-1", EventSeverity::Info);
    let low_rep = eng.dispatch_event_at(&low, 1_000).await.unwrap();
    assert!(
        low_rep.len() == 6
            && low_rep.iter().all(|r| r.skipped_filter)
            && cap.lock().unwrap().is_empty()
    );

    let warn = evt("io.gamja.node.slow", "node-1", EventSeverity::Warning);
    let rep = eng.dispatch_event_at(&warn, 2_000).await.unwrap();
    assert!(
        rep.len() == 6
            && rep.iter().all(|r| {
                let rec = r.record.as_ref().unwrap();
                rec.status == HookDeliveryStatus::Delivered && rec.http_status == Some(200)
            })
    );
    let sig_k = GAMJA_SIGNATURE_HEADER.to_ascii_lowercase();
    {
        let reqs = cap.lock().unwrap();
        assert_eq!(reqs.len(), 6);
        assert!(reqs.iter().all(|r| verify_hmac_sha256(
            b"hmac-secret-key-abcd",
            &r.body,
            r.headers.get(&sig_k).unwrap()
        )));
    }
    assert!(
        eng.dispatch_event_at(&warn, 10_000)
            .await
            .unwrap()
            .iter()
            .all(|r| r.suppressed_dedup)
    );
    assert_eq!(cap.lock().unwrap().len(), 6);
    let after = eng.dispatch_event_at(&warn, 33_000).await.unwrap();
    assert!(after.iter().all(|r| !r.suppressed_dedup
        && r.record.as_ref().unwrap().status == HookDeliveryStatus::Delivered));
    assert_eq!(cap.lock().unwrap().len(), 12);
    srv.abort();

    // Parallel fanout preserves hook order.
    let (slow_u, _, slow_h, slow_s) = mock_http(vec![200], Duration::from_millis(200)).await;
    let (fast_u, _, fast_h, fast_s) = mock_http(vec![200], Duration::ZERO).await;
    let fan = mk_engine(0, CircuitBreakerConfig::default(), 10_000);
    for (id, u) in [
        ("a-slow-1", &slow_u),
        ("b-slow-2", &slow_u),
        ("c-fast", &fast_u),
        ("d-slow-3", &slow_u),
    ] {
        add_hook(
            &fan,
            id,
            HookTargetPreset::Webhook,
            format!("{u}/{id}"),
            None,
            0,
            HookEventFilter::default(),
        );
    }
    let t0 = Instant::now();
    let reps = fan
        .dispatch_event_at(
            &evt("io.gamja.node.degraded", "node-42", EventSeverity::Critical),
            1_000,
        )
        .await
        .unwrap();
    let ids: Vec<&str> = reps.iter().map(|r| r.hook_id.as_str()).collect();
    assert_eq!(ids, vec!["a-slow-1", "b-slow-2", "c-fast", "d-slow-3"]);
    assert!(
        reps.iter()
            .all(|r| r.record.as_ref().unwrap().status == HookDeliveryStatus::Delivered)
    );
    assert_eq!(
        (slow_h.load(Ordering::SeqCst), fast_h.load(Ordering::SeqCst)),
        (3, 1)
    );
    assert!(t0.elapsed() < Duration::from_millis(450));
    slow_s.abort();
    fast_s.abort();
}

#[tokio::test]
async fn circuit_breaker_retries_dlq_replay_and_dedup_cache_bounds() {
    let (url, _, hits, srv) =
        mock_http(vec![503, 503, 503, 503, 503, 503, 200, 200], Duration::ZERO).await;
    let eng = mk_engine(
        2,
        CircuitBreakerConfig {
            failure_threshold: 2,
            cooldown_ms: 5_000,
        },
        10_000,
    );
    add_hook(
        &eng,
        "pager",
        HookTargetPreset::PagerDuty,
        url.clone(),
        None,
        0,
        HookEventFilter::default(),
    );

    let r1 = eng
        .dispatch_event_at(
            &evt(
                "io.gamja.quorum.degraded",
                "ctrl-1",
                EventSeverity::Critical,
            ),
            1_000,
        )
        .await
        .unwrap();
    let rec1 = r1[0].record.as_ref().unwrap();
    assert_eq!(
        (rec1.status, rec1.attempt, eng.circuit_state("pager")),
        (
            HookDeliveryStatus::DeadLetter,
            3,
            Some(CircuitState::Closed)
        )
    );

    let r2 = eng
        .dispatch_event_at(
            &evt("io.gamja.quorum.lost", "ctrl-2", EventSeverity::Critical),
            2_000,
        )
        .await
        .unwrap();
    assert_eq!(
        r2[0].record.as_ref().unwrap().status,
        HookDeliveryStatus::DeadLetter
    );
    assert!(matches!(
        eng.circuit_state("pager"),
        Some(CircuitState::Open {
            opened_at_ms: 2_000
        })
    ));
    assert_eq!(hits.load(Ordering::SeqCst), 6);

    let r3 = eng
        .dispatch_event_at(
            &evt("io.gamja.quorum.blocked", "ctrl-3", EventSeverity::Critical),
            4_000,
        )
        .await
        .unwrap();
    assert!(r3[0].skipped_circuit_open && hits.load(Ordering::SeqCst) == 6);
    let dlq = eng.list_dlq();
    assert_eq!(dlq.len(), 2);
    assert_eq!(
        eng.replay_dlq_at(&dlq[0].entry_id, 7_500)
            .await
            .unwrap()
            .status,
        HookDeliveryStatus::Delivered
    );
    assert_eq!(eng.circuit_state("pager"), Some(CircuitState::Closed));
    assert_eq!(
        eng.replay_dlq_at(&dlq[1].entry_id, 8_000)
            .await
            .unwrap()
            .status,
        HookDeliveryStatus::Delivered
    );
    assert!(eng.list_dlq().is_empty());
    srv.abort();

    // Dedup pruning, capacity eviction, and 0-cap behavior.
    let (url, _, _, srv) = mock_http(vec![200], Duration::ZERO).await;
    let prune = mk_engine(0, CircuitBreakerConfig::default(), 10);
    for (id, w) in [("h-short", 5), ("h-long", 60)] {
        add_hook(
            &prune,
            id,
            HookTargetPreset::Webhook,
            format!("{url}/{id}"),
            None,
            w,
            HookEventFilter::default(),
        );
    }
    let e1 = evt("io.gamja.node.slow", "node-1", EventSeverity::Warning);
    prune.dispatch_event_at(&e1, 1_000).await.unwrap();
    assert_eq!(prune.dedup_cache_len(), 2);
    prune
        .dispatch_event_at(
            &evt("io.gamja.node.slow", "node-2", EventSeverity::Warning),
            7_000,
        )
        .await
        .unwrap();
    assert_eq!(prune.dedup_cache_len(), 3);
    let rc = prune.dispatch_event_at(&e1, 8_000).await.unwrap();
    assert!(rc[0].suppressed_dedup && rc[0].record.is_none());
    assert!(
        !rc[1].suppressed_dedup
            && rc[1].record.as_ref().unwrap().status == HookDeliveryStatus::Delivered
    );

    let cap_eng = mk_engine(0, CircuitBreakerConfig::default(), 2);
    add_hook(
        &cap_eng,
        "capped",
        HookTargetPreset::Webhook,
        format!("{url}/c"),
        None,
        60,
        HookEventFilter::default(),
    );
    let [ea, eb, ec] = ["node-a", "node-b", "node-c"]
        .map(|s| evt("io.gamja.node.slow", s, EventSeverity::Warning));
    for (e, t, want) in [(&ea, 1_000, 1), (&eb, 2_000, 2), (&ec, 3_000, 2)] {
        cap_eng.dispatch_event_at(e, t).await.unwrap();
        assert_eq!(cap_eng.dedup_cache_len(), want);
    }
    assert!(cap_eng.dispatch_event_at(&eb, 4_000).await.unwrap()[0].suppressed_dedup);
    assert!(cap_eng.dispatch_event_at(&ec, 4_500).await.unwrap()[0].suppressed_dedup);
    let ra = cap_eng.dispatch_event_at(&ea, 5_000).await.unwrap();
    assert!(
        !ra[0].suppressed_dedup
            && ra[0].record.as_ref().unwrap().status == HookDeliveryStatus::Delivered
    );
    assert_eq!(cap_eng.dedup_cache_len(), 2);

    let zero = mk_engine(0, CircuitBreakerConfig::default(), 0);
    add_hook(
        &zero,
        "zero",
        HookTargetPreset::Webhook,
        format!("{url}/z"),
        None,
        60,
        HookEventFilter::default(),
    );
    assert!(!zero.dispatch_event_at(&ea, 1_000).await.unwrap()[0].suppressed_dedup);
    assert!(!zero.dispatch_event_at(&ea, 1_500).await.unwrap()[0].suppressed_dedup);
    assert_eq!(zero.dedup_cache_len(), 0);
    srv.abort();
}

struct MockDnsResolver(Vec<std::net::SocketAddr>);

impl transport::http_client::HostResolver for MockDnsResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
        _is_https: bool,
    ) -> transport::http_client::ResolveFuture<'a> {
        let addrs = self.0.clone();
        Box::pin(async move { Ok(addrs) })
    }
}

#[tokio::test]
async fn hook_engine_blocks_ssrf_urls_and_dns_rebinding_by_default() {
    let default_eng = HookEngine::new(HookDispatcherConfig::default()).unwrap();
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/hook",
        "https://127.0.0.1/hook",
        "https://10.0.0.1/internal",
        "https://[::ffff:127.0.0.1]/hook",
        "https://0x7f000001/hook",
        "https://user:pass@example.com/hook",
    ] {
        let res = default_eng.upsert_hook(&HookUpsertRequest {
            id: "ssrf-target".into(),
            name: "SSRF".into(),
            preset: HookTargetPreset::Webhook,
            url: bad_url.into(),
            secret: None,
            enabled: true,
            dedup_window_secs: 0,
            filter: HookEventFilter::default(),
        });
        assert!(res.is_err(), "expected SSRF rejection for {bad_url}");
    }

    // DNS rebinding: public hostname resolves to IMDS or loopback and is blocked before TCP connect.
    let (lp_url, _cap, hits, srv) = mock_http(vec![200], Duration::ZERO).await;
    let lp_port: u16 = lp_url.rsplit(':').next().unwrap().parse().unwrap();
    let rebind_targets: Vec<std::net::SocketAddr> = vec![
        std::net::SocketAddr::new("169.254.169.254".parse().unwrap(), 443),
        std::net::SocketAddr::new("10.0.0.1".parse().unwrap(), 443),
        std::net::SocketAddr::new("127.0.0.1".parse().unwrap(), lp_port),
        std::net::SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), lp_port),
    ];
    for target in rebind_targets {
        let eng = HookEngine::with_host_resolver(
            HookDispatcherConfig {
                max_retries: 0,
                ..HookDispatcherConfig::default()
            },
            Arc::new(MockDnsResolver(vec![target])),
        )
        .unwrap();
        add_hook(
            &eng,
            "rebind",
            HookTargetPreset::Webhook,
            format!("https://hooks.rebind.example.com:{}/hook", target.port()),
            None,
            0,
            HookEventFilter::default(),
        );
        let rep = eng
            .dispatch_event_at(
                &evt("io.gamja.node.degraded", "node-1", EventSeverity::Critical),
                1_000,
            )
            .await
            .unwrap();
        let rec = rep[0].record.as_ref().unwrap();
        assert_eq!(
            rec.status,
            HookDeliveryStatus::DeadLetter,
            "rebound target {target} must fail delivery"
        );
        assert!(
            rec.error
                .as_deref()
                .is_some_and(|e| e.contains("transport error")),
            "expected SSRF connect block for {target}: {:?}",
            rec.error
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "loopback mock server must receive zero requests on DNS rebinding"
    );
    srv.abort();
}
