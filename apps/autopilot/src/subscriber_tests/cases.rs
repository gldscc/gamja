use super::super::*;
use super::{
    FaultInjectingBackend, FaultInjectingPlatformTable, fetch_from_vec, mk_ransomware_record,
};
use std::sync::atomic::AtomicBool;

#[test]
fn filters_routine_info_and_accepts_anomalies() {
    for (etype, subj, sev, expected) in [
        (
            "io.gamja.node.heartbeat",
            "node-01",
            EventSeverity::Info,
            false,
        ),
        (
            "io.gamja.disk.io_slow",
            "node-01",
            EventSeverity::Warning,
            true,
        ),
        (
            "io.gamja.quorum.degraded",
            "rg-1",
            EventSeverity::Info,
            true,
        ),
        (
            contracts::security_shield::RANSOMWARE_EVENT,
            "security.ransomware/user:mallory",
            EventSeverity::Critical,
            true,
        ),
    ] {
        let e = CloudEvent::new("e", "ctrl", etype, 1, subj, sev, serde_json::json!({}));
        assert_eq!(is_anomaly_event(&e), expected, "{etype}");
    }
}

#[tokio::test]
async fn tail_init_skips_historical_anomalies_and_ingests_only_new_events() {
    let mk_anomaly = |seq: u64, node: &str| OutboxEventRecord {
        seq,
        created_at_ms: seq * 1000,
        event: CloudEvent::new(
            format!("evt-{seq}"),
            "gamja-controller/ctrl-1",
            "io.gamja.disk.io_slow",
            seq * 1000,
            node,
            EventSeverity::Critical,
            serde_json::json!({
                "cluster": "prod",
                "zone": "az-a",
                "summary": format!("historical anomaly {seq}"),
            }),
        ),
    };

    // Pre-existing historical anomalies committed before autopilot startup (multi-page).
    let total_historical = (OUTBOX_BATCH_LIMIT + 5) as u64;
    let mut outbox: Vec<OutboxEventRecord> = (1..=total_historical)
        .map(|seq| mk_anomaly(seq, "node-hist"))
        .collect();

    let service = AutopilotService::new_in_memory_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
    )
    .unwrap();

    let mut last_seq = advance_to_outbox_tail(
        |since, limit| {
            Ok(outbox
                .iter()
                .filter(|r| r.seq > since)
                .take(limit)
                .cloned()
                .collect())
        },
        MAX_TAIL_INIT_PAGES,
    )
    .unwrap();
    assert_eq!(last_seq, total_historical);
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    // Even if a poll returns overlapping historical records, only seq > initial_tail_seq ingests.
    let new_seq = total_historical + 1;
    outbox.push(mk_anomaly(new_seq, "node-fresh"));
    let overlapping_batch = vec![
        outbox[(total_historical - 1) as usize].clone(),
        outbox[total_historical as usize].clone(),
    ];
    for rec in &overlapping_batch {
        if rec.seq > last_seq {
            ingest_outbox_record(rec, &service).await.unwrap();
            last_seq = rec.seq;
        }
    }

    assert_eq!(last_seq, new_seq);
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);

    // Verify page cap bounds tail-init when a stream produces unbounded pages.
    let capped = advance_to_outbox_tail(
        |since, limit| {
            Ok(((since + 1)..=(since + limit as u64))
                .map(|seq| mk_anomaly(seq, "node-stream"))
                .collect())
        },
        3,
    )
    .unwrap();
    assert_eq!(capped, (OUTBOX_BATCH_LIMIT * 3) as u64);
}

#[tokio::test]
async fn cursor_read_failure_at_startup_does_not_tail_init_or_skip_pending_events() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-1", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store.save_outbox_cursor(10, now_ms()).unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(10), mk_ransomware_record(11)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    table.fail_cursor_read.store(true, Ordering::Release);
    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert!(!state.was_leader);
    assert!(!state.initialized_cursor);

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    table.fail_cursor_read.store(false, Ordering::Release);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(10));

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(state.last_seq, 11);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(11));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn cursor_read_failure_on_leadership_recovery_preserves_pending_events() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-2", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store.save_outbox_cursor(20, now_ms()).unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(20), mk_ransomware_record(21)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = SubscriberState {
        last_seq: 0,
        pending_initial_cursor: None,
        initialized_cursor: false,
        was_leader: false,
    };
    table.fail_cursor_read.store(true, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(!state.was_leader);
    assert!(!state.initialized_cursor);
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    table.fail_cursor_read.store(false, Ordering::Release);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(20));
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert!(state.was_leader);
    assert_eq!(state.last_seq, 21);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(21));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn ingest_alert_failure_leaves_sequence_uncommitted_and_retries_until_success() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-3", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store.save_outbox_cursor(5, now_ms()).unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(6), mk_ransomware_record(7)]);
    let backend = Arc::new(FaultInjectingBackend {
        fail_sync: AtomicBool::new(true),
        fail_sync_invalid_arg: AtomicBool::new(false),
        inner: crate::backend::MockDisconnectedBackend,
    });
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::clone(&backend) as Arc<dyn crate::backend::AutopilotRuntimeBackend>,
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert_eq!(state.last_seq, 5);

    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;

    assert_eq!(state.last_seq, 5);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(5));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        0
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    backend.fail_sync.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert_eq!(state.last_seq, 7);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(7));
    assert_eq!(
        service
            .metrics()
            .subscriber_events_total
            .load(Ordering::Relaxed),
        2
    );
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn cursor_save_failure_leaves_in_memory_cursor_uncommitted() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-4", 15_000).unwrap());
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store.save_outbox_cursor(30, now_ms()).unwrap();

    let outbox = Arc::new(vec![mk_ransomware_record(31)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    table.fail_cursor_write.store(true, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;

    assert_eq!(state.last_seq, 30);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(30));
    assert!(!state.was_leader);

    table.fail_cursor_write.store(false, Ordering::Release);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(Arc::clone(&outbox)),
    )
    .await;
    assert_eq!(state.last_seq, 31);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(31));
}

#[tokio::test]
async fn fresh_start_with_absent_cursor_preserves_tail_init_skip() {
    let table = FaultInjectingPlatformTable::new();
    let store =
        Arc::new(PlatformTableAutopilotStore::open(table.client(), "replica-5", 15_000).unwrap());
    let outbox = Arc::new(vec![mk_ransomware_record(1), mk_ransomware_record(2)]);
    let service = AutopilotService::new_with_durability_for_test(
        autopilot::AutopilotConfig::default(),
        Arc::new(crate::backend::MockDisconnectedBackend),
        Arc::clone(&store),
    )
    .unwrap();

    assert_eq!(store.load_outbox_cursor().unwrap(), None);
    let mut state = initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
    assert!(state.was_leader);
    assert!(state.initialized_cursor);
    assert_eq!(state.last_seq, 2);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(2));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

    let outbox_with_new = Arc::new(vec![
        mk_ransomware_record(1),
        mk_ransomware_record(2),
        mk_ransomware_record(3),
    ]);
    poll_subscriber_once(
        &mut state,
        &service,
        &store,
        fetch_from_vec(outbox_with_new),
    )
    .await;
    assert_eq!(state.last_seq, 3);
    assert_eq!(store.load_outbox_cursor().unwrap(), Some(3));
    assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 1);
}

#[test]
fn poll_jitter_respects_minimum_interval_and_bounds() {
    for (seed, configured) in [
        Duration::ZERO,
        Duration::from_millis(1),
        Duration::from_secs(2),
    ]
    .into_iter()
    .enumerate()
    {
        let base = poll_base_interval(configured);
        assert_eq!(base, configured.max(MIN_POLL_INTERVAL));
        let (lo, hi) = (base * 8 / 10, base * 12 / 10);
        let mut a = model::JitterSchedule::from_seed(base, model::DEFAULT_JITTER_BPS, seed as u64);
        let mut b = model::JitterSchedule::from_seed(base, model::DEFAULT_JITTER_BPS, seed as u64);
        let samples: Vec<Duration> = (0..2_000).map(|_| a.next_interval()).collect();
        assert!(samples.iter().all(|wait| (lo..=hi).contains(wait)));
        assert!(
            samples
                .iter()
                .all(|wait| *wait >= Duration::from_millis(16))
        );
        assert_eq!(
            samples,
            (0..2_000).map(|_| b.next_interval()).collect::<Vec<_>>()
        );
        assert!(
            samples.iter().any(|w| *w != samples[0]),
            "jitter must spread samples"
        );
    }
}
