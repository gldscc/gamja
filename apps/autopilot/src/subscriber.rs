//! Background Event Bus outbox subscriber feeding anomaly CloudEvents into Plane 1 DecisionEngine.

use crate::service::{AutopilotService, alert_from_cloud_event};
use autopilot::{LeaseAcquireOutcome, PlatformTableAutopilotStore, now_ms};
use contracts::events::{CloudEvent, EventSeverity, OutboxEventRecord};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{sync::watch, task::JoinHandle};
use transport::ControllerClient;

const OUTBOX_BATCH_LIMIT: usize = 128;
const MAX_TAIL_INIT_PAGES: usize = 64;

/// Returns `true` only for cluster anomaly events (`Warning`/`Critical` or explicit
/// node/disk/quorum fault indicators). Routine `Info` heartbeats are ignored so the
/// EventBus subscriber triggers zero steady-state LLM calls.
pub fn is_anomaly_event(event: &CloudEvent) -> bool {
    if matches!(
        event.severity,
        EventSeverity::Warning | EventSeverity::Critical
    ) || event.event_type == contracts::security_shield::RANSOMWARE_EVENT
    {
        return true;
    }
    let subject_lower = event.subject.to_ascii_lowercase();
    let type_lower = event.event_type.to_ascii_lowercase();
    let is_anomaly_keyword = |s: &str| {
        s.contains("degraded")
            || s.contains("offline")
            || s.contains("io_slow")
            || s.contains("disk_slow")
            || s.contains("quorum")
            || s.contains("failover")
            || s.contains("sub_quorum")
            || s.contains("checksum")
            || s.contains("bit_rot")
            || s.contains("fault")
            || s.contains("gray_failure")
            || s.contains("ransomware")
    };
    let is_infra_subject = subject_lower.contains("node")
        || subject_lower.contains("disk")
        || subject_lower.contains("nvme")
        || subject_lower.contains("quorum")
        || subject_lower.contains("raft")
        || subject_lower.contains("security.ransomware");
    is_anomaly_keyword(&type_lower)
        || (is_infra_subject && is_anomaly_keyword(&subject_lower))
        || (is_infra_subject
            && event
                .data
                .get("summary")
                .and_then(|v| v.as_str())
                .is_some_and(|s| is_anomaly_keyword(&s.to_ascii_lowercase())))
}

/// Handle to the background controller Event Bus subscriber loop.
pub struct EventSubscriberHandle {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

#[derive(Debug, Default)]
struct SubscriberState {
    last_seq: u64,
    initialized_cursor: bool,
    was_leader: bool,
}

impl EventSubscriberHandle {
    /// Start the background outbox polling subscriber with a live `ControllerClient` and
    /// mandatory durable `PlatformTableAutopilotStore` (fenced replica lease + durable cursor).
    pub async fn start(
        ctrl: ControllerClient,
        service: Arc<AutopilotService>,
        poll_interval: Duration,
        state_store: Arc<PlatformTableAutopilotStore>,
    ) -> Self {
        let (stop, mut stopping) = watch::channel(false);
        let fetch_batch = move |since: u64, limit: usize| ctrl.list_outbox_events(since, limit);
        let mut state = initialize_subscriber_state(&state_store, fetch_batch.clone()).await;

        let interval = poll_interval.max(Duration::from_millis(20));
        let task = tokio::spawn(async move {
            loop {
                if *stopping.borrow() {
                    break;
                }
                poll_subscriber_once(&mut state, &service, &state_store, fetch_batch.clone()).await;

                tokio::select! {
                    _ = stopping.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        });

        Self {
            stop,
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

async fn initialize_subscriber_state<F>(
    state_store: &Arc<PlatformTableAutopilotStore>,
    fetch_batch: F,
) -> SubscriberState
where
    F: FnMut(u64, usize) -> model::Result<Vec<OutboxEventRecord>> + Send + 'static,
{
    let mut state = SubscriberState::default();
    let s = Arc::clone(state_store);
    let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms())).await;
    if matches!(outcome, Ok(Ok(LeaseAcquireOutcome::Leader { .. }))) {
        let _ = sync_cursor_for_leader(&mut state, state_store, fetch_batch).await;
    }
    state
}

/// Synchronize the subscriber cursor upon acquiring leadership (startup or failover).
///
/// Strictly distinguishes `Ok(None)` (confirmed fresh start with no durable cursor) from
/// storage or blocking-task errors (`Err(_)`): on any error, fails closed without
/// tail-initializing or persisting a cursor so pending events are preserved and retried.
async fn sync_cursor_for_leader<F>(
    state: &mut SubscriberState,
    state_store: &Arc<PlatformTableAutopilotStore>,
    fetch_batch: F,
) -> bool
where
    F: FnMut(u64, usize) -> model::Result<Vec<OutboxEventRecord>> + Send + 'static,
{
    let s = Arc::clone(state_store);
    let cursor_res = tokio::task::spawn_blocking(move || s.load_outbox_cursor()).await;
    match cursor_res {
        Ok(Ok(Some(saved))) => {
            state.last_seq = saved;
            state.initialized_cursor = true;
            state.was_leader = true;
            true
        }
        Ok(Ok(None)) => {
            if state.initialized_cursor {
                state.was_leader = true;
                return true;
            }
            let tail_res = tokio::task::spawn_blocking(move || {
                advance_to_outbox_tail(fetch_batch, MAX_TAIL_INIT_PAGES)
            })
            .await;
            let Ok(Ok(tail)) = tail_res else {
                state.was_leader = false;
                return false;
            };
            let s = Arc::clone(state_store);
            let saved =
                tokio::task::spawn_blocking(move || s.save_outbox_cursor(tail, now_ms())).await;
            if !matches!(saved, Ok(Ok(()))) {
                state.was_leader = false;
                return false;
            }
            state.last_seq = tail;
            state.initialized_cursor = true;
            state.was_leader = true;
            true
        }
        Ok(Err(_)) | Err(_) => {
            state.was_leader = false;
            false
        }
    }
}

async fn poll_subscriber_once<F>(
    state: &mut SubscriberState,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
    fetch_batch: F,
) where
    F: Fn(u64, usize) -> model::Result<Vec<OutboxEventRecord>> + Send + Sync + Clone + 'static,
{
    let s = Arc::clone(state_store);
    let outcome = tokio::task::spawn_blocking(move || s.try_become_leader(now_ms())).await;
    let can_poll = match outcome {
        Ok(Ok(LeaseAcquireOutcome::Leader { .. })) => {
            if !state.was_leader {
                if service.reload_state_snapshot().await.is_err() {
                    false
                } else {
                    sync_cursor_for_leader(state, state_store, fetch_batch.clone()).await
                }
            } else {
                true
            }
        }
        _ => {
            state.was_leader = false;
            false
        }
    };

    if !can_poll {
        return;
    }

    let since = state.last_seq;
    let batch_res =
        tokio::task::spawn_blocking(move || fetch_batch(since, OUTBOX_BATCH_LIMIT)).await;
    if let Ok(Ok(records)) = batch_res {
        let ok = process_outbox_batch(&records, &mut state.last_seq, service, state_store).await;
        if !ok {
            state.was_leader = false;
        }
    }
}

/// Advance `last_seq` to the current controller outbox tail without calling `ingest_alert`.
/// Bounded by `max_pages` so startup terminates cleanly even under continuous event load.
fn advance_to_outbox_tail<F>(mut fetch_batch: F, max_pages: usize) -> model::Result<u64>
where
    F: FnMut(u64, usize) -> model::Result<Vec<OutboxEventRecord>>,
{
    let mut last_seq: u64 = 0;
    for _ in 0..max_pages {
        let records = fetch_batch(last_seq, OUTBOX_BATCH_LIMIT)?;
        let Some(page_max) = records.iter().map(|r| r.seq).max() else {
            break;
        };
        if page_max <= last_seq {
            break;
        }
        last_seq = page_max;
        if records.len() < OUTBOX_BATCH_LIMIT {
            break;
        }
    }
    Ok(last_seq)
}

async fn process_outbox_batch(
    records: &[OutboxEventRecord],
    last_seq: &mut u64,
    service: &AutopilotService,
    state_store: &Arc<PlatformTableAutopilotStore>,
) -> bool {
    for rec in records {
        if rec.seq <= *last_seq {
            continue;
        }
        let s = Arc::clone(state_store);
        let verified = tokio::task::spawn_blocking(move || s.verify_lease_at(now_ms()))
            .await
            .ok()
            .is_some_and(|r| r.is_ok());
        if !verified {
            return false;
        }
        if ingest_outbox_record(rec, service).await.is_err() {
            return false;
        }
        let s = Arc::clone(state_store);
        let seq = rec.seq;
        let saved = tokio::task::spawn_blocking(move || s.save_outbox_cursor(seq, now_ms()))
            .await
            .ok()
            .is_some_and(|r| r.is_ok());
        if !saved {
            return false;
        }
        *last_seq = seq;
    }
    true
}

async fn ingest_outbox_record(
    rec: &OutboxEventRecord,
    service: &AutopilotService,
) -> model::Result<()> {
    if is_anomaly_event(&rec.event) {
        let alert = alert_from_cloud_event(&rec.event);
        service.ingest_alert(alert).await?;
    }
    service
        .metrics()
        .subscriber_events_total
        .fetch_add(1, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[derive(Default)]
    struct FaultInjectingPlatformTable {
        tables: parking_lot::Mutex<std::collections::BTreeMap<String, contracts::table::TableId>>,
        next_id: std::sync::atomic::AtomicU64,
        items: parking_lot::Mutex<
            std::collections::BTreeMap<(contracts::table::TableId, String), contracts::table::Item>,
        >,
        fail_cursor_read: std::sync::atomic::AtomicBool,
        fail_cursor_write: std::sync::atomic::AtomicBool,
    }

    impl FaultInjectingPlatformTable {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                tables: parking_lot::Mutex::new(std::collections::BTreeMap::new()),
                next_id: std::sync::atomic::AtomicU64::new(1),
                items: parking_lot::Mutex::new(std::collections::BTreeMap::new()),
                fail_cursor_read: std::sync::atomic::AtomicBool::new(false),
                fail_cursor_write: std::sync::atomic::AtomicBool::new(false),
            })
        }

        fn client(self: &Arc<Self>) -> contracts::table::PlatformTableClient {
            contracts::table::PlatformTableClient::new(
                Arc::clone(self) as Arc<dyn contracts::table::TablePort>,
                Arc::clone(self) as Arc<dyn contracts::table::PlatformTableEnsurePort>,
            )
        }

        fn item_key_str(item: &contracts::table::Item) -> String {
            for k in ["lease_key", "state_key", "stream_key"] {
                if let Some(contracts::table::AttributeValue::S(v)) = item.get(k) {
                    if let Some(contracts::table::AttributeValue::N(seq)) = item.get("seq") {
                        return format!("{v}#{seq}");
                    }
                    return v.clone();
                }
            }
            String::new()
        }

        fn eval_condition(
            cond: &contracts::table::ConditionExpr,
            existing: Option<&contracts::table::Item>,
        ) -> bool {
            let expr = cond.expression.as_str();
            if expr == "attribute_not_exists(lease_key)" {
                return existing.is_none();
            }
            if expr
                == "holder_id = :prev_holder AND fence_epoch = :prev_epoch AND expires_at_ms = :prev_exp"
            {
                let Some(ex) = existing else { return false };
                return ex.get("holder_id") == cond.expr_attr_values.get(":prev_holder")
                    && ex.get("fence_epoch") == cond.expr_attr_values.get(":prev_epoch")
                    && ex.get("expires_at_ms") == cond.expr_attr_values.get(":prev_exp");
            }
            if expr == "holder_id = :me AND fence_epoch = :epoch" {
                let Some(ex) = existing else { return false };
                return ex.get("holder_id") == cond.expr_attr_values.get(":me")
                    && ex.get("fence_epoch") == cond.expr_attr_values.get(":epoch");
            }
            if expr == "attribute_not_exists(state_key) OR fence_epoch <= :epoch" {
                let Some(ex) = existing else { return true };
                let ex_ep = match ex.get("fence_epoch") {
                    Some(contracts::table::AttributeValue::N(s)) => s.parse::<u64>().unwrap_or(0),
                    _ => 0,
                };
                let req_ep = match cond.expr_attr_values.get(":epoch") {
                    Some(contracts::table::AttributeValue::N(s)) => s.parse::<u64>().unwrap_or(0),
                    _ => 0,
                };
                return ex_ep <= req_ep;
            }
            false
        }
    }

    impl contracts::table::PlatformTableEnsurePort for FaultInjectingPlatformTable {
        fn ensure_platform_tables(
            &self,
            req: &contracts::table::EnsurePlatformTablesRequest,
        ) -> model::Result<contracts::table::EnsurePlatformTablesReply> {
            let mut guard = self.tables.lock();
            let mut out = Vec::with_capacity(req.tables.len());
            for spec in &req.tables {
                let (id, created) = if let Some(&id) = guard.get(&spec.name) {
                    (id, false)
                } else {
                    let id = contracts::table::TableId(self.next_id.fetch_add(1, Ordering::AcqRel));
                    guard.insert(spec.name.clone(), id);
                    (id, true)
                };
                out.push(contracts::table::EnsuredPlatformTable {
                    table_id: id,
                    name: spec.name.clone(),
                    service: spec.service,
                    created,
                });
            }
            Ok(contracts::table::EnsurePlatformTablesReply { tables: out })
        }
    }

    impl contracts::table::TablePort for FaultInjectingPlatformTable {
        fn put_item(
            &self,
            req: &contracts::table::PutItemReq,
        ) -> model::Result<contracts::table::PutItemResp> {
            let key_str = Self::item_key_str(&req.item);
            if key_str == "outbox-cursor" && self.fail_cursor_write.load(Ordering::Acquire) {
                return Err(model::Error::backend_message(
                    "injected cursor write failure",
                ));
            }
            let mut guard = self.items.lock();
            let k = (req.table_id, key_str);
            if let Some(cond) = &req.condition
                && !Self::eval_condition(cond, guard.get(&k))
            {
                return Err(model::Error::Conflict(
                    "ConditionalCheckFailedException".into(),
                ));
            }
            guard.insert(k, req.item.clone());
            Ok(contracts::table::PutItemResp { attributes: None })
        }

        fn get_item(
            &self,
            req: &contracts::table::GetItemReq,
        ) -> model::Result<contracts::table::GetItemResp> {
            let pk = match &req.key.pk {
                contracts::table::KeyScalar::String(s) => s.clone(),
                _ => String::new(),
            };
            if pk == "outbox-cursor" && self.fail_cursor_read.load(Ordering::Acquire) {
                return Err(model::Error::backend_message(
                    "injected cursor read failure",
                ));
            }
            let item = self.items.lock().get(&(req.table_id, pk)).cloned();
            Ok(contracts::table::GetItemResp { item })
        }

        fn update_item(
            &self,
            _: &contracts::table::UpdateItemReq,
        ) -> model::Result<contracts::table::UpdateItemResp> {
            Err(model::Error::NotFound)
        }

        fn delete_item(
            &self,
            _: &contracts::table::DeleteItemReq,
        ) -> model::Result<contracts::table::DeleteItemResp> {
            Err(model::Error::NotFound)
        }

        fn query(
            &self,
            _: &contracts::table::QueryReq,
        ) -> model::Result<contracts::table::QueryResp> {
            Err(model::Error::NotFound)
        }

        fn batch_get(
            &self,
            _: &contracts::table::BatchGetReq,
        ) -> model::Result<contracts::table::BatchGetResp> {
            Err(model::Error::NotFound)
        }

        fn batch_write(
            &self,
            _: &contracts::table::BatchWriteReq,
        ) -> model::Result<contracts::table::BatchWriteResp> {
            Err(model::Error::NotFound)
        }

        fn transact_write(
            &self,
            _: &contracts::table::TransactWriteReq,
        ) -> model::Result<contracts::table::TransactWriteResp> {
            Err(model::Error::NotFound)
        }

        fn prepare_transact_item(
            &self,
            _: &contracts::table::PrepareTransactReq,
        ) -> model::Result<contracts::table::PrepareTransactResp> {
            Err(model::Error::NotFound)
        }

        fn commit_transact(&self, _: &contracts::table::CommitTransactReq) -> model::Result<()> {
            Ok(())
        }

        fn abort_transact(&self, _: &contracts::table::AbortTransactReq) -> model::Result<()> {
            Ok(())
        }

        fn table_metrics(
            &self,
            _: contracts::table::TableId,
        ) -> model::Result<contracts::table::TableMetricsSnapshot> {
            Err(model::Error::NotFound)
        }
    }

    fn mk_ransomware_record(seq: u64) -> OutboxEventRecord {
        OutboxEventRecord {
            seq,
            created_at_ms: seq * 1000,
            event: CloudEvent::new(
                format!("evt-{seq}"),
                "gamja-controller/ctrl-1",
                contracts::security_shield::RANSOMWARE_EVENT,
                seq * 1000,
                format!("security.ransomware/user:mallory-{seq}"),
                EventSeverity::Critical,
                serde_json::json!({
                    "cluster": "prod",
                    "zone": "az-a",
                    "summary": format!("ransomware burst {seq}"),
                }),
            ),
        }
    }

    fn fetch_from_vec(
        outbox: Arc<Vec<OutboxEventRecord>>,
    ) -> impl Fn(u64, usize) -> model::Result<Vec<OutboxEventRecord>> + Send + Sync + Clone + 'static
    {
        move |since: u64, limit: usize| {
            Ok(outbox
                .iter()
                .filter(|r| r.seq > since)
                .take(limit)
                .cloned()
                .collect())
        }
    }

    #[tokio::test]
    async fn cursor_read_failure_at_startup_does_not_tail_init_or_skip_pending_events() {
        let table = FaultInjectingPlatformTable::new();
        let store = Arc::new(
            PlatformTableAutopilotStore::open(table.client(), "replica-1", 15_000).unwrap(),
        );
        // Seed durable cursor at seq=10 with pending critical ransomware event at seq=11.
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

        // Fail cursor reads during startup and first poll tick.
        table.fail_cursor_read.store(true, Ordering::Release);
        let mut state =
            initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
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

        // Storage recovers: durable cursor must still be 10 (never overwritten with tail 11).
        table.fail_cursor_read.store(false, Ordering::Release);
        assert_eq!(store.load_outbox_cursor().unwrap(), Some(10));

        // Next poll loads cursor=10 and delivers pending event seq=11.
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
        let store = Arc::new(
            PlatformTableAutopilotStore::open(table.client(), "replica-2", 15_000).unwrap(),
        );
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

        // Simulate leadership transition (!was_leader -> Leader) while cursor read fails.
        let mut state = SubscriberState {
            last_seq: 0,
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

        // Storage recovers: durable cursor is still 20, and seq=21 is delivered on retry.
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

    struct FaultInjectingBackend {
        fail_sync: std::sync::atomic::AtomicBool,
        inner: crate::backend::MockDisconnectedBackend,
    }

    impl crate::backend::AutopilotRuntimeBackend for FaultInjectingBackend {
        fn snapshot_metadata(&self) -> Result<serde_json::Value, String> {
            self.inner.snapshot_metadata()
        }

        fn live_decision_snapshot(&self) -> (String, serde_json::Value) {
            self.inner.live_decision_snapshot()
        }

        fn sync_maintenance_markers(
            &self,
            guard: &mut autopilot::MaintenanceConflictGuard,
            cluster: &str,
            ts_ms: u64,
        ) {
            assert!(
                !self.fail_sync.load(Ordering::Acquire),
                "injected maintenance sync failure"
            );
            self.inner.sync_maintenance_markers(guard, cluster, ts_ms);
        }
    }

    impl autopilot::ClusterBackend for FaultInjectingBackend {
        fn is_configured(&self) -> bool {
            self.inner.is_configured()
        }

        fn execute_tier0<'a>(
            &'a self,
            tool: &'a autopilot::Tier0Tool,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.execute_tier0(tool)
        }

        fn execute_tier1<'a>(
            &'a self,
            action: &'a autopilot::Tier1Action,
            ctx: &'a autopilot::ExecutionContext,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.execute_tier1(action, ctx)
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            action: &'a autopilot::Tier2Action,
            ctx: &'a autopilot::ExecutionContext,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.execute_tier2_approved(action, ctx)
        }

        fn seal_worm_snapshot<'a>(
            &'a self,
            action: &'a autopilot::Tier1Action,
            ctx: &'a autopilot::ExecutionContext,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.seal_worm_snapshot(action, ctx)
        }

        fn quarantine_principal<'a>(
            &'a self,
            action: &'a autopilot::Tier1Action,
            ctx: &'a autopilot::ExecutionContext,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.quarantine_principal(action, ctx)
        }

        fn restore_worm_snapshot<'a>(
            &'a self,
            action: &'a autopilot::Tier2Action,
            ctx: &'a autopilot::ExecutionContext,
        ) -> autopilot::BoxFuture<'a, Result<serde_json::Value, String>> {
            self.inner.restore_worm_snapshot(action, ctx)
        }
    }

    #[tokio::test]
    async fn ingest_alert_failure_leaves_sequence_uncommitted_and_retries_until_success() {
        let table = FaultInjectingPlatformTable::new();
        let store = Arc::new(
            PlatformTableAutopilotStore::open(table.client(), "replica-3", 15_000).unwrap(),
        );
        assert!(matches!(
            store.try_become_leader(now_ms()).unwrap(),
            LeaseAcquireOutcome::Leader { .. }
        ));
        store.save_outbox_cursor(5, now_ms()).unwrap();

        let outbox = Arc::new(vec![mk_ransomware_record(6), mk_ransomware_record(7)]);
        let backend = Arc::new(FaultInjectingBackend {
            fail_sync: std::sync::atomic::AtomicBool::new(true),
            inner: crate::backend::MockDisconnectedBackend,
        });
        let service = AutopilotService::new_with_durability_for_test(
            autopilot::AutopilotConfig::default(),
            Arc::clone(&backend) as Arc<dyn crate::backend::AutopilotRuntimeBackend>,
            Arc::clone(&store),
        )
        .unwrap();

        let mut state =
            initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
        assert_eq!(state.last_seq, 5);

        // Maintenance sync failure causes ingest_alert to return Err.
        poll_subscriber_once(
            &mut state,
            &service,
            &store,
            fetch_from_vec(Arc::clone(&outbox)),
        )
        .await;

        // Neither in-memory last_seq nor durable cursor advanced past seq=5.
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

        // Clear fault: next poll retries seq=6 and seq=7 in order and commits cursor=7.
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
        let store = Arc::new(
            PlatformTableAutopilotStore::open(table.client(), "replica-4", 15_000).unwrap(),
        );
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

        let mut state =
            initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
        table.fail_cursor_write.store(true, Ordering::Release);
        poll_subscriber_once(
            &mut state,
            &service,
            &store,
            fetch_from_vec(Arc::clone(&outbox)),
        )
        .await;

        // Cursor persistence failed: both in-memory and durable cursors remain at 30.
        assert_eq!(state.last_seq, 30);
        assert_eq!(store.load_outbox_cursor().unwrap(), Some(30));
        assert!(!state.was_leader);

        // Once cursor persistence recovers, next poll commits seq=31.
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
        let store = Arc::new(
            PlatformTableAutopilotStore::open(table.client(), "replica-5", 15_000).unwrap(),
        );
        let outbox = Arc::new(vec![mk_ransomware_record(1), mk_ransomware_record(2)]);
        let service = AutopilotService::new_with_durability_for_test(
            autopilot::AutopilotConfig::default(),
            Arc::new(crate::backend::MockDisconnectedBackend),
            Arc::clone(&store),
        )
        .unwrap();

        // Confirmed Ok(None) on fresh start tail-initializes to seq=2 and persists it.
        assert_eq!(store.load_outbox_cursor().unwrap(), None);
        let mut state =
            initialize_subscriber_state(&store, fetch_from_vec(Arc::clone(&outbox))).await;
        assert!(state.was_leader);
        assert!(state.initialized_cursor);
        assert_eq!(state.last_seq, 2);
        assert_eq!(store.load_outbox_cursor().unwrap(), Some(2));
        assert_eq!(service.metrics().tickets_total.load(Ordering::Relaxed), 0);

        // New event seq=3 is ingested while historical seq=1..=2 remain skipped.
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
}
