use super::*;
use contracts::sqs::DURABLE_SEND_DEDUP_LIFETIME_MS;
use function::esm::{
    EventSource, PollOutcome,
    schedule::{PendingScheduleDispatch, ScheduleEventSourcePoller, ScheduleSlotStore},
};
use model::time::{Clock, format_rfc3339_utc};
use std::sync::atomic::AtomicU64;
use tokio::sync::mpsc::{self, UnboundedReceiver};

const ARN: &str = "arn:gamja:scheduler:us-east-1:acme:schedule/minutely";
const MINUTE_MS: u64 = 60_000;
const LEASE_MS: u64 = 15_000;

struct FakeClock(AtomicU64);

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl FakeClock {
    fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

fn replica(service: &Arc<TestService>, owner: &str, clock: &Arc<FakeClock>) -> EsmSupervisor {
    let mut config = EsmSupervisorConfig::from_gateway(owner.into(), 4);
    config.reconcile_interval = Duration::from_millis(15);
    let poller =
        ScheduleEventSourcePoller::with_clock(Arc::clone(service), owner.into(), clock.clone());
    EsmSupervisor::spawn_with_clock(
        Arc::new(service.metadata().clone()),
        vec![Arc::new(poller)],
        config,
        clock.clone(),
    )
}

async fn lease(store: &PlatformFunctionMetadataStore) -> function::esm::EsmLease {
    store
        .list_enabled_event_source_mappings(None, 1)
        .await
        .unwrap()
        .items
        .pop()
        .unwrap()
        .lease
}

async fn received(
    invocations: &mut UnboundedReceiver<AsyncInvocationEnvelope>,
    uuid: &str,
    slot: u64,
) {
    let Ok(Some(event)) = tokio::time::timeout(Duration::from_secs(4), invocations.recv()).await
    else {
        panic!("slot {slot} should enqueue");
    };
    let payload: Value = serde_json::from_str(&event.payload).unwrap();
    assert_eq!(event.request_id, format!("{uuid}-{slot}"));
    assert_eq!(
        event.function_instance_id.as_deref(),
        Some("inst-scheduled")
    );
    assert_eq!(
        payload,
        json!({
            "version": "0", "id": event.request_id, "source": "gamja.scheduler",
            "detail-type": "Scheduled Event", "time": format_rfc3339_utc(slot / 1000),
            "resources": [ARN], "detail": {"job": 17}
        })
    );
    assert!(invocations.try_recv().is_err());
}

#[tokio::test]
async fn three_replicas_fire_once_per_minute_then_take_over_and_catch_up() {
    let (table, store, _, _, _) = setup();
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let queue = Arc::new(ScheduleTestQueue::new(tx));
    let service = schedule_service(store.clone(), RuntimePolicyConfig::default(), queue.clone());
    seed_function(&store, "scheduled").await;
    let (status, created) = http_call(
        &service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": ARN, "FunctionName": "scheduled",
            "ScheduleExpression": "rate(1 minute)", "Input": {"job": 17}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    assert_eq!(created["ScheduleExpressionTimezone"], "UTC");
    let uuid = created["UUID"].as_str().unwrap();
    let (_, listed) = http_call(
        &service,
        Method::GET,
        ESM_PATH,
        &format!(
            "EventSourceArn={}",
            model::encoding::uri_encode(ARN.as_bytes())
        ),
        None,
    )
    .await;
    assert_eq!(listed["EventSourceMappings"][0]["UUID"], uuid);

    let entry = store
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(schedule) = &entry.source else {
        panic!("expected schedule");
    };
    let start = schedule.start_ms;
    let clock = Arc::new(FakeClock(AtomicU64::new(start)));
    let mut replicas = ["node-1", "node-2", "node-3"]
        .into_iter()
        .map(|id| (id, replica(&service, id, &clock)))
        .collect::<BTreeMap<_, _>>();
    for minute in 1..=10 {
        let slot = start + minute * MINUTE_MS;
        clock.set(slot);
        received(&mut invocations, uuid, slot).await;
    }

    let current_lease = lease(&store).await;
    let owner = current_lease.owner.unwrap();
    assert_eq!(current_lease.expires_at_ms, clock.now_ms() + LEASE_MS);
    drop(replicas.remove(owner.as_str()).unwrap());
    clock.set(current_lease.expires_at_ms - 1);
    let successor = *replicas.keys().next().unwrap();
    assert!(
        store
            .acquire_or_renew_esm_lease(EsmLeaseRequest {
                namespace: NS,
                uuid,
                owner: successor,
                now_ms: clock.now_ms(),
                ttl_ms: LEASE_MS,
            })
            .await
            .unwrap()
            .is_none()
    );

    clock.set(current_lease.expires_at_ms);
    let new_owner = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            if let Some(next) = lease(&store).await.owner
                && next != owner
            {
                break next;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(replicas.contains_key(new_owner.as_str()));
    assert!(invocations.try_recv().is_err());
    let slot = start + 11 * MINUTE_MS;
    clock.set(slot);
    received(&mut invocations, uuid, slot).await;

    // A stale poller cannot reclaim a slot, even with the current lease owner.
    let current = lease(&store).await;
    assert!(
        !store
            .claim_schedule_slot(
                &entry,
                current.owner.as_deref().unwrap(),
                &dispatch_for(uuid, slot),
            )
            .await
            .unwrap()
    );

    drop(replicas);
    let resumed = slot + 120 * MINUTE_MS;
    clock.set(resumed + 1_000);
    let reopened =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table)).unwrap();
    let restarted = schedule_service(reopened, RuntimePolicyConfig::default(), queue);
    let node = replica(&restarted, "restarted", &clock);
    received(&mut invocations, uuid, resumed).await;
    node.shutdown(Duration::from_secs(2)).await;
    assert!(invocations.try_recv().is_err());
}

#[derive(Clone, Copy)]
enum SendFault {
    Reject,
    LoseAck,
}

struct ScheduleTestQueue {
    delivery: TestAsyncQueue,
    accepted: Mutex<std::collections::BTreeSet<String>>,
    fault: Mutex<Option<SendFault>>,
}

impl ScheduleTestQueue {
    fn new(tx: mpsc::UnboundedSender<AsyncInvocationEnvelope>) -> Self {
        Self {
            delivery: TestAsyncQueue(Some(tx)),
            accepted: Mutex::default(),
            fault: Mutex::default(),
        }
    }
}

#[async_trait]
impl function::dlq::DeadLetterQueue for ScheduleTestQueue {
    async fn enqueue_dead_letter(
        &self,
        ns: &str,
        event: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        self.delivery.enqueue_dead_letter(ns, event).await
    }

    async fn list_dead_letters(
        &self,
        ns: &str,
        function_name: Option<&str>,
        page: Option<&str>,
        limit: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        self.delivery
            .list_dead_letters(ns, function_name, page, limit)
            .await
    }

    async fn redrive_dead_letters(
        &self,
        ns: &str,
        function_name: Option<&str>,
        limit: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        self.delivery
            .redrive_dead_letters(ns, function_name, limit, page)
            .await
    }
}

#[async_trait]
impl AsyncInvocationQueue for ScheduleTestQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        self.delivery.enqueue(envelope).await
    }

    async fn enqueue_by_id(
        &self,
        envelope: AsyncInvocationEnvelope,
        id: &str,
    ) -> FunctionResult<()> {
        let fault = self.fault.lock().take();
        if matches!(fault, Some(SendFault::Reject)) {
            return Err(FunctionError::Service("send rejected".into()));
        }
        assert_eq!(id, format!("schedule:{}", envelope.request_id));
        let accepted = self.accepted.lock().insert(id.into());
        if accepted {
            self.enqueue(envelope).await?;
        }
        if matches!(fault, Some(SendFault::LoseAck)) {
            return Err(FunctionError::Service("send acknowledgement lost".into()));
        }
        Ok(())
    }

    async fn poll(&self, _: usize, _: u32, _: u32) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

fn schedule_service(
    store: PlatformFunctionMetadataStore,
    policy: RuntimePolicyConfig,
    queue: Arc<ScheduleTestQueue>,
) -> Arc<TestService> {
    let (bridge, _, _) = MockSqsBridge::new();
    Arc::new(
        FunctionService::new(
            REGION,
            policy,
            store,
            NoopBundles,
            MockRuntime::new(bridge),
            queue,
        )
        .unwrap(),
    )
}

async fn create_schedule(service: &Arc<TestService>, detail: Value) -> (StatusCode, Value) {
    http_call(
        service,
        Method::POST,
        ESM_PATH,
        "",
        Some(json!({
            "EventSourceArn": ARN, "FunctionName": "scheduled",
            "ScheduleExpression": "rate(1 minute)", "Input": detail,
        })),
    )
    .await
}

fn scheduled_event(uuid: &str, slot: u64, detail: Value) -> Value {
    json!({
        "version": "0", "id": format!("{uuid}-{slot}"), "source": "gamja.scheduler",
        "detail-type": "Scheduled Event", "time": format_rfc3339_utc(slot / 1000),
        "resources": [ARN], "detail": detail
    })
}

fn dispatch_for(uuid: &str, slot: u64) -> PendingScheduleDispatch {
    PendingScheduleDispatch {
        slot_ms: slot,
        claimed_at_ms: slot,
        envelope: AsyncInvocationEnvelope {
            request_id: format!("{uuid}-{slot}"),
            namespace: NS.into(),
            function_name: "scheduled".into(),
            qualifier: None,
            function_instance_id: Some("inst-scheduled".into()),
            payload: scheduled_event(uuid, slot, json!({"job": 17})).to_string(),
            enqueued_at_ms: slot,
            attempt: 0,
            first_attempt_ms: None,
            failure: None,
        },
    }
}

async fn acquire(
    store: &PlatformFunctionMetadataStore,
    uuid: &str,
    owner: &str,
    now_ms: u64,
) -> function::esm::EventSourceMappingRecord {
    store
        .acquire_or_renew_esm_lease(EsmLeaseRequest {
            namespace: NS,
            uuid,
            owner,
            now_ms,
            ttl_ms: LEASE_MS,
        })
        .await
        .unwrap()
        .unwrap()
}

#[derive(Clone, Copy)]
enum Interruption {
    AfterClaim,
    LostClaimAck,
    AfterSend,
    FailedSend,
    Expired,
}

async fn recover_pending(interruption: Interruption) {
    let dir = tempfile::tempdir().unwrap();
    let lose_next_put_ack = Arc::new(AtomicBool::new(false));
    let tables = esm_tables::ShardedEsmTables::open(dir.path(), lose_next_put_ack.clone());
    let store = PlatformFunctionMetadataStore::new(tables.client()).unwrap();
    seed_function(&store, "scheduled").await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let queue = Arc::new(ScheduleTestQueue::new(tx));
    let service = schedule_service(store.clone(), RuntimePolicyConfig::default(), queue.clone());
    let (status, created) = create_schedule(&service, json!({"job": 17})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let uuid = created["UUID"].as_str().unwrap();
    let initial = store
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(config) = initial.source else {
        panic!("expected schedule");
    };
    let slot = config.start_ms + MINUTE_MS;
    let clock = Arc::new(FakeClock(AtomicU64::new(slot)));
    let mapping = acquire(&store, uuid, "first", slot).await;
    let cancel = tokio_util::sync::CancellationToken::new();

    match interruption {
        Interruption::LostClaimAck => {
            lose_next_put_ack.store(true, Ordering::SeqCst);
            let poller = ScheduleEventSourcePoller::with_clock(
                service.clone(),
                "first".into(),
                clock.clone(),
            );
            let outcome = poller.poll_once(&mapping, &cancel).await;
            assert!(matches!(
                outcome,
                PollOutcome::Error { processing_result }
                    if processing_result.contains("schedule claim acknowledgement lost")
            ));
        }
        Interruption::AfterClaim | Interruption::Expired => {
            assert!(
                store
                    .claim_schedule_slot(&mapping, "first", &dispatch_for(uuid, slot))
                    .await
                    .unwrap()
            );
        }
        Interruption::AfterSend | Interruption::FailedSend => {
            *queue.fault.lock() = Some(match interruption {
                Interruption::AfterSend => SendFault::LoseAck,
                _ => SendFault::Reject,
            });
            let poller = ScheduleEventSourcePoller::with_clock(
                service.clone(),
                "first".into(),
                clock.clone(),
            );
            assert!(matches!(
                poller.poll_once(&mapping, &cancel).await,
                PollOutcome::Error { .. }
            ));
        }
    }
    assert!(
        store
            .pending_schedule_dispatch(&mapping, "first", slot)
            .await
            .unwrap()
            .is_some()
    );
    let sent_before_restart = matches!(interruption, Interruption::AfterSend);
    if sent_before_restart {
        received(&mut invocations, uuid, slot).await;
    } else {
        assert!(invocations.try_recv().is_err());
    }
    drop((service, store));

    let expired = matches!(interruption, Interruption::Expired);
    let resumed = slot
        + if expired {
            DURABLE_SEND_DEDUP_LIFETIME_MS + MINUTE_MS + 1
        } else {
            LEASE_MS
        };
    clock.set(resumed);
    let tables = esm_tables::ShardedEsmTables::open(dir.path(), Arc::default());
    let reopened = PlatformFunctionMetadataStore::new(tables.client()).unwrap();
    let successor = acquire(&reopened, uuid, "successor", resumed).await;
    let EventSource::Schedule(config) = &successor.source else {
        panic!("expected schedule");
    };
    assert_eq!(config.last_fired_ms, slot);
    let restarted = schedule_service(reopened, RuntimePolicyConfig::default(), queue.clone());
    let poller =
        ScheduleEventSourcePoller::with_clock(restarted.clone(), "successor".into(), clock.clone());
    let outcome = poller.poll_once(&successor, &cancel).await;
    if expired {
        assert!(matches!(outcome, PollOutcome::Idle));
        assert_eq!(restarted.metrics().schedule_dispatches_expired(), 1);
    } else {
        assert!(matches!(outcome, PollOutcome::Processed { .. }));
        if !sent_before_restart {
            received(&mut invocations, uuid, slot).await;
        }
        assert_eq!(restarted.metrics().schedule_dispatches_expired(), 0);
    }
    assert!(
        restarted
            .metadata()
            .pending_schedule_dispatch(&successor, "successor", resumed)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(queue.accepted.lock().len(), usize::from(!expired));
    assert!(invocations.try_recv().is_err());

    let next = if expired {
        slot + (resumed - slot) / MINUTE_MS * MINUTE_MS
    } else {
        slot + MINUTE_MS
    };
    clock.set(resumed.max(next));
    let successor = acquire(restarted.metadata(), uuid, "successor", clock.now_ms()).await;
    assert!(matches!(
        poller.poll_once(&successor, &cancel).await,
        PollOutcome::Processed { .. }
    ));
    received(&mut invocations, uuid, next).await;
    let updated = restarted
        .metadata()
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(updated.source, EventSource::Schedule(config) if config.last_fired_ms == next)
    );
}

#[tokio::test]
async fn successor_delivers_a_claim_that_never_reached_the_queue() {
    recover_pending(Interruption::AfterClaim).await;
}

#[tokio::test]
async fn successor_delivers_once_after_the_atomic_claim_acknowledgement_is_lost() {
    recover_pending(Interruption::LostClaimAck).await;
}

#[tokio::test]
async fn successor_deduplicates_a_send_with_a_lost_acknowledgement() {
    recover_pending(Interruption::AfterSend).await;
}

#[tokio::test]
async fn successor_retries_a_failed_send() {
    recover_pending(Interruption::FailedSend).await;
}

#[tokio::test]
async fn successor_expires_a_stale_claim_then_fires_only_the_latest_slot() {
    recover_pending(Interruption::Expired).await;
}

#[tokio::test]
async fn capped_runtime_accepts_the_boundary_and_rejects_one_more_byte_on_create_and_update() {
    const LIMIT: usize = 1024;
    let (_, store, _, _, _) = setup();
    seed_function(&store, "scheduled").await;
    let (tx, mut invocations) = mpsc::unbounded_channel();
    let service = schedule_service(
        store,
        RuntimePolicyConfig {
            max_payload_bytes: LIMIT,
            ..RuntimePolicyConfig::default()
        },
        Arc::new(ScheduleTestQueue::new(tx)),
    );
    let uuid_shape = "00000000-0000-4000-8000-000000000000";
    let overhead = scheduled_event(uuid_shape, u64::MAX, json!(""))
        .to_string()
        .len();
    let limit = LIMIT - overhead;
    let large = json!("x".repeat(limit + 1));
    let (status, error) = create_schedule(&service, large.clone()).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{error}");

    let (status, created) = create_schedule(&service, json!("x".repeat(limit))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let uuid = created["UUID"].as_str().unwrap();
    let path = format!("{ESM_PATH}/{uuid}");
    let (status, error) = http_call(
        &service,
        Method::PUT,
        &path,
        "",
        Some(json!({"Input": large})),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{error}");
    let (status, saved) = http_call(
        &service,
        Method::PUT,
        &path,
        "",
        Some(json!({"Input": "y".repeat(limit)})),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{saved}");

    let mapping = service
        .metadata()
        .get_event_source_mapping(NS, uuid)
        .await
        .unwrap()
        .unwrap();
    let EventSource::Schedule(config) = mapping.source else {
        panic!("expected schedule");
    };
    let slot = config.start_ms + MINUTE_MS;
    let mapping = acquire(service.metadata(), uuid, "owner", slot).await;
    let poller = ScheduleEventSourcePoller::with_clock(
        service,
        "owner".into(),
        Arc::new(FakeClock(AtomicU64::new(slot))),
    );
    let outcome = poller
        .poll_once(&mapping, &tokio_util::sync::CancellationToken::new())
        .await;
    assert!(matches!(outcome, PollOutcome::Processed { .. }));
    let event = invocations.try_recv().unwrap();
    assert!(event.payload.len() <= LIMIT);
    assert_eq!(
        serde_json::from_str::<Value>(&event.payload).unwrap(),
        scheduled_event(uuid, slot, json!("y".repeat(limit)))
    );
}
