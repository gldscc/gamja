use super::*;
use function::esm::{
    EventSource,
    schedule::{ScheduleEventSourcePoller, ScheduleSlotStore},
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
    let (bridge, _, _) = MockSqsBridge::new();
    let service = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            store.clone(),
            NoopBundles,
            MockRuntime::new(bridge),
            Arc::new(TestAsyncQueue(Some(tx.clone()))),
        )
        .unwrap(),
    );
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
                slot,
                clock.now_ms()
            )
            .await
            .unwrap()
    );

    drop(replicas);
    let resumed = slot + 120 * MINUTE_MS;
    clock.set(resumed + 1_000);
    let reopened =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table)).unwrap();
    let (bridge, _, _) = MockSqsBridge::new();
    let restarted = Arc::new(
        FunctionService::new(
            REGION,
            RuntimePolicyConfig::default(),
            reopened,
            NoopBundles,
            MockRuntime::new(bridge),
            Arc::new(TestAsyncQueue(Some(tx))),
        )
        .unwrap(),
    );
    let node = replica(&restarted, "restarted", &clock);
    received(&mut invocations, uuid, resumed).await;
    node.shutdown(Duration::from_secs(2)).await;
    assert!(invocations.try_recv().is_err());
}
