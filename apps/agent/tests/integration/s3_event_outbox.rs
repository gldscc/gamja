//! Phase B4 (`#1472`) multi-shard (`K = 4`) durable commit-time S3 object-event outbox tests:
//! - Multi-shard (`K = 4`) Function + Auto-RAG delivery in per-bucket order, zero keys for
//!   unsubscribed buckets, and exact `0` residual `\x82s3evt/` keys after pruning.
//! - Stateless gateway disconnect right after `PUT` + mid-batch dispatcher crash/restart:
//!   resumes from durable `\x82s3evt_cursor/<subscriber>` with zero lost events.
//! - 24-hour retention expiration via injectable clock + `:9090/metrics` `s3_events_expired_total`.
//! - 50,000-PUT burst to a subscribed bucket delivering all 50,000 events with `0` dropped and
//!   `0` residual `\x82s3evt/` keys.

use super::{http_get, k4_harness::K4AgentNode, test_pki, wave16a_multishard::k4_agent_cfg};
use contracts::{
    ObjectService,
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    containers::{Create, Directory, Kind as ContainerKind},
    s3_events::{
        BucketNotificationConfig, FunctionNotificationRule, S3_EVENT_KEY_PREFIX,
        S3_EVENT_RETENTION_MS, S3_EVENT_SUBSCRIBER_FUNCTION, decode_s3_event_cursor_value,
        encode_s3_event_cursor_key,
    },
    table::{
        AttributeValue, PlatformTableClient, PutItemReq, ReturnValues, TableId,
        platform_specs::s3_notifications_spec,
    },
};
use gamja_agent::{
    AgentNode,
    runtime::s3_events::{FunctionEventInvoker, FunctionInvocation},
};
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, OperationId, PreparedReceipt, Result,
    time::{Clock, now_ms},
};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Default)]
struct RecordingFunctionInvoker {
    events: Mutex<Vec<FunctionInvocation>>,
}

impl RecordingFunctionInvoker {
    fn snapshot(&self) -> Vec<FunctionInvocation> {
        self.events.lock().clone()
    }
}

impl FunctionEventInvoker for RecordingFunctionInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        self.events.lock().push(invocation);
        Ok(())
    }
}

struct FailAfterNInvoker {
    limit: usize,
    delivered: Mutex<Vec<FunctionInvocation>>,
    failures: AtomicUsize,
}

impl FailAfterNInvoker {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            delivered: Mutex::new(Vec::new()),
            failures: AtomicUsize::new(0),
        }
    }

    fn delivered(&self) -> Vec<FunctionInvocation> {
        self.delivered.lock().clone()
    }
}

impl FunctionEventInvoker for FailAfterNInvoker {
    fn invoke(&self, invocation: FunctionInvocation) -> Result<()> {
        let mut guard = self.delivered.lock();
        if guard.len() < self.limit {
            guard.push(invocation);
            Ok(())
        } else {
            self.failures.fetch_add(1, Ordering::Relaxed);
            Err(Error::Backend("injected downstream function outage".into()))
        }
    }
}

struct CountingInvoker {
    count: AtomicUsize,
}

impl CountingInvoker {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
        }
    }

    fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }
}

impl FunctionEventInvoker for CountingInvoker {
    fn invoke(&self, _invocation: FunctionInvocation) -> Result<()> {
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

struct AdjustableClock(AtomicU64);

impl AdjustableClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }

    fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }
}

impl Clock for AdjustableClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

fn create_bucket_req(name: &str) -> Create {
    Create {
        kind: ContainerKind::Bucket,
        name: name.to_owned(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    }
}

fn platform(node: &AgentNode) -> Result<PlatformTableClient> {
    Ok(PlatformTableClient::from_unified(Arc::new(
        test_pki().platform_table(node.rpc_addr())?,
    )))
}

fn open_test_auth(node: &AgentNode, rt: &tokio::runtime::Runtime) -> Result<Arc<auth::Authority>> {
    rt.block_on(auth::Authority::new(
        platform(node)?,
        auth::Config::new("https://test.gamja.internal")?,
    ))
}

fn put_function_notification(
    node: &AgentNode,
    bucket: &str,
    dataset: DatasetId,
    revision: u64,
    function_arn: &str,
    events: &[&str],
) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let authority = open_test_auth(node, &rt)?;
    let live_id = format!("{}:{revision}", dataset.0);
    let owner = authority
        .authz_store()
        .record_bucket_owner(bucket, "root", &live_id)?;
    put_function_rule(
        node,
        bucket,
        format!("{live_id}:{}", owner.generation),
        function_arn,
        events,
    )
}

fn put_function_rule(
    node: &AgentNode,
    bucket: &str,
    generation: String,
    function_arn: &str,
    events: &[&str],
) -> Result<()> {
    let cfg = BucketNotificationConfig {
        queue_configurations: Vec::new(),
        function_configurations: vec![FunctionNotificationRule {
            id: Some(format!("fn-{bucket}")),
            function_arn: function_arn.to_owned(),
            events: events.iter().map(|s| (*s).to_owned()).collect(),
            prefix: None,
            suffix: None,
            bucket_generation: Some(generation),
        }],
    };
    put_notification_json(node, bucket, serde_json::to_string(&cfg).unwrap())?;
    node.s3_event_dispatcher().unwrap().registry().refresh()
}

fn put_notification_json(node: &AgentNode, bucket: &str, json: String) -> Result<()> {
    let platform = platform(node)?;
    let table_id = platform.ensure_table(&s3_notifications_spec())?;
    let mut item = BTreeMap::new();
    item.insert("pk".into(), AttributeValue::S(bucket.to_owned()));
    item.insert("config_json".into(), AttributeValue::S(json));
    platform.tables().put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

fn count_s3_event_keys_all_shards(node: &AgentNode) -> Result<usize> {
    let mut total = 0usize;
    for shard in node.microstore_router().shards().iter() {
        let snap = shard.read_snapshot().snapshot()?;
        for entry in snap.scan_prefix_iter(S3_EVENT_KEY_PREFIX, volume::tree::MAX_SCAN) {
            let _ = entry?;
            total += 1;
        }
    }
    Ok(total)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    pred()
}

fn wait_checkpoints_idle(node: &AgentNode, timeout: Duration) {
    assert!(
        wait_until(timeout, || {
            node.microstore_router().shards().iter().all(|s| {
                s.owner
                    .runtime()
                    .pending_status()
                    .is_ok_and(|p| p.total == 0)
            })
        }),
        "approval checkpoints did not drain in time"
    );
}

#[test]
fn k4_multishard_outbox_delivers_function_and_autorag_and_prunes_to_zero_residual() -> Result<()> {
    let k4 = K4AgentNode::start("s3evt-k4")?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(invoker.clone()));

    let shard_buckets = k4.bucket_on_every_shard("sub")?;
    assert_eq!(shard_buckets.len(), 4);

    // Create one unsubscribed bucket to verify zero outbox keys are written for it.
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let unsub = catalog.create(create_bucket_req("unsub-zero-keys"))?;

    // Configure Function triggers on all 4 subscribed buckets (one per shard).
    for (shard_id, (bucket, dataset, rev)) in &shard_buckets {
        put_function_notification(
            node,
            bucket,
            *dataset,
            *rev,
            &format!("arn:gamja:function:us-east-1:root:function:shard-{shard_id}"),
            &["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
        )?;
    }

    // Configure an enabled Auto-RAG policy on shard 0's bucket.
    let (shard0_bucket, shard0_dataset, _) = &shard_buckets[&0];
    let target_table_name = "rag_chunks_s3evt";
    let autorag_client = test_pki()
        .console_peer_pool()
        .autorag_client(node.rpc_addr(), Duration::from_secs(15))?;
    let policy_req: CreateAutoRagPolicyReq = serde_json::from_value(serde_json::json!({
        "policy_id": "rag-s3evt-0",
        "source_bucket": shard0_bucket,
        "prefix_filter": "docs/",
        "target_table": target_table_name,
        "enabled": true,
    }))
    .unwrap();
    let policy = policy_req.into_policy(1)?;
    autorag_client.call(&AutoRagRpcReq::EnsureTableAndUpsertPolicy {
        table_id: TableId(5001),
        policy,
    })?;
    dispatcher.registry().refresh()?;

    // Write PUT + DELETE on every subscribed shard and PUT on the unsubscribed bucket.
    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    objects.put_object_bytes(
        DatasetId(unsub.dataset),
        "ignored/no-event.txt",
        b"unsubscribed payload",
        ObjectCondition::Any,
        &[],
    )?;
    for (shard_id, (_bucket, dataset, _rev)) in &shard_buckets {
        let key = format!("docs/item-{shard_id}.md");
        let payload = format!("# Shard {shard_id}\n\nDurable commit-time S3 event outbox test.");
        objects.put_object_bytes(
            *dataset,
            &key,
            payload.as_bytes(),
            ObjectCondition::Any,
            &[],
        )?;
        if *shard_id != 0 {
            objects.delete_object(*dataset, &key, ObjectCondition::Any)?;
        }
    }
    wait_checkpoints_idle(node, Duration::from_secs(10));

    // Wait for per-shard dispatchers to deliver all 7 expected function events (4 PUTs + 3 DELETEs)
    // and prune every shard's `\x82s3evt/` prefix to exact 0 residual keys.
    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            invoker.snapshot().len() == 7 && count_s3_event_keys_all_shards(node).unwrap_or(1) == 0
        }),
        "expected 7 function invocations and 0 residual keys, got {} events and {} keys",
        invoker.snapshot().len(),
        count_s3_event_keys_all_shards(node)?,
    );

    let delivered = invoker.snapshot();
    for (shard_id, (bucket, _dataset, _rev)) in &shard_buckets {
        let expected_fn = format!("arn:gamja:function:us-east-1:root:function:shard-{shard_id}");
        let shard_events: Vec<serde_json::Value> = delivered
            .iter()
            .filter(|e| e.function_arn == expected_fn)
            .map(|e| serde_json::from_str(&e.payload_json).unwrap())
            .collect();
        let expected_count = if *shard_id == 0 { 1 } else { 2 };
        assert_eq!(shard_events.len(), expected_count);
        assert_eq!(
            shard_events[0]["Records"][0]["eventName"],
            "ObjectCreated:Put"
        );
        assert_eq!(
            shard_events[0]["Records"][0]["s3"]["bucket"]["name"],
            *bucket
        );
        if *shard_id != 0 {
            assert_eq!(
                shard_events[1]["Records"][0]["eventName"],
                "ObjectRemoved:Delete"
            );
        }
    }
    // Unsubscribed bucket never emitted an event.
    assert!(
        delivered
            .iter()
            .all(|e| !e.source_bucket_arn().contains("unsub-zero-keys"))
    );

    // The durable cursor can advance only after Auto-RAG completes, without a queue drain.
    let AutoRagRpcResp::QueueStats(stats) = autorag_client.call(&AutoRagRpcReq::QueueStats)? else {
        panic!("expected QueueStats");
    };
    assert!(
        stats.queue_len == 0
            && stats.enqueued_total == 0
            && stats.processed_events_total >= 1
            && stats.failed_events_total == 0,
        "unexpected Auto-RAG stats: {stats:?}"
    );
    let _ = shard0_dataset;
    assert_eq!(count_s3_event_keys_all_shards(node)?, 0);

    k4.shutdown()
}

#[test]
fn dispatcher_crash_mid_batch_and_gateway_kill_redeliver_from_durable_cursor() -> Result<()> {
    let mut k4 = K4AgentNode::start("s3evt-crash")?;
    let (bucket, dataset, rev) = {
        let node = k4.node();
        let catalog = test_pki().catalog(node.rpc_addr())?;
        let created = catalog.create(create_bucket_req("crash-redeliver"))?;
        put_function_notification(
            node,
            &created.name,
            DatasetId(created.dataset),
            created.revision,
            "arn:gamja:function:us-east-1:root:function:crash-fn",
            &["s3:ObjectCreated:Put"],
        )?;

        // Inject downstream failure after the first 4 events.
        let failing = Arc::new(FailAfterNInvoker::new(4));
        let dispatcher = node.s3_event_dispatcher().unwrap();
        dispatcher.set_function_invoker(Some(failing.clone()));

        // Simulate a stateless gw-s3 client completing 10 PUTs and immediately dying (dropped).
        {
            let gw_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
            for i in 0..10 {
                gw_client.put_object_bytes(
                    DatasetId(created.dataset),
                    &format!("batch/obj-{i:02}.txt"),
                    format!("payload-{i}").as_bytes(),
                    ObjectCondition::Any,
                    &[],
                )?;
            }
        }
        wait_checkpoints_idle(node, Duration::from_secs(10));

        assert!(
            wait_until(Duration::from_secs(10), || {
                let _ = dispatcher.drain_all_shards_once();
                failing.delivered().len() == 4
                    && failing.failures.load(Ordering::Relaxed) >= 1
                    && count_s3_event_keys_all_shards(node).unwrap_or(0) == 6
            }),
            "expected 4 delivered and 6 remaining durable events before restart, got delivered={} keys={}",
            failing.delivered().len(),
            count_s3_event_keys_all_shards(node)?,
        );

        // Verify durable cursor persisted at seq == 4 on the bucket's owning shard.
        let shard = node
            .microstore_router()
            .shard_for_dataset_healthy(DatasetId(created.dataset))?;
        let cursor_raw = shard
            .read_snapshot()
            .snapshot()?
            .get(&encode_s3_event_cursor_key(S3_EVENT_SUBSCRIBER_FUNCTION))?
            .expect("durable function-trigger cursor must exist");
        assert_eq!(decode_s3_event_cursor_value(&cursor_raw)?, 4);

        (created.name, DatasetId(created.dataset), created.revision)
    };

    // Restart the entire K=4 agent from disk (simulating dispatcher crash mid-batch).
    k4.restart()?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let recovered = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(recovered.clone()));

    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            recovered.snapshot().len() == 6
                && count_s3_event_keys_all_shards(node).unwrap_or(1) == 0
        }),
        "expected remaining 6 events redelivered after restart, got {} events and {} keys",
        recovered.snapshot().len(),
        count_s3_event_keys_all_shards(node)?,
    );

    let keys: Vec<String> = recovered
        .snapshot()
        .iter()
        .map(|e| {
            let v: serde_json::Value = serde_json::from_str(&e.payload_json).unwrap();
            v["Records"][0]["s3"]["object"]["key"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(
        keys,
        (4..10)
            .map(|i| format!("batch%2Fobj-{i:02}.txt"))
            .collect::<Vec<_>>()
    );
    let _ = (bucket, dataset, rev);
    assert_eq!(count_s3_event_keys_all_shards(node)?, 0);

    k4.shutdown()
}

#[test]
fn outbox_24h_retention_expires_undelivered_events_and_exposes_openmetrics() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "s3evt-expire",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        true,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let metrics_addr = node.metrics_addr().expect("metrics server bound");
    let dispatcher = node.s3_event_dispatcher().unwrap();

    let clock = Arc::new(AdjustableClock::new(now_ms()));
    dispatcher.set_clock(clock.clone());
    // Permanently failing invoker holds the function-trigger cursor at 0.
    dispatcher.set_function_invoker(Some(Arc::new(FailAfterNInvoker::new(0))));

    let catalog = test_pki().catalog(node.rpc_addr())?;
    let created = catalog.create(create_bucket_req("expire-bucket"))?;
    put_function_notification(
        &node,
        &created.name,
        DatasetId(created.dataset),
        created.revision,
        "arn:gamja:function:us-east-1:root:function:down-fn",
        &["s3:ObjectCreated:Put"],
    )?;

    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for i in 0..5 {
        objects.put_object_bytes(
            DatasetId(created.dataset),
            &format!("expire/obj-{i}.txt"),
            b"will-expire",
            ObjectCondition::Any,
            &[],
        )?;
    }
    wait_checkpoints_idle(&node, Duration::from_secs(10));
    let _ = dispatcher.drain_all_shards_once()?;
    assert_eq!(count_s3_event_keys_all_shards(&node)?, 5);
    assert_eq!(dispatcher.metrics().snapshot().expired_function, 0);

    // Advance clock past the 24-hour retention window and drain.
    clock.advance(S3_EVENT_RETENTION_MS + 1_000);
    assert!(
        wait_until(Duration::from_secs(10), || {
            let _ = dispatcher.drain_all_shards_once();
            count_s3_event_keys_all_shards(&node).unwrap_or(1) == 0
        }),
        "expired events must be pruned to 0 residual keys"
    );

    let snap = dispatcher.metrics().snapshot();
    assert_eq!(snap.expired_function, 5);
    assert_eq!(snap.expired_auto_rag, 0);

    let (status, body) = http_get(metrics_addr, "/metrics")?;
    assert_eq!(status, 200);
    assert!(
        body.contains("s3_events_expired_total{subscriber=\"function-trigger\"} 5"),
        "missing function-trigger expiry metric in /metrics:\n{body}"
    );
    assert!(
        body.contains("s3_events_expired_total{subscriber=\"auto-rag\"} 0"),
        "missing auto-rag expiry metric in /metrics:\n{body}"
    );

    node.shutdown()
}

#[test]
fn burst_50k_puts_delivers_all_events_zero_dropped_and_zero_residual() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    let cfg = k4_agent_cfg(
        "s3evt-50k",
        "rack-a",
        &data_dir,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    // Pre-provision sparse images large enough to hold 50,000 objects + outbox burst.
    let limits = volume::Limits::default();
    let profile = volume::StoreRuntimeProfile::from_limits(&limits);
    let disks = cfg.storage.resolve_microstore_disks(&cfg.datasets.devices);
    drop(pool::MicroStoreRouter::open_with_image_capacity(
        cfg.storage.build_microstore_config(limits, profile),
        disks,
        1 << 30,
    )?);
    let node = AgentNode::start(cfg)?;
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let counter = Arc::new(CountingInvoker::new());
    dispatcher.set_function_invoker(Some(counter.clone()));

    let catalog = test_pki().catalog(node.rpc_addr())?;
    let created = catalog.create(create_bucket_req("burst-50k"))?;
    let dataset = DatasetId(created.dataset);
    put_function_notification(
        &node,
        &created.name,
        dataset,
        created.revision,
        "arn:gamja:function:us-east-1:root:function:burst-fn",
        &["s3:ObjectCreated:Put"],
    )?;

    const TOTAL_PUTS: usize = 50_000;
    let payload = b"b4-burst";
    let content_hash = ChunkId::from_bytes(payload);
    let shard = node
        .microstore_router()
        .shard_for_dataset_healthy(dataset)?;
    let owner = shard.store_id();
    for i in 0..TOTAL_PUTS {
        let key = format!("burst/k-{i:06}.bin");
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: OperationId((i as u128) + 1_000_000),
            logical_bytes: payload.len() as u64,
            content_hash,
        };
        shard.pool().metadata().commit_native_object(
            owner,
            dataset,
            &key,
            ObjectCondition::Any,
            &[],
            |_tx| Ok(receipt.clone()),
        )?;
    }

    assert!(
        wait_until(Duration::from_secs(60), || {
            let _ = dispatcher.drain_all_shards_once();
            counter.count() == TOTAL_PUTS && count_s3_event_keys_all_shards(&node).unwrap_or(1) == 0
        }),
        "expected {TOTAL_PUTS} delivered events with 0 residual keys, got delivered={} keys={}",
        counter.count(),
        count_s3_event_keys_all_shards(&node)?,
    );
    assert_eq!(counter.count(), TOTAL_PUTS);
    assert_eq!(count_s3_event_keys_all_shards(&node)?, 0);

    node.shutdown()
}

fn auth_session_rows(node: &AgentNode) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let table_name = contracts::table::platform_specs::auth_sessions_spec().name;
    let Some(table_id) = platform(node)?.resolve_readonly(&table_name)? else {
        return Ok(Vec::new());
    };
    let prefix = table::keys::table_prefix(table_id)?;
    let mut rows = Vec::new();
    for shard in node.microstore_router().shards().iter() {
        let snapshot = shard.read_snapshot().snapshot()?;
        let mut after = None;
        loop {
            let page = snapshot.scan_prefix(&prefix, after.as_deref(), volume::tree::MAX_SCAN)?;
            after = page.entries.last().map(|(key, _)| key.clone());
            let count = page.entries.len();
            rows.extend(page.entries.iter().cloned());
            if count < volume::tree::MAX_SCAN {
                break;
            }
        }
    }
    Ok(rows)
}

#[test]
fn signed_function_dispatch_requires_endpoint_authority_and_matching_owner() -> Result<()> {
    use gamja_agent::runtime::s3_events::{HttpFunctionEventInvoker, LazyReadonlyAuthority};
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpListener,
    };

    let k4 = K4AgentNode::start("s3evt-signed")?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let valid = catalog.create(create_bucket_req("signed-valid"))?;
    let stale = catalog.create(create_bucket_req("signed-stale"))?;
    let unverified = catalog.create(create_bucket_req("signed-unverified"))?;
    let function = "arn:gamja:function:us-east-1:tenant-a:function:accept";
    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for bucket in [&valid, &stale, &unverified] {
        put_function_rule(
            node,
            &bucket.name,
            format!("{}:{}:1", bucket.dataset, bucket.revision),
            function,
            &["s3:ObjectCreated:Put"],
        )?;
        contracts::shield::with_caller_principal("verified-uploader", || {
            objects.put_object_bytes(
                DatasetId(bucket.dataset),
                "data.txt",
                b"body",
                ObjectCondition::Any,
                &[],
            )
        })?;
    }
    wait_checkpoints_idle(node, Duration::from_secs(10));

    let http = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    http.set_nonblocking(true)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let authority = Arc::new(LazyReadonlyAuthority::new(platform(node)?));
    authority.attach_tokio_handle(rt.handle().clone());
    let invoker = Arc::new(HttpFunctionEventInvoker::new(
        &format!("http://{}", http.local_addr()?),
        authority,
        None,
    )?);
    invoker.attach_tokio_handle(rt.handle().clone());
    dispatcher.set_function_invoker(Some(invoker.clone()));
    dispatcher.drain_all_shards_once()?;
    assert_eq!(count_s3_event_keys_all_shards(node)?, 3);
    assert!(
        platform(node)?
            .resolve_readonly(&contracts::table::platform_specs::auth_sessions_spec().name)?
            .is_none()
    );
    assert_eq!(
        http.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    dispatcher.set_function_invoker(None);
    let authority = open_test_auth(node, &rt)?;
    authority.authz_store().record_bucket_owner(
        &valid.name,
        "tenant-a",
        &format!("{}:{}", valid.dataset, valid.revision),
    )?;
    authority
        .authz_store()
        .record_bucket_owner(&stale.name, "tenant-b", "999999:1")?;
    let sessions = auth_session_rows(node)?;
    assert!(!sessions.is_empty());
    dispatcher.drain_all_shards_once()?;
    assert_eq!(count_s3_event_keys_all_shards(node)?, 3);
    assert_eq!(auth_session_rows(node)?, sessions);

    dispatcher.set_function_invoker(Some(invoker));
    let mut accepted = None;
    assert!(
        wait_until(Duration::from_secs(10), || {
            accepted = http.accept().ok().map(|(stream, _)| stream);
            accepted.is_some()
        }),
        "the verified bucket never produced a signed HTTP request"
    );
    let mut stream = accepted.unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut reader = BufReader::new(&mut stream);
    let mut start_line = String::new();
    reader.read_line(&mut start_line)?;
    let mut tokens = start_line.split_whitespace();
    assert_eq!(tokens.next(), Some("POST"));
    let path = tokens.next().unwrap();
    let mut headers = http::HeaderMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_str(value.trim()).unwrap(),
        );
    }
    assert_eq!(headers["x-amz-invocation-type"], "Event");
    let mut body = vec![0; headers["content-length"].to_str().unwrap().parse().unwrap()];
    reader.read_exact(&mut body)?;
    let verified = auth::authz::verify_service_invocation_headers(
        &authority,
        "POST",
        path,
        "Event",
        &headers,
        &body,
        model::time::now_secs(),
    )?;
    assert_eq!(verified.claims.service_principal, "s3.amazonaws.com");
    assert_eq!(verified.claims.source_account, "tenant-a");
    assert_eq!(
        verified.claims.source_arn,
        contracts::authz::Arn::s3_bucket(&valid.name).to_gamja_arn()
    );
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        payload["Records"][0]["userIdentity"]["principalId"],
        "verified-uploader"
    );
    stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    assert!(wait_until(
        Duration::from_secs(10),
        || count_s3_event_keys_all_shards(node).ok() == Some(2)
    ));
    assert_eq!(
        http.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(auth_session_rows(node)?, sessions);
    dispatcher.set_function_invoker(None);
    k4.shutdown()
}

#[test]
fn pending_events_cannot_target_recreated_bucket() -> Result<()> {
    let k4 = K4AgentNode::start("s3evt-recreate")?;
    let node = k4.node();
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let first = catalog.create(create_bucket_req("recreated-events"))?;
    let first_dataset = DatasetId(first.dataset);
    let function = "arn:gamja:function:us-east-1:root:function:replacement";
    put_function_rule(
        node,
        &first.name,
        format!("{}:{}:1", first.dataset, first.revision),
        function,
        &["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
    )?;
    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    objects.put_object_bytes(
        first_dataset,
        "old",
        b"prior instance",
        ObjectCondition::Any,
        &[],
    )?;
    wait_checkpoints_idle(node, Duration::from_secs(10));
    objects.delete_object(first_dataset, "old", ObjectCondition::Any)?;
    wait_checkpoints_idle(node, Duration::from_secs(10));
    assert_eq!(count_s3_event_keys_all_shards(node)?, 2);
    catalog.delete(ContainerKind::Bucket, &first.name, first.revision)?;
    node.retire_pending_datasets(128)?;
    let replacement = catalog.create(create_bucket_req(&first.name))?;
    assert_ne!(replacement.dataset, first.dataset);
    put_function_notification(
        node,
        &replacement.name,
        DatasetId(replacement.dataset),
        replacement.revision,
        function,
        &["s3:ObjectCreated:*", "s3:ObjectRemoved:*"],
    )?;
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    node.s3_event_dispatcher()
        .unwrap()
        .set_function_invoker(Some(invoker.clone()));
    objects.put_object_bytes(
        DatasetId(replacement.dataset),
        "new",
        b"replacement",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_until(Duration::from_secs(10), || {
        invoker.snapshot().len() == 1 && count_s3_event_keys_all_shards(node).ok() == Some(0)
    }));
    let record: serde_json::Value =
        serde_json::from_str(&invoker.snapshot()[0].payload_json).unwrap();
    assert_eq!(record["Records"][0]["s3"]["object"]["key"], "new");
    k4.shutdown()
}

#[test]
fn live_expansion_installs_and_drains_outbox_on_added_shard() -> Result<()> {
    let k4 = K4AgentNode::start("s3evt-expand")?;
    let node = k4.node();
    let extra = tempfile::tempdir()?;
    let ids = node.add_microstore_disk(pool::DiskSpec {
        disk_id: "s3events-added".into(),
        control_path: extra.path().join("added.img"),
        devices: Vec::new(),
        media_class: placement::MediaClass::Nvme,
        shards_override: Some(1),
    })?;
    assert_eq!(ids.len(), 1);
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 5);
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let mut target = None;
    for i in 0..96 {
        let bucket = catalog.create(create_bucket_req(&format!("expansion-{i}")))?;
        if router
            .shard_for_dataset_healthy(DatasetId(bucket.dataset))?
            .shard_id
            == ids[0]
        {
            target = Some(bucket);
            break;
        }
    }
    let target = target.expect("one probe bucket must route to the added shard");
    let dataset = DatasetId(target.dataset);
    put_function_notification(
        node,
        &target.name,
        dataset,
        target.revision,
        "arn:gamja:function:us-east-1:root:function:expansion",
        &["s3:ObjectCreated:Put"],
    )?;
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    node.s3_event_dispatcher()
        .unwrap()
        .set_function_invoker(Some(invoker.clone()));
    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    objects.put_object_bytes(
        dataset,
        "after-expansion",
        b"body",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_until(Duration::from_secs(10), || {
        invoker.snapshot().len() == 1 && count_s3_event_keys_all_shards(node).ok() == Some(0)
    }));
    k4.shutdown()
}

#[test]
fn failed_registry_refresh_keeps_pending_events_and_blocks_untracked_publication() -> Result<()> {
    let mut k4 = K4AgentNode::start("s3evt-registry")?;
    let node = k4.node();
    let dispatcher = node.s3_event_dispatcher().unwrap();
    let catalog = test_pki().catalog(node.rpc_addr())?;
    let bucket = catalog.create(create_bucket_req("registry-retry"))?;
    let dataset = DatasetId(bucket.dataset);
    let function = "arn:gamja:function:us-east-1:root:function:registry";
    put_function_notification(
        node,
        &bucket.name,
        dataset,
        bucket.revision,
        function,
        &["s3:ObjectCreated:Put"],
    )?;
    let objects = test_pki().objects(node.rpc_addr(), 1, "user")?;
    objects.put_object_bytes(dataset, "pending", b"preserved", ObjectCondition::Any, &[])?;
    wait_checkpoints_idle(node, Duration::from_secs(10));
    assert_eq!(count_s3_event_keys_all_shards(node)?, 1);

    put_notification_json(node, &bucket.name, "corrupt".into())?;
    assert!(dispatcher.registry().refresh().is_err());
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    dispatcher.set_function_invoker(Some(invoker.clone()));
    dispatcher.drain_all_shards_once()?;
    assert!(invoker.snapshot().is_empty());
    assert_eq!(count_s3_event_keys_all_shards(node)?, 1);
    assert!(
        objects
            .put_object_bytes(dataset, "untracked", b"reject", ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(matches!(
        objects.head_object(dataset, "untracked"),
        Err(Error::NotFound)
    ));

    put_function_rule(
        node,
        &bucket.name,
        format!("{}:{}:1", dataset.0, bucket.revision),
        function,
        &["s3:ObjectCreated:Put"],
    )?;
    assert!(wait_until(Duration::from_secs(10), || {
        invoker.snapshot().len() == 1 && count_s3_event_keys_all_shards(node).ok() == Some(0)
    }));

    put_notification_json(node, &bucket.name, "corrupt on restart".into())?;
    drop(dispatcher);
    let err = k4
        .restart()
        .expect_err("invalid initial hydration must fail startup");
    assert!(
        err.to_string()
            .contains("invalid S3 notification configuration"),
        "{err}"
    );
    Ok(())
}

#[test]
fn autorag_pending_outbox_completes_durably_after_restart() -> Result<()> {
    let mut k4 = K4AgentNode::start("s3evt-autorag-replay")?;
    let bucket = k4
        .bucket_on_every_shard("autorag-replay")?
        .remove(&1)
        .unwrap();
    let (bucket_name, dataset, _) = bucket;
    let node = k4.node();
    let rpc = || -> Result<_> {
        test_pki()
            .console_peer_pool()
            .autorag_client(node.rpc_addr(), Duration::from_secs(15))
    };
    let client = rpc()?;
    let policy_id = "rag-s3evt-replay";
    let policy_req: CreateAutoRagPolicyReq = serde_json::from_value(serde_json::json!({
        "policy_id": policy_id,
        "source_bucket": bucket_name,
        "prefix_filter": "",
        "target_table": "rag_chunks_replay",
        "enabled": true,
    }))
    .unwrap();
    client.call(&AutoRagRpcReq::EnsureTableAndUpsertPolicy {
        table_id: TableId(5002),
        policy: policy_req.into_policy(1)?,
    })?;
    node.s3_event_dispatcher().unwrap().registry().refresh()?;
    {
        let shard = node
            .microstore_router()
            .shard_for_dataset_healthy(dataset)?;
        // Freeze dispatch before staging to model an object already durable on a follower.
        shard.runtime().set_follower_mode();
        shard.pool().offline_user_objects().put_object_bytes(
            dataset,
            "replay.md",
            b"# durable Auto-RAG content",
            ObjectCondition::Any,
            &[],
        )?;
        assert_eq!(count_s3_event_keys_all_shards(node)?, 1);
    }
    k4.restart()?;
    let node = k4.node();
    let client = test_pki()
        .console_peer_pool()
        .autorag_client(node.rpc_addr(), Duration::from_secs(15))?;
    assert!(wait_until(
        Duration::from_secs(10),
        || count_s3_event_keys_all_shards(node).ok() == Some(0)
    ));
    let AutoRagRpcResp::Status(Some(status)) = client.call(&AutoRagRpcReq::GetStatus {
        policy_id: policy_id.to_owned(),
    })?
    else {
        panic!("expected persisted Auto-RAG status");
    };
    assert_eq!(status.stats.indexed_objects, 1);
    assert!(status.dlq_entries.is_empty());
    k4.restart()?;
    let node = k4.node();
    let client = test_pki()
        .console_peer_pool()
        .autorag_client(node.rpc_addr(), Duration::from_secs(15))?;
    assert_eq!(
        client.call(&AutoRagRpcReq::GetStatus {
            policy_id: policy_id.to_owned()
        })?,
        AutoRagRpcResp::Status(Some(status))
    );
    assert_eq!(count_s3_event_keys_all_shards(node)?, 0);
    k4.shutdown()
}

struct S3PathProbe {
    inner: Arc<dyn ObjectService>,
    optimized: std::sync::atomic::AtomicBool,
    clones: AtomicUsize,
    compositions: AtomicUsize,
    streamed_publications: AtomicUsize,
}

impl ObjectService for S3PathProbe {
    contracts::delegate_object_service!(
        self => self.inner;
        shard, open_read, verified_frames, prepare_put, head_object, put_object,
        put_object_bytes, put_verified_buffered, get_range, delete_object, list_objects, rename_object,
    );
    contracts::delegate_object_service!(self => always_self; publication);

    fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.optimized.load(Ordering::Acquire).then_some(self)
    }
}

impl contracts::ObjectCloning for S3PathProbe {
    fn domain_id(&self) -> [u8; 16] {
        self.inner.cloning().unwrap().domain_id()
    }

    fn max_bytes(&self) -> u64 {
        self.inner.cloning().unwrap().max_bytes()
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &model::ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::ObjectInfo> {
        self.clones.fetch_add(1, Ordering::Relaxed);
        self.inner
            .cloning()
            .unwrap()
            .clone_object(domain, source, target, condition, metadata)
    }
}

impl contracts::ObjectPublication for S3PathProbe {
    contracts::delegate_object_publication!(
        self => self.inner, "object publication unavailable".into(); lookup_publication
    );

    fn put_composed_once(
        &self,
        request: &model::PublicationRequest,
        domain: [u8; 16],
        sources: &[model::ObjectInfo],
    ) -> Result<model::ObjectInfo> {
        self.compositions.fetch_add(1, Ordering::Relaxed);
        self.inner
            .publication()
            .unwrap()
            .put_composed_once(request, domain, sources)
    }

    fn put_object_once(
        &self,
        request: &model::PublicationRequest,
        reader: &mut dyn std::io::Read,
    ) -> Result<model::PutOutcome> {
        self.streamed_publications.fetch_add(1, Ordering::Relaxed);
        self.inner
            .publication()
            .unwrap()
            .put_object_once(request, reader)
    }
}

const TEST_S3_ACCESS: &str = "S3EVENTS";
const TEST_S3_SECRET: &str = "s3-outbox-integration-test";

struct TestS3Principal;

#[async_trait::async_trait]
impl s3::CredentialProvider for TestS3Principal {
    async fn lookup(&self, access_key: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(
            (access_key == TEST_S3_ACCESS).then(|| s3::SigningCredential {
                secret_key: TEST_S3_SECRET.into(),
                session_token: None,
                expires_at: None,
                principal: "verified-s3-caller".into(),
            }),
        )
    }

    async fn authorize(&self, access_key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(access_key == TEST_S3_ACCESS)
    }
}

async fn call_s3(
    client: &transport::http_client::HttpClient,
    address: SocketAddr,
    method: http::Method,
    target: &str,
    body: &[u8],
    headers: &[(&str, &str)],
    expected_status: u16,
) -> Result<transport::http_client::HttpResponse> {
    let host = address.to_string();
    let date = model::time::format_amz_date(model::time::now_secs());
    let digest = auth::sigv4::sha256_hex(body);
    let mut signed = vec![
        ("host", host.as_str()),
        ("x-amz-date", date.as_str()),
        ("x-amz-content-sha256", digest.as_str()),
    ];
    signed.extend_from_slice(headers);
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let authorization = auth::sigv4::sign_v4(
        auth::sigv4::SigV4Credentials {
            access_key: TEST_S3_ACCESS,
            secret_key: TEST_S3_SECRET,
            region: "us-east-1",
            service: "s3",
        },
        method.as_str(),
        path,
        query,
        &signed,
        &date,
        &digest,
    );
    let mut request =
        transport::http_client::HttpRequest::new(method, format!("http://{address}{target}"));
    request.body = bytes::Bytes::copy_from_slice(body);
    for (name, value) in signed {
        request.headers.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    request
        .headers
        .insert(http::header::AUTHORIZATION, authorization.parse().unwrap());
    let response = client.send(request).await.map_err(Error::backend)?;
    assert_eq!(
        response.status.as_u16(),
        expected_status,
        "{target}: {}",
        String::from_utf8_lossy(&response.body)
    );
    Ok(response)
}

#[test]
fn gateway_delivers_all_publication_kinds_on_optimized_and_fallback_paths() -> Result<()> {
    use base64::Engine;
    use http::Method;
    use md5::Digest;
    let k4 = K4AgentNode::start("s3evt-gateway-publications")?;
    let node = k4.node();
    let catalog = Arc::new(test_pki().catalog(node.rpc_addr())?);
    let bucket = catalog.create(create_bucket_req("event-publications"))?;
    let dataset = DatasetId(bucket.dataset);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let authority = open_test_auth(node, &rt)?;
    let live_id = format!("{}:{}", dataset.0, bucket.revision);
    let owner = authority
        .authz_store()
        .record_bucket_owner(&bucket.name, "root", &live_id)?;
    let generation = format!("{live_id}:{}", owner.generation);
    let rules = [
        ("s3:ObjectCreated:Put", "put"),
        ("s3:ObjectCreated:Copy", "copy"),
        ("s3:ObjectCreated:CompleteMultipartUpload", "complete"),
        ("s3:ObjectRemoved:Delete", "delete"),
    ]
    .into_iter()
    .map(|(event, function)| FunctionNotificationRule {
        id: Some(function.into()),
        function_arn: format!("arn:gamja:function:us-east-1:root:function:{function}"),
        events: vec![event.into()],
        prefix: None,
        suffix: None,
        bucket_generation: Some(generation.clone()),
    })
    .collect();
    put_notification_json(
        node,
        &bucket.name,
        serde_json::to_string(&BucketNotificationConfig {
            queue_configurations: Vec::new(),
            function_configurations: rules,
        })
        .unwrap(),
    )?;
    node.s3_event_dispatcher().unwrap().registry().refresh()?;
    let invoker = Arc::new(RecordingFunctionInvoker::default());
    node.s3_event_dispatcher()
        .unwrap()
        .set_function_invoker(Some(invoker.clone()));
    let paths = Arc::new(S3PathProbe {
        inner: Arc::new(test_pki().s3_objects(node.rpc_addr(), "user")?),
        optimized: std::sync::atomic::AtomicBool::new(true),
        clones: AtomicUsize::new(0),
        compositions: AtomicUsize::new(0),
        streamed_publications: AtomicUsize::new(0),
    });
    let parts = Arc::new(test_pki().s3_objects(node.rpc_addr(), "tenant:s3-parts")?);
    let mut config = s3::Config::new(
        s3::PersistentState {
            tables: platform(node)?,
            parts,
        },
        catalog,
    );
    config.security.credential_provider = Some(Arc::new(TestS3Principal));
    let gateway = s3::Gateway::new(paths.clone(), config)?;
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let serving = tokio::spawn(async move { gateway.serve(listener, None, async { let _ = stopped.await; }).await });
        let client = transport::http_client::HttpClient::new(Default::default())?;
        let root = format!("/{}", bucket.name);
        for (tag, optimized) in [("optimized", true), ("streamed", false)] {
            paths.optimized.store(optimized, Ordering::Release);
            let source_key = format!("{tag}/source");
            let copy_key = format!("{tag}/copy");
            let source_path = format!("{root}/{source_key}");
            let copy_path = format!("{root}/{copy_key}");
            let multipart = format!("{root}/{tag}/multipart");
            let source = if optimized { b"source bytes".to_vec() } else { vec![b'x'; 2 << 20] };
            call_s3(&client, addr, Method::PUT, &source_path, &source, &[], 200).await?;
            wait_checkpoints_idle(node, Duration::from_secs(10));
            call_s3(&client, addr, Method::PUT, &copy_path, b"", &[("x-amz-copy-source", &source_path)], 200).await?;
            let create = call_s3(&client, addr, Method::POST, &format!("{multipart}?uploads="), b"", &[], 200).await?;
            let xml = std::str::from_utf8(&create.body).unwrap();
            let (_, xml) = xml.split_once("<UploadId>").unwrap();
            let (upload_id, _) = xml.split_once("</UploadId>").unwrap();
            let part = call_s3(&client, addr, Method::PUT,
                &format!("{multipart}?partNumber=1&uploadId={upload_id}"), b"multipart body", &[], 200,
            ).await?;
            let etag = part.headers[http::header::ETAG].to_str().unwrap();
            let completion = format!("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>");
            let complete = call_s3(&client, addr, Method::POST, &format!("{multipart}?uploadId={upload_id}"), completion.as_bytes(), &[], 200).await?;
            assert!(String::from_utf8_lossy(&complete.body).contains("CompleteMultipartUploadResult"));
            call_s3(&client, addr, Method::DELETE, &source_path, b"", &[], 204).await?;
            let deletion = format!("<Delete><Quiet>true</Quiet><Object><Key>{copy_key}</Key></Object></Delete>");
            let digest = base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(deletion.as_bytes()));
            let deleted = call_s3(&client, addr, Method::POST, &format!("{root}?delete"), deletion.as_bytes(), &[("content-md5", &digest)], 200).await?;
            assert!(!String::from_utf8_lossy(&deleted.body).contains("<Error>"));
        }
        stop.send(()).unwrap();
        serving.await.unwrap()?;
        Ok::<_, Error>(())
    })?;
    assert_eq!(paths.clones.load(Ordering::Relaxed), 1);
    assert_eq!(paths.compositions.load(Ordering::Relaxed), 1);
    assert_eq!(paths.streamed_publications.load(Ordering::Relaxed), 1);
    assert!(wait_until(Duration::from_secs(10), || {
        invoker.snapshot().len() == 10 && count_s3_event_keys_all_shards(node).ok() == Some(0)
    }));
    let delivered: Vec<_> = invoker
        .snapshot()
        .into_iter()
        .map(|invocation| {
            let payload: serde_json::Value =
                serde_json::from_str(&invocation.payload_json).unwrap();
            let record = &payload["Records"][0];
            assert_eq!(record["eventVersion"], "2.1");
            assert_eq!(record["userIdentity"]["principalId"], "verified-s3-caller");
            (
                invocation
                    .function_arn
                    .rsplit(':')
                    .next()
                    .unwrap()
                    .to_owned(),
                record["eventName"].as_str().unwrap().to_owned(),
                record["s3"]["object"]["key"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let expected: Vec<_> = ["optimized", "streamed"]
        .into_iter()
        .flat_map(|tag| {
            [
                (
                    "put".into(),
                    "ObjectCreated:Put".into(),
                    format!("{tag}%2Fsource"),
                ),
                (
                    "copy".into(),
                    "ObjectCreated:Copy".into(),
                    format!("{tag}%2Fcopy"),
                ),
                (
                    "complete".into(),
                    "ObjectCreated:CompleteMultipartUpload".into(),
                    format!("{tag}%2Fmultipart"),
                ),
                (
                    "delete".into(),
                    "ObjectRemoved:Delete".into(),
                    format!("{tag}%2Fsource"),
                ),
                (
                    "delete".into(),
                    "ObjectRemoved:Delete".into(),
                    format!("{tag}%2Fcopy"),
                ),
            ]
        })
        .collect();
    assert_eq!(delivered, expected);
    k4.shutdown()
}
