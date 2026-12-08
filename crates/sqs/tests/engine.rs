#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Storage-side integration tests for `crates/sqs`: Standard & FIFO lanes, 5m dedup,
//! `<4KiB` inline vs `>=4KiB` SlabPort spill + Store reopen recovery, Long Polling Notify wakeup,
//! DelaySeconds/VisibilityTimeout timing wheel, MD5 checksums, DLQ redrive & move tasks.

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{
        AddPermissionReq, CancelMessageMoveTaskReq, ChangeMessageVisibilityReq, CreateQueueReq,
        DeleteMessageReq, GetQueueAttributesReq, GetQueueUrlReq, ListDeadLetterSourceQueuesReq,
        ListMessageMoveTasksReq, ListQueueTagsReq, ListQueuesReq, PurgeQueueReq, ReceiveMessageReq,
        RemovePermissionReq, SendMessageBatchEntry, SendMessageBatchReq, SendMessageReq,
        SetQueueAttributesReq, SqsErrorCode, SqsMessageAttributeValue, SqsPort,
        StartMessageMoveTaskReq, TagQueueReq, UntagQueueReq,
    },
    table::{
        EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
        PlatformTableEnsurePort, TableId, TableName, TablePort,
    },
};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use sqs::{SqsConfig, SqsEngine, extended::PayloadS3Pointer};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

#[derive(Default)]
struct SlabState {
    blobs: HashMap<[u8; 32], (usize, Bytes)>,
    puts: usize,
    pins: usize,
    releases: usize,
}

struct TestSlab {
    next_id: AtomicU64,
    state: Mutex<SlabState>,
}

impl TestSlab {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(SlabState::default()),
        })
    }

    fn stats(&self) -> (usize, usize, usize, usize) {
        let g = self.state.lock();
        (g.puts, g.pins, g.releases, g.blobs.len())
    }
}

impl SlabPort for TestSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.state.lock();
        g.puts += 1;
        g.blobs
            .entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed)),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut g = self.state.lock();
        g.pins += 1;
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        let g = self.state.lock();
        g.blobs
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.state.lock();
        g.releases += 1;
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.blobs.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct LocalEnsure(Arc<TableEngine>);

impl PlatformTableEnsurePort for LocalEnsure {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let mut tables = Vec::with_capacity(req.tables.len());
        let mut next_id = 100u64;
        for spec in &req.tables {
            let name = TableName::parse(&spec.name)?;
            match self.0.get_table_schema_by_name(&name) {
                Ok(existing) => tables.push(EnsuredPlatformTable {
                    table_id: existing.id,
                    name: existing.name.to_string(),
                    service: spec.service,
                    created: false,
                }),
                Err(Error::NotFound) => {
                    let schema = spec.to_table_schema(TableId(next_id), 1)?;
                    next_id += 1;
                    let _ = self.0.create_table(&schema);
                    let existing = self.0.get_table_schema_by_name(&name)?;
                    tables.push(EnsuredPlatformTable {
                        table_id: existing.id,
                        name: existing.name.to_string(),
                        service: spec.service,
                        created: true,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(EnsurePlatformTablesReply { tables })
    }
}

fn open_harness(
    dir: &tempfile::TempDir,
    slab: Arc<TestSlab>,
    purge_cooldown_secs: u64,
) -> (Arc<Store>, Arc<SqsEngine>) {
    let img = dir.path().join("sqs-test.img");
    let store = if img.exists() {
        Arc::new(Store::new(Group::open(&[img]).unwrap(), Limits::default()).unwrap())
    } else {
        Arc::new(
            Store::new(
                Group::create_image(img, 64 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        )
    };
    let table = Arc::new(TableEngine::new(Arc::clone(&store), slab.clone()));
    let ensure: Arc<dyn PlatformTableEnsurePort> = Arc::new(LocalEnsure(Arc::clone(&table)));
    let table_port: Arc<dyn TablePort> = table;
    let engine = SqsEngine::open(
        Arc::clone(&store),
        slab,
        table_port,
        ensure,
        SqsConfig {
            purge_cooldown_secs,
            ..SqsConfig::default()
        },
    );
    (store, engine)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_queue_crud_md5_batch_permissions_tags_and_purge() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 60);

    let created = engine
        .create_queue(&CreateQueueReq {
            queue_name: "orders-q".into(),
            tags: BTreeMap::from([("env".into(), "dev".into())]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(created.queue_arn, "arn:aws:sqs:us-east-1:root:orders-q");

    let got_url = engine
        .get_queue_url(&GetQueueUrlReq {
            queue_name: "orders-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(got_url.queue_url, created.queue_url);

    let listed = engine
        .list_queues(&ListQueuesReq {
            queue_name_prefix: Some("orders".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(listed.queue_urls, vec![created.queue_url.clone()]);

    // Tagging + Permissions
    engine
        .tag_queue(&TagQueueReq {
            queue_url: created.queue_url.clone(),
            tags: BTreeMap::from([("team".into(), "core".into())]),
        })
        .await
        .unwrap();
    engine
        .untag_queue(&UntagQueueReq {
            queue_url: created.queue_url.clone(),
            tag_keys: vec!["env".into()],
        })
        .await
        .unwrap();
    let tags = engine
        .list_queue_tags(&ListQueueTagsReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap();
    assert_eq!(tags.tags, BTreeMap::from([("team".into(), "core".into())]));

    engine
        .add_permission(&AddPermissionReq {
            queue_url: created.queue_url.clone(),
            label: "allow-send".into(),
            aws_account_ids: vec!["111122223333".into()],
            actions: vec!["SendMessage".into()],
        })
        .await
        .unwrap();
    let authz = engine
        .get_queue_authz_info(&created.queue_url)
        .await
        .unwrap();
    assert!(authz.policy_json.as_deref().unwrap().contains("allow-send"));
    engine
        .remove_permission(&RemovePermissionReq {
            queue_url: created.queue_url.clone(),
            label: "allow-send".into(),
        })
        .await
        .unwrap();
    let authz2 = engine
        .get_queue_authz_info(&created.queue_url)
        .await
        .unwrap();
    assert!(authz2.policy_json.is_none());

    // Exact MD5 check (`"hello"` = 5d41402abc4b2a76b9719d911017c592) + message attributes MD5
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "k1".into(),
        SqsMessageAttributeValue {
            data_type: "String".into(),
            string_value: Some("v1".into()),
            ..Default::default()
        },
    );
    let sent = engine
        .send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "hello".into(),
            message_attributes: attrs,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sent.md5_of_message_body, "5d41402abc4b2a76b9719d911017c592");
    assert!(sent.md5_of_message_attributes.is_some());

    // Batch send & receive & purge cooldown
    let batch = engine
        .send_message_batch(&SendMessageBatchReq {
            queue_url: created.queue_url.clone(),
            entries: vec![
                SendMessageBatchEntry {
                    id: "m1".into(),
                    message_body: "one".into(),
                    ..Default::default()
                },
                SendMessageBatchEntry {
                    id: "m2".into(),
                    message_body: "two".into(),
                    ..Default::default()
                },
            ],
        })
        .await
        .unwrap();
    assert_eq!(batch.successful.len(), 2);

    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: created.queue_url.clone(),
            max_number_of_messages: Some(10),
            attribute_names: vec!["All".into()],
            message_attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 3);
    assert_eq!(
        rec.messages[0].md5_of_message_attributes,
        sent.md5_of_message_attributes
    );

    engine
        .purge_queue(&PurgeQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap();
    let err = engine
        .purge_queue(&PurgeQueueReq {
            queue_url: created.queue_url.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, SqsErrorCode::PurgeQueueInProgress);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slab_spill_over_4kib_extended_pointer_and_store_reopen_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let url = {
        let (_store, engine) = open_harness(&dir, slab.clone(), 0);
        let q = engine
            .create_queue(&CreateQueueReq {
                queue_name: "spill-q".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let big_body = "X".repeat(16 * 1024);
        engine
            .send_message(&SendMessageReq {
                queue_url: q.queue_url.clone(),
                message_body: big_body.clone(),
                ..Default::default()
            })
            .await
            .unwrap();
        let (puts, _, _, live) = slab.stats();
        assert_eq!(puts, 1);
        assert_eq!(live, 1);

        let ptr_json = PayloadS3Pointer::new("s3-ext-bucket", "large/payload.json")
            .to_message_body()
            .unwrap();
        engine
            .send_message(&SendMessageReq {
                queue_url: q.queue_url.clone(),
                message_body: ptr_json.clone(),
                ..Default::default()
            })
            .await
            .unwrap();

        engine.shutdown().await;
        q.queue_url
    };

    // Reopen Store + SqsEngine on the same backing image & shared slab backend
    let (_store2, engine2) = open_harness(&dir, slab.clone(), 0);
    let rec = engine2
        .receive_message(&ReceiveMessageReq {
            queue_url: url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 2);
    assert!(rec.messages.iter().any(|m| m.body.len() == 16 * 1024));
    assert!(
        rec.messages
            .iter()
            .any(|m| m.body.contains("PayloadS3Pointer") && m.body.contains("s3-ext-bucket"))
    );
    for m in rec.messages {
        engine2
            .delete_message(&DeleteMessageReq {
                queue_url: url.clone(),
                receipt_handle: m.receipt_handle,
            })
            .await
            .unwrap();
    }
    let (_, _, releases, live_after) = slab.stats();
    assert_eq!(releases, 1);
    assert_eq!(live_after, 0);
    engine2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_per_group_parallel_ordered_lanes_and_5m_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 0);

    let q = engine
        .create_queue(&CreateQueueReq {
            queue_name: "orders.fifo".into(),
            attributes: BTreeMap::from([
                ("FifoQueue".into(), "true".into()),
                ("ContentBasedDeduplication".into(), "true".into()),
            ]),
            ..Default::default()
        })
        .await
        .unwrap();

    let s1 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-first".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    // ContentBasedDeduplication returns exact original MessageId + SequenceNumber
    let dup = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-first".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(s1.message_id, dup.message_id);
    assert_eq!(s1.sequence_number, dup.sequence_number);

    let s2 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g1-second".into(),
            message_group_id: Some("g1".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s3 = engine
        .send_message(&SendMessageReq {
            queue_url: q.queue_url.clone(),
            message_body: "g2-first".into(),
            message_group_id: Some("g2".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(s2.sequence_number > s1.sequence_number);
    assert!(s3.sequence_number > s2.sequence_number);
    assert_eq!(s1.sequence_number.as_ref().unwrap().len(), 20);

    // Pop 1 message from g1; g1-second is head-of-line blocked while g2-first runs in parallel!
    let r1 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r1.messages[0].body, "g1-first");

    let r2 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r2.messages.len(), 1);
    assert_eq!(r2.messages[0].body, "g2-first");

    // Delete g1-first -> unblocks g1-second
    engine
        .delete_message(&DeleteMessageReq {
            queue_url: q.queue_url.clone(),
            receipt_handle: r1.messages[0].receipt_handle.clone(),
        })
        .await
        .unwrap();
    let r3 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(r3.messages.len(), 1);
    assert_eq!(r3.messages[0].body, "g1-second");
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reactive_long_polling_notify_and_visibility_wheel_wakeup() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 0);

    let q = engine
        .create_queue(&CreateQueueReq {
            queue_name: "lp-q".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let engine_bg = Arc::clone(&engine);
    let q_url = q.queue_url.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        engine_bg
            .send_message(&SendMessageReq {
                queue_url: q_url,
                message_body: "instant-wake".into(),
                ..Default::default()
            })
            .await
            .unwrap();
    });

    let start = Instant::now();
    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            wait_time_seconds: Some(5),
            visibility_timeout: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 1);
    assert_eq!(rec.messages[0].body, "instant-wake");
    assert!(start.elapsed() < Duration::from_secs(2));

    // Explicit visibility extension -> reset to 0 wakes immediately
    engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            queue_url: q.queue_url.clone(),
            receipt_handle: rec.messages[0].receipt_handle.clone(),
            visibility_timeout: 0,
        })
        .await
        .unwrap();
    let rec2 = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: q.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec2.messages.len(), 1);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dlq_redrive_and_start_message_move_task_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 0);

    let dlq = engine
        .create_queue(&CreateQueueReq {
            queue_name: "work-dlq".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let src = engine
        .create_queue(&CreateQueueReq {
            queue_name: "work-src".into(),
            attributes: BTreeMap::from([(
                "RedrivePolicy".into(),
                serde_json::json!({
                    "deadLetterTargetArn": dlq.queue_arn,
                    "maxReceiveCount": 1
                })
                .to_string(),
            )]),
            ..Default::default()
        })
        .await
        .unwrap();

    let sources = engine
        .list_dead_letter_source_queues(&ListDeadLetterSourceQueuesReq {
            queue_url: dlq.queue_url.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(sources.queue_urls, vec![src.queue_url.clone()]);

    engine
        .send_message(&SendMessageReq {
            queue_url: src.queue_url.clone(),
            message_body: "poison-payload".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Receive once with VisibilityTimeout=1; when visibility expires, maxReceiveCount=1 moves it to DLQ!
    let rec = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            visibility_timeout: Some(1),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(rec.messages.len(), 1);

    let dlq_msg = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: dlq.queue_url.clone(),
            wait_time_seconds: Some(3),
            visibility_timeout: Some(0),
            attribute_names: vec!["All".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(dlq_msg.messages.len(), 1);
    assert_eq!(dlq_msg.messages[0].body, "poison-payload");
    assert_eq!(
        dlq_msg.messages[0]
            .attributes
            .get("DeadLetterSourceArn")
            .map(String::as_str),
        Some(src.queue_arn.as_str())
    );

    // StartMessageMoveTask back into src
    let mv = engine
        .start_message_move_task(&StartMessageMoveTaskReq {
            source_arn: dlq.queue_arn.clone(),
            destination_arn: Some(src.queue_arn.clone()),
            max_number_of_messages_per_second: None,
        })
        .await
        .unwrap();
    for _ in 0..30 {
        let tasks = engine
            .list_message_move_tasks(&ListMessageMoveTasksReq {
                source_arn: dlq.queue_arn.clone(),
                max_results: None,
            })
            .await
            .unwrap();
        if tasks
            .results
            .first()
            .is_some_and(|t| t.status == "COMPLETED")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let moved = engine
        .receive_message(&ReceiveMessageReq {
            queue_url: src.queue_url.clone(),
            wait_time_seconds: Some(2),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(moved.messages.len(), 1);
    assert_eq!(moved.messages[0].body, "poison-payload");

    let cancel_after = engine
        .cancel_message_move_task(&CancelMessageMoveTaskReq {
            task_handle: mv.task_handle,
        })
        .await
        .unwrap();
    assert_eq!(cancel_after.approximate_number_of_messages_moved, 1);

    let attrs = engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: dlq.queue_url.clone(),
            attribute_names: vec!["ApproximateNumberOfMessages".into()],
        })
        .await
        .unwrap();
    assert_eq!(
        attrs
            .attributes
            .get("ApproximateNumberOfMessages")
            .map(String::as_str),
        Some("0")
    );
    engine
        .set_queue_attributes(&SetQueueAttributesReq {
            queue_url: src.queue_url.clone(),
            attributes: BTreeMap::from([("VisibilityTimeout".into(), "45".into())]),
        })
        .await
        .unwrap();
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_queues_composite_key_prefix_pagination_and_tenant_isolation() {
    let dir = tempfile::tempdir().unwrap();
    let slab = TestSlab::new();
    let (_store, engine) = open_harness(&dir, slab, 60);

    for (ns, name) in [
        ("tenant-a", "alpha-1"),
        ("tenant-a", "alpha-2"),
        ("tenant-a", "alpha-3"),
        ("tenant-a", "beta-1"),
        ("tenant-b", "alpha-9"),
    ] {
        engine
            .create_queue(&CreateQueueReq {
                namespace: ns.into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    // Tenant-a prefix query with pagination (`max_results = 2`).
    let p1 = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-a".into(),
            queue_name_prefix: Some("alpha-".into()),
            max_results: Some(2),
            next_token: None,
        })
        .await
        .unwrap();
    assert_eq!(p1.queue_urls.len(), 2);
    assert!(p1.queue_urls[0].ends_with("/tenant-a/alpha-1"));
    assert!(p1.queue_urls[1].ends_with("/tenant-a/alpha-2"));
    assert!(p1.next_token.is_some());

    let p2 = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-a".into(),
            queue_name_prefix: Some("alpha-".into()),
            max_results: Some(2),
            next_token: p1.next_token,
        })
        .await
        .unwrap();
    assert_eq!(p2.queue_urls.len(), 1);
    assert!(p2.queue_urls[0].ends_with("/tenant-a/alpha-3"));
    assert!(p2.next_token.is_none());

    // Tenant-b sees only its own queues.
    let tb = engine
        .list_queues(&ListQueuesReq {
            namespace: "tenant-b".into(),
            queue_name_prefix: None,
            max_results: None,
            next_token: None,
        })
        .await
        .unwrap();
    assert_eq!(tb.queue_urls.len(), 1);
    assert!(tb.queue_urls[0].ends_with("/tenant-b/alpha-9"));

    engine.shutdown().await;
}
