#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use contracts::{
    slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort},
    sqs::{ReceiveMessageReq, SendMessageReq},
    storage::KvDurabilityPort,
};
use model::{Error, Result as ModelResult, cdc::Sketch, time::Clock};
use parking_lot::Mutex;
use sqs::{
    catalog::QueueRecord,
    cell::{NUM_CELLS, QueueRuntime, store::CellDurableStore, wheel::TimingWheel},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use volume::{Limits, Store, device::Group};

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn advance_ms(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct TrackingSlab {
    blobs: Mutex<HashMap<[u8; 32], (usize, Bytes)>>,
    applied_tokens: Mutex<HashSet<[u8; 32]>>,
    next_id: AtomicU64,
    releases: AtomicUsize,
}

impl TrackingSlab {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn live_count(&self) -> usize {
        self.blobs.lock().len()
    }

    fn release_count(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }
}

impl SlabPort for TrackingSlab {
    fn put(&self, raw: &[u8]) -> ModelResult<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.blobs.lock();
        g.entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: SlabId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> ModelResult<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> ModelResult<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> ModelResult<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> ModelResult<ExtentPtr> {
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> ModelResult<Bytes> {
        self.blobs
            .lock()
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> ModelResult<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> ModelResult<()> {
        self.releases.fetch_add(1, Ordering::SeqCst);
        let mut g = self.blobs.lock();
        if let Some((rc, _)) = g.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                g.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> ModelResult<()> {
        let mut tokens = self.applied_tokens.lock();
        for &(token, ptr) in items {
            if tokens.insert(token) {
                self.release(&ptr)?;
            }
        }
        Ok(())
    }

    fn compact(&self) -> ModelResult<CompactReport> {
        Ok(CompactReport::default())
    }
}

struct FailingDeleteDurability {
    fail_writes: AtomicBool,
}

impl FailingDeleteDurability {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            fail_writes: AtomicBool::new(false),
        })
    }

    fn set_fail(&self, fail: bool) {
        self.fail_writes.store(fail, Ordering::SeqCst);
    }
}

impl KvDurabilityPort for FailingDeleteDurability {
    fn before_write(&self, _scope_id: u64) -> ModelResult<()> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(Error::Io(std::io::Error::other(
                "injected durable delete failure",
            )));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, _encoded_ops: &[u8]) -> ModelResult<bool> {
        Ok(false)
    }

    fn after_commit(&self, _scope_id: u64, _generation: u64) -> ModelResult<()> {
        Ok(())
    }
}

fn make_queue(name: &str, fifo: bool, retention_secs: u32, now_ms: u64) -> QueueRecord {
    QueueRecord {
        pk: format!("root/{name}"),
        namespace: "root".into(),
        queue_name: name.into(),
        queue_arn: format!("arn:aws:sqs:us-east-1:000000000000:{name}"),
        queue_url: format!("https://sqs.us-east-1.gamja.local/root/{name}"),
        fifo,
        content_based_dedup: fifo,
        dedup_scope: "queue".into(),
        fifo_throughput_limit: "perQueue".into(),
        delay_seconds: 0,
        max_message_size: 262_144,
        message_retention_period: retention_secs,
        receive_wait_time_seconds: 0,
        visibility_timeout: 30,
        policy: None,
        redrive_policy: None,
        dlq_target_arn: None,
        redrive_allow_policy: None,
        tags: BTreeMap::new(),
        created_ts: now_ms / 1000,
        last_modified_ts: now_ms / 1000,
        last_purge_ms: 0,
    }
}

fn open_test_store(dir: &tempfile::TempDir, name: &str) -> Arc<Store> {
    Arc::new(
        Store::new(
            Group::create_image(dir.path().join(name), 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap(),
    )
}

#[tokio::test]
async fn immediately_visible_standard_message_behind_full_delayed_working_set() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "delayed-head-of-line.img");
    let slab = TrackingSlab::new();
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("std-delayed-hol", false, 3600, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let cap = 2usize;
    let durable = CellDurableStore::new(Arc::clone(&store), slab);
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        cap,
    )
    .unwrap();

    // Fill every cell's resident cap with delayed messages (60s delay).
    let delayed_total = cap * NUM_CELLS;
    for i in 0..delayed_total {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("delayed-{i}"),
                delay_seconds: Some(60),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(rt.resident_message_count(), delayed_total);

    // Send immediately visible standard messages spilled behind the full delayed working set.
    let immediate_total = 4usize;
    for i in 0..immediate_total {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("immediate-{i}"),
                delay_seconds: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert!(rt.resident_message_count() <= cap * NUM_CELLS);

    // Immediately visible messages must be receivable right away without waiting for delays.
    let mut got_immediate = HashSet::new();
    for _ in 0..8 {
        let batch = rt
            .try_receive(
                &queue,
                &ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    max_number_of_messages: Some(10),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        for msg in batch {
            assert!(
                msg.body.starts_with("immediate-"),
                "delayed message received early: {}",
                msg.body
            );
            got_immediate.insert(msg.body);
            rt.delete_message(&queue, &msg.receipt_handle).unwrap();
        }
    }
    assert_eq!(got_immediate.len(), immediate_total);
    assert!(rt.resident_message_count() <= cap * NUM_CELLS);

    // Advance past the 60s delay and fire due wheel timers: all delayed messages (including
    // those evicted during refill) must become receivable.
    clock.advance_ms(61_000);
    let due = wheel.lock().advance(clock.now_ms());
    for entry in &due {
        rt.handle_timer_event(&queue, entry).unwrap();
    }

    let mut got_delayed = HashSet::new();
    for _ in 0..64 {
        let batch = rt
            .try_receive(
                &queue,
                &ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    max_number_of_messages: Some(10),
                    visibility_timeout: Some(30),
                    ..Default::default()
                },
            )
            .unwrap();
        if batch.is_empty() {
            break;
        }
        for msg in batch {
            got_delayed.insert(msg.body);
            rt.delete_message(&queue, &msg.receipt_handle).unwrap();
        }
    }
    assert_eq!(got_delayed.len(), delayed_total);
}

#[tokio::test]
async fn refill_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "refill-expiry-fail.img");
    let slab = TrackingSlab::new();
    let durability = FailingDeleteDurability::new();
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("refill-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        1,
    )
    .unwrap();

    // Send two slab-spilled (>4 KiB) FIFO messages in the same group (same cell, cap = 1):
    // seq 1 is resident, seq 2 is spilled in durable KV.
    let big_body = "x".repeat(5 * 1024);
    for idx in 1..=2 {
        rt.send_message(
            &queue,
            &SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: format!("m{idx}:{big_body}"),
                message_group_id: Some("g1".into()),
                message_deduplication_id: Some(format!("dedup-{idx}")),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(slab.live_count(), 2);

    // Pop msg 1 into Inflight so the cell has a free non-inflight slot while msg 2 is spilled.
    let first = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(300),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(first.len(), 1);

    // Expire msg 2 and inject durable delete failure during refill.
    clock.advance_ms(61_000);
    durability.set_fail(true);
    let err = rt.try_receive(
        &queue,
        &ReceiveMessageReq {
            queue_url: queue.queue_url.clone(),
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            ..Default::default()
        },
    );
    assert!(
        err.is_err(),
        "refill expiry must surface durable delete failure"
    );
    assert_eq!(
        slab.release_count(),
        0,
        "slab payload must NOT be released when durable delete fails"
    );
    assert_eq!(slab.live_count(), 2);

    // Clear failure and retry: refill must revisit the preserved spill cursor, delete KV, and release slab.
    durability.set_fail(false);
    let retry = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(retry.is_empty());
    assert_eq!(slab.release_count(), 1);
    assert_eq!(slab.live_count(), 1);
}

#[tokio::test]
async fn cold_open_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "cold-open-expiry-fail.img");
    let slab = TrackingSlab::new();
    let durability = FailingDeleteDurability::new();
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("cold-open-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable1 =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt1 = QueueRuntime::open_with_resident_cap(
        &queue,
        durable1,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        Arc::clone(&clock_dyn),
        4,
    )
    .unwrap();
    rt1.send_message(
        &queue,
        &SendMessageReq {
            queue_url: queue.queue_url.clone(),
            message_body: "y".repeat(5 * 1024),
            message_group_id: Some("g1".into()),
            message_deduplication_id: Some("dedup-1".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(slab.live_count(), 1);
    drop(rt1);

    // Expire message and inject durable delete failure during cold open.
    clock.advance_ms(61_000);
    durability.set_fail(true);
    let durable2 =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt2 = QueueRuntime::open_with_resident_cap(
        &queue,
        durable2,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        4,
    )
    .unwrap();
    assert_eq!(
        slab.release_count(),
        0,
        "cold open must NOT release slab payload on failed durable delete"
    );
    assert_eq!(slab.live_count(), 1);

    // Clear failure and trigger receive/refill: retry state must delete KV and release slab.
    durability.set_fail(false);
    let batch = rt2
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(batch.is_empty());
    assert_eq!(slab.release_count(), 1);
    assert_eq!(slab.live_count(), 0);
}

#[tokio::test]
async fn receive_expiry_failed_delete_preserves_slab_and_retry_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = open_test_store(&dir, "receive-expiry-fail.img");
    let slab = TrackingSlab::new();
    let durability = FailingDeleteDurability::new();
    let clock = ManualClock::new(1_000_000);
    let clock_dyn: Arc<dyn Clock> = clock.clone();
    let queue = make_queue("recv-fail.fifo", true, 60, clock.now_ms());
    let wheel = Arc::new(Mutex::new(TimingWheel::new(clock.now_ms())));
    let wake = Arc::new(tokio::sync::Notify::new());

    let durable =
        CellDurableStore::with_durability(Arc::clone(&store), slab.clone(), durability.clone());
    let rt = QueueRuntime::open_with_resident_cap(
        &queue,
        durable,
        Arc::clone(&wheel),
        Arc::clone(&wake),
        clock_dyn,
        4,
    )
    .unwrap();
    rt.send_message(
        &queue,
        &SendMessageReq {
            queue_url: queue.queue_url.clone(),
            message_body: "z".repeat(5 * 1024),
            message_group_id: Some("g1".into()),
            message_deduplication_id: Some("dedup-1".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(slab.live_count(), 1);

    // Expire the resident Ready message and inject durable delete failure at receive time.
    clock.advance_ms(61_000);
    durability.set_fail(true);
    let err = rt.try_receive(
        &queue,
        &ReceiveMessageReq {
            queue_url: queue.queue_url.clone(),
            max_number_of_messages: Some(1),
            visibility_timeout: Some(30),
            ..Default::default()
        },
    );
    assert!(
        err.is_err(),
        "receive expiry must surface durable delete failure"
    );
    assert_eq!(
        slab.release_count(),
        0,
        "receive expiry must NOT release slab payload on failed durable delete"
    );
    assert_eq!(slab.live_count(), 1);

    // Clear failure and retry receive: restored Ready entry must delete KV and release slab.
    durability.set_fail(false);
    let batch = rt
        .try_receive(
            &queue,
            &ReceiveMessageReq {
                queue_url: queue.queue_url.clone(),
                max_number_of_messages: Some(1),
                visibility_timeout: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(batch.is_empty());
    assert_eq!(slab.release_count(), 1);
    assert_eq!(slab.live_count(), 0);
}
