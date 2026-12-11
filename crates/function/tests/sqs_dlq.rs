//! Deterministic regression tests for `SqsAsyncInvocationQueue`:
//! - Finding 1: in-place upgrade of pre-existing `_gamja.function.async` on `QueueNameExists`
//! - Finding 3: draining shared safety-net `_gamja.function.dlq` into isolated per-account DLQs
//! - Finding 4: non-destructive cursor-paginated `list_dead_letters` & filtered `redrive_dead_letters`
//!   beyond 1,000 noise messages without calling `receive_message` / `change_message_visibility`
//! - Finding 7: preserving `ApproximateFirstReceiveTimestamp` across retries and resetting on redrive
#![forbid(unsafe_code)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use contracts::sqs::{
    ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageByCursorReq,
    DeleteMessageByCursorResp, DeleteMessageReq, FUNCTION_ASYNC_QUEUE_NAME,
    FUNCTION_DLQ_QUEUE_NAME, GetQueueUrlReq, GetQueueUrlResp, PeekMessagesReq, PeekMessagesResp,
    PeekedSqsMessage, ReceiveMessageReq, ReceiveMessageResp, SYSTEM_QUEUE_NAMESPACE,
    SendMessageReq, SendMessageResp, SetQueueAttributesReq, SqsError, SqsErrorCode, SqsFuture,
    SqsMessage, SqsPort, StartMessageMoveTaskReq, StartMessageMoveTaskResp,
    function_account_dlq_queue_name, queue_gamja_arn,
};
use function::{
    dlq::DeadLetterQueue,
    ports::AsyncInvocationQueue,
    record::{AsyncInvocationEnvelope, DeadLetterFailure, FailureSource},
    store::SqsAsyncInvocationQueue,
};
use parking_lot::Mutex;

const REGION: &str = "us-east-1";

struct Msg {
    seq: u64,
    id: String,
    receipt_handle: String,
    body: String,
    receive_count: u32,
    first_receive_ms: Option<u64>,
    sent_ts_ms: u64,
    visible: bool,
}

#[derive(Default)]
struct QueueState {
    attributes: BTreeMap<String, String>,
    messages: Vec<Msg>,
}

#[derive(Default)]
struct MockSqs {
    seq: AtomicU64,
    clock_ms: AtomicU64,
    queues: Mutex<BTreeMap<String, QueueState>>,
    receive_calls_by_queue: Mutex<BTreeMap<String, usize>>,
    visibility_calls_by_queue: Mutex<BTreeMap<String, usize>>,
    fail_send_to_queue: Mutex<Option<String>>,
}

impl MockSqs {
    fn new(start_ms: u64) -> Arc<Self> {
        let s = Self::default();
        s.clock_ms.store(start_ms, Ordering::Relaxed);
        Arc::new(s)
    }

    fn advance_ms(&self, delta: u64) {
        self.clock_ms.fetch_add(delta, Ordering::Relaxed);
    }

    fn now(&self) -> u64 {
        self.clock_ms.load(Ordering::Relaxed)
    }

    fn seed_existing_queue(&self, name: &str, attributes: BTreeMap<String, String>) -> String {
        let url = format!("/{SYSTEM_QUEUE_NAMESPACE}/{name}");
        self.queues.lock().insert(
            url.clone(),
            QueueState {
                attributes,
                messages: Vec::new(),
            },
        );
        url
    }

    fn queue_attrs(&self, url: &str) -> BTreeMap<String, String> {
        self.queues
            .lock()
            .get(url)
            .map(|q| q.attributes.clone())
            .unwrap_or_default()
    }

    fn queue_len(&self, url: &str) -> usize {
        self.queues
            .lock()
            .get(url)
            .map(|q| q.messages.len())
            .unwrap_or(0)
    }
}

impl SqsPort for MockSqs {
    fn create_queue<'a>(&'a self, req: &'a CreateQueueReq) -> SqsFuture<'a, CreateQueueResp> {
        Box::pin(async move {
            let url = format!("/{}/{}", req.namespace, req.queue_name);
            let mut queues = self.queues.lock();
            if let Some(existing) = queues.get(&url) {
                if existing.attributes != req.attributes {
                    return Err(SqsError::new(
                        SqsErrorCode::QueueNameExists,
                        "Queue already exists with different attributes",
                    ));
                }
            } else {
                queues.insert(
                    url.clone(),
                    QueueState {
                        attributes: req.attributes.clone(),
                        messages: Vec::new(),
                    },
                );
            }
            Ok(CreateQueueResp {
                queue_url: url,
                queue_arn: queue_gamja_arn(REGION, &req.namespace, &req.queue_name),
            })
        })
    }

    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        Box::pin(async move {
            let url = format!("/{}/{}", req.namespace, req.queue_name);
            if self.queues.lock().contains_key(&url) {
                Ok(GetQueueUrlResp { queue_url: url })
            } else {
                Err(SqsError::non_existent_queue())
            }
        })
    }

    fn set_queue_attributes<'a>(&'a self, req: &'a SetQueueAttributesReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            let mut queues = self.queues.lock();
            let q = queues
                .get_mut(&req.queue_url)
                .ok_or_else(SqsError::non_existent_queue)?;
            for (k, v) in &req.attributes {
                q.attributes.insert(k.clone(), v.clone());
            }
            Ok(())
        })
    }

    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            if self
                .fail_send_to_queue
                .lock()
                .as_deref()
                .is_some_and(|u| u == req.queue_url)
            {
                return Err(SqsError::internal("injected send failure"));
            }
            let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
            let now = self.now();
            self.queues
                .lock()
                .entry(req.queue_url.clone())
                .or_default()
                .messages
                .push(Msg {
                    seq,
                    id: format!("m-{seq}"),
                    receipt_handle: format!("rh-{seq}"),
                    body: req.message_body.clone(),
                    receive_count: 0,
                    first_receive_ms: None,
                    sent_ts_ms: now,
                    visible: true,
                });
            Ok(SendMessageResp {
                message_id: format!("m-{seq}"),
                ..Default::default()
            })
        })
    }

    fn receive_message<'a>(
        &'a self,
        req: &'a ReceiveMessageReq,
    ) -> SqsFuture<'a, ReceiveMessageResp> {
        Box::pin(async move {
            *self
                .receive_calls_by_queue
                .lock()
                .entry(req.queue_url.clone())
                .or_default() += 1;
            let max = req.max_number_of_messages.unwrap_or(1) as usize;
            let now = self.now();
            let mut queues = self.queues.lock();
            let Some(q) = queues.get_mut(&req.queue_url) else {
                return Ok(ReceiveMessageResp {
                    messages: Vec::new(),
                });
            };
            let mut out = Vec::new();
            for msg in &mut q.messages {
                if out.len() >= max {
                    break;
                }
                if !msg.visible {
                    continue;
                }
                msg.visible = false;
                msg.receive_count += 1;
                let first = *msg.first_receive_ms.get_or_insert(now);
                let mut attrs = BTreeMap::new();
                if req
                    .attribute_names
                    .iter()
                    .any(|a| a == "ApproximateReceiveCount")
                {
                    attrs.insert(
                        "ApproximateReceiveCount".into(),
                        msg.receive_count.to_string(),
                    );
                }
                if req.attribute_names.iter().any(|a| a == "SentTimestamp") {
                    attrs.insert("SentTimestamp".into(), msg.sent_ts_ms.to_string());
                }
                if req
                    .attribute_names
                    .iter()
                    .any(|a| a == "ApproximateFirstReceiveTimestamp")
                {
                    attrs.insert("ApproximateFirstReceiveTimestamp".into(), first.to_string());
                }
                out.push(SqsMessage {
                    message_id: msg.id.clone(),
                    receipt_handle: msg.receipt_handle.clone(),
                    body: msg.body.clone(),
                    attributes: attrs,
                    ..Default::default()
                });
            }
            Ok(ReceiveMessageResp { messages: out })
        })
    }

    fn delete_message<'a>(&'a self, req: &'a DeleteMessageReq) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            if let Some(q) = self.queues.lock().get_mut(&req.queue_url) {
                q.messages
                    .retain(|m| m.receipt_handle != req.receipt_handle);
            }
            Ok(())
        })
    }

    fn change_message_visibility<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async move {
            *self
                .visibility_calls_by_queue
                .lock()
                .entry(req.queue_url.clone())
                .or_default() += 1;
            if let Some(q) = self.queues.lock().get_mut(&req.queue_url) {
                for m in &mut q.messages {
                    if m.receipt_handle == req.receipt_handle {
                        m.visible = req.visibility_timeout == 0;
                    }
                }
            }
            Ok(())
        })
    }

    fn peek_messages<'a>(&'a self, req: &'a PeekMessagesReq) -> SqsFuture<'a, PeekMessagesResp> {
        Box::pin(async move {
            let after_seq = match req.cursor.as_deref() {
                None => 0u64,
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?,
            };
            let max = req.max_number_of_messages.unwrap_or(10).clamp(1, 100) as usize;
            let queues = self.queues.lock();
            let mut out = Vec::new();
            let mut has_more = false;
            if let Some(q) = queues.get(&req.queue_url) {
                for m in q.messages.iter().filter(|m| m.seq > after_seq) {
                    if out.len() >= max {
                        has_more = true;
                        break;
                    }
                    let mut attrs = BTreeMap::new();
                    attrs.insert("SentTimestamp".into(), m.sent_ts_ms.to_string());
                    attrs.insert(
                        "ApproximateReceiveCount".into(),
                        m.receive_count.to_string(),
                    );
                    out.push(PeekedSqsMessage {
                        cursor: m.seq.to_string(),
                        message: SqsMessage {
                            message_id: m.id.clone(),
                            receipt_handle: String::new(),
                            body: m.body.clone(),
                            attributes: attrs,
                            ..Default::default()
                        },
                    });
                }
            }
            let next_cursor = has_more
                .then(|| out.last().map(|p| p.cursor.clone()))
                .flatten();
            Ok(PeekMessagesResp {
                messages: out,
                next_cursor,
            })
        })
    }

    fn delete_message_by_cursor<'a>(
        &'a self,
        req: &'a DeleteMessageByCursorReq,
    ) -> SqsFuture<'a, DeleteMessageByCursorResp> {
        Box::pin(async move {
            let seq = req
                .cursor
                .parse::<u64>()
                .map_err(|_| SqsError::invalid_param("Invalid peek cursor"))?;
            let mut queues = self.queues.lock();
            let Some(q) = queues.get_mut(&req.queue_url) else {
                return Ok(DeleteMessageByCursorResp { deleted: false });
            };
            let before = q.messages.len();
            q.messages
                .retain(|m| !(m.seq == seq && m.id == req.message_id));
            Ok(DeleteMessageByCursorResp {
                deleted: q.messages.len() < before,
            })
        })
    }

    fn start_message_move_task<'a>(
        &'a self,
        _req: &'a StartMessageMoveTaskReq,
    ) -> SqsFuture<'a, StartMessageMoveTaskResp> {
        Box::pin(async {
            Ok(StartMessageMoveTaskResp {
                task_handle: "task-1".into(),
            })
        })
    }

    fn delete_queue<'a>(&'a self, _: &'a contracts::sqs::DeleteQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_attributes<'a>(
        &'a self,
        _: &'a contracts::sqs::GetQueueAttributesReq,
    ) -> SqsFuture<'a, contracts::sqs::GetQueueAttributesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn purge_queue<'a>(&'a self, _: &'a contracts::sqs::PurgeQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn send_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::SendMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::SendMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn delete_message_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::DeleteMessageBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::DeleteMessageBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn change_message_visibility_batch<'a>(
        &'a self,
        _: &'a contracts::sqs::ChangeMessageVisibilityBatchReq,
    ) -> SqsFuture<'a, contracts::sqs::ChangeMessageVisibilityBatchResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn add_permission<'a>(&'a self, _: &'a contracts::sqs::AddPermissionReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn remove_permission<'a>(
        &'a self,
        _: &'a contracts::sqs::RemovePermissionReq,
    ) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn tag_queue<'a>(&'a self, _: &'a contracts::sqs::TagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn untag_queue<'a>(&'a self, _: &'a contracts::sqs::UntagQueueReq) -> SqsFuture<'a, ()> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_queue_tags<'a>(
        &'a self,
        _: &'a contracts::sqs::ListQueueTagsReq,
    ) -> SqsFuture<'a, contracts::sqs::ListQueueTagsResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_dead_letter_source_queues<'a>(
        &'a self,
        _: &'a contracts::sqs::ListDeadLetterSourceQueuesReq,
    ) -> SqsFuture<'a, contracts::sqs::ListDeadLetterSourceQueuesResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn cancel_message_move_task<'a>(
        &'a self,
        _: &'a contracts::sqs::CancelMessageMoveTaskReq,
    ) -> SqsFuture<'a, contracts::sqs::CancelMessageMoveTaskResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn list_message_move_tasks<'a>(
        &'a self,
        _: &'a contracts::sqs::ListMessageMoveTasksReq,
    ) -> SqsFuture<'a, contracts::sqs::ListMessageMoveTasksResp> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
    fn get_queue_authz_info<'a>(
        &'a self,
        _: &'a str,
    ) -> SqsFuture<'a, contracts::sqs::QueueAuthzInfo> {
        Box::pin(async { Err(SqsError::internal("unused")) })
    }
}

fn sample_env(ns: &str, fn_name: &str, req_id: &str) -> AsyncInvocationEnvelope {
    AsyncInvocationEnvelope {
        request_id: req_id.into(),
        namespace: ns.into(),
        function_name: fn_name.into(),
        qualifier: None,
        function_instance_id: Some("inst-1".into()),
        payload: r#"{"ok":true}"#.into(),
        enqueued_at_ms: 1_000_000,
        attempt: 0,
        first_attempt_ms: None,
        failure: None,
    }
}

#[tokio::test]
async fn ensure_upgrades_preexisting_async_queue_in_place_on_queue_name_exists() {
    let sqs = MockSqs::new(1_000_000);
    // Simulate a cluster upgraded from an earlier version where `_gamja.function.async`
    // already existed WITHOUT `RedrivePolicy`.
    let mut legacy_attrs = BTreeMap::new();
    legacy_attrs.insert("MaximumMessageSize".into(), "1048576".into());
    legacy_attrs.insert("MessageRetentionPeriod".into(), "86400".into());
    let async_url = sqs.seed_existing_queue(FUNCTION_ASYNC_QUEUE_NAME, legacy_attrs);

    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .expect("ensure must upgrade pre-existing queue instead of failing on QueueNameExists");
    assert_eq!(queue.queue_url(), async_url);

    let attrs = sqs.queue_attrs(&async_url);
    let redrive = attrs
        .get("RedrivePolicy")
        .expect("RedrivePolicy must be attached in-place");
    let parsed: serde_json::Value = serde_json::from_str(redrive).unwrap();
    assert_eq!(
        parsed["deadLetterTargetArn"],
        queue_gamja_arn(REGION, SYSTEM_QUEUE_NAMESPACE, FUNCTION_DLQ_QUEUE_NAME)
    );
    assert_eq!(parsed["maxReceiveCount"], 100);
}

#[tokio::test]
async fn safety_net_dlq_demuxes_into_isolated_account_dlqs_with_failure_metadata() {
    let sqs = MockSqs::new(2_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Seed raw crash-looped messages (failure = None) directly into `_gamja.function.dlq`
    // for two distinct accounts.
    for (ns, fn_name, req_id) in [
        ("acct-a", "fn-a", "req-poison-a"),
        ("acct-b", "fn-b", "req-poison-b"),
    ] {
        sqs.send_message(&SendMessageReq {
            queue_url: queue.system_dlq_url().to_owned(),
            message_body: serde_json::to_string(&sample_env(ns, fn_name, req_id)).unwrap(),
            ..Default::default()
        })
        .await
        .unwrap();
    }

    // Inject transient enqueue failure for acct-b: acct-a drains, acct-b remains in safety-net DLQ!
    let acct_b_dlq_url = format!(
        "/{}/{}",
        SYSTEM_QUEUE_NAMESPACE,
        function_account_dlq_queue_name("acct-b")
    );
    *sqs.fail_send_to_queue.lock() = Some(acct_b_dlq_url);
    assert!(queue.drain_safety_net_dlq(10).await.is_err());
    assert_eq!(
        sqs.queue_len(queue.system_dlq_url()),
        1,
        "failed account enqueue must restore visibility and keep message in safety-net DLQ"
    );

    // Clear fault: ListDeadLetters for acct-a drains remaining messages into their own accounts.
    *sqs.fail_send_to_queue.lock() = None;
    let a_list = queue
        .list_dead_letters("acct-a", None, None, 50)
        .await
        .unwrap();
    assert_eq!(a_list.dead_letters.len(), 1);
    assert_eq!(a_list.dead_letters[0].request_id, "req-poison-a");
    let a_failure = a_list.dead_letters[0]
        .failure
        .as_ref()
        .expect("synthesized failure metadata must be populated");
    assert_eq!(a_failure.last_error_type, "MaxReceiveCountExceeded");
    assert_eq!(a_failure.attempts, 100);

    let b_list = queue
        .list_dead_letters("acct-b", None, None, 50)
        .await
        .unwrap();
    assert_eq!(b_list.dead_letters.len(), 1);
    assert_eq!(b_list.dead_letters[0].request_id, "req-poison-b");
    assert_eq!(sqs.queue_len(queue.system_dlq_url()), 0);
}

#[tokio::test]
async fn filtered_list_and_redrive_beyond_1000_messages_never_truncate_or_mutate_visibility() {
    let sqs = MockSqs::new(3_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Seed 1,050 unrelated messages followed by 5 matching messages for `fn-target`.
    let make_dlq_env = |fn_name: &str, idx: usize| {
        let mut env = sample_env("acct-big", fn_name, &format!("req-{fn_name}-{idx}"));
        env.failure = Some(DeadLetterFailure {
            attempts: 3,
            last_error_type: "Error".into(),
            last_error_message: "boom".into(),
            first_attempt_ms: 3_000_000,
            last_attempt_ms: 3_001_000,
            source: FailureSource::Async,
        });
        env
    };
    for i in 0..1_050 {
        queue
            .enqueue_dead_letter("acct-big", make_dlq_env("fn-noise", i))
            .await
            .unwrap();
    }
    for i in 0..5 {
        queue
            .enqueue_dead_letter("acct-big", make_dlq_env("fn-target", i))
            .await
            .unwrap();
    }

    let (account_dlq_url, _) = queue.ensure_account_dlq("acct-big").await.unwrap();

    // Paginate ListDeadLetters(function = Some("fn-target")) until next_page is None.
    let mut found = Vec::new();
    let mut page_token = None;
    let mut pages = 0;
    loop {
        pages += 1;
        let resp = queue
            .list_dead_letters("acct-big", Some("fn-target"), page_token.as_deref(), 50)
            .await
            .unwrap();
        found.extend(resp.dead_letters);
        if resp.next_page.is_none() {
            break;
        }
        page_token = resp.next_page;
        assert!(pages <= 5, "pagination must terminate");
    }
    assert_eq!(
        pages, 2,
        "first page hits 1,000-msg scan cap with next_page cursor; second page finds all 5"
    );
    assert_eq!(found.len(), 5);

    // Zero receive_message or change_message_visibility calls on the account DLQ!
    assert_eq!(
        sqs.receive_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "ListDeadLetters must never call ReceiveMessage on account DLQ"
    );
    assert_eq!(
        sqs.visibility_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "ListDeadLetters must never call ChangeMessageVisibility on account DLQ"
    );

    // Filtered RedriveDeadLetters finds and redrives all 5 `fn-target` messages past 1,050 noise messages.
    let redrive = queue
        .redrive_dead_letters("acct-big", Some("fn-target"), Some(5))
        .await
        .unwrap();
    assert_eq!(redrive.redriven_count, Some(5));
    assert_eq!(sqs.queue_len(&account_dlq_url), 1_050);
    assert_eq!(sqs.queue_len(queue.queue_url()), 5);
    assert_eq!(
        sqs.receive_calls_by_queue
            .lock()
            .get(&account_dlq_url)
            .copied()
            .unwrap_or(0),
        0,
        "filtered RedriveDeadLetters must never call ReceiveMessage on account DLQ"
    );
}

#[tokio::test]
async fn poll_preserves_approximate_first_receive_timestamp_across_retries_and_resets_on_redrive() {
    let sqs = MockSqs::new(5_000_000);
    let queue = SqsAsyncInvocationQueue::ensure(sqs.clone(), REGION)
        .await
        .unwrap();

    // Enqueue with enqueued_at_ms = 5_000_000, then advance 30s before first poll.
    let mut env = sample_env("acct-ts", "fn-ts", "req-ts-1");
    env.enqueued_at_ms = 5_000_000;
    queue.enqueue(env).await.unwrap();

    sqs.advance_ms(30_000); // now = 5_030_000 (first receive)
    let first = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].envelope.attempt, 0);
    assert_eq!(first[0].envelope.first_attempt_ms, Some(5_030_000));

    // Nack and retry 15s later: ApproximateFirstReceiveTimestamp MUST remain 5_030_000.
    queue
        .nack_with_delay(&first[0].receipt_handle, 0)
        .await
        .unwrap();
    sqs.advance_ms(15_000); // now = 5_045_000 (second receive)
    let second = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].envelope.attempt, 1);
    assert_eq!(
        second[0].envelope.first_attempt_ms,
        Some(5_030_000),
        "retry poll must preserve first attempt timestamp from ApproximateFirstReceiveTimestamp"
    );
    queue.ack(&second[0].receipt_handle).await.unwrap();

    // Dead-letter and redrive 60s later: first_attempt_ms must reset to the new lifecycle's first receive.
    let mut dlq_env = second[0].envelope.clone();
    dlq_env.failure = Some(DeadLetterFailure {
        attempts: 2,
        last_error_type: "Error".into(),
        last_error_message: "boom".into(),
        first_attempt_ms: 5_030_000,
        last_attempt_ms: 5_045_000,
        source: FailureSource::Async,
    });
    queue.enqueue_dead_letter("acct-ts", dlq_env).await.unwrap();
    sqs.advance_ms(60_000); // now = 5_105_000
    queue
        .redrive_dead_letters("acct-ts", Some("fn-ts"), Some(1))
        .await
        .unwrap();
    sqs.advance_ms(5_000); // now = 5_110_000
    let redriven = queue.poll(1, 0, 30).await.unwrap();
    assert_eq!(redriven.len(), 1);
    assert_eq!(redriven[0].envelope.attempt, 0);
    assert_eq!(
        redriven[0].envelope.first_attempt_ms,
        Some(5_110_000),
        "redriven message must reset first_attempt_ms to the new lifecycle"
    );
}
