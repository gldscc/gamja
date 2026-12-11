#![forbid(unsafe_code)]

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use contracts::sqs::{
    ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, DlqSourceReceiveMetadata,
    FUNCTION_ASYNC_QUEUE_NAME, FUNCTION_DLQ_QUEUE_NAME, GetQueueUrlReq,
    MAX_VISIBILITY_TIMEOUT_SECS, MoveMessageByCursorReq, PeekMessagesReq, ReceiveMessageReq,
    SYSTEM_QUEUE_NAMESPACE, SendMessageReq, SetQueueAttributesReq, SqsError, SqsErrorCode, SqsPort,
    StartMessageMoveTaskReq, function_account_dlq_queue_name, queue_gamja_arn,
};
use model::{cache::ClockCache, time::now_ms};
use parking_lot::Mutex;

use super::service_error;
use crate::{
    FunctionError, FunctionResult,
    dlq::{
        DeadLetterQueue, DeadLetterSummary, ListDeadLettersResponse, MAX_DLQ_PAGE_SIZE,
        RedriveDeadLettersResponse,
    },
    ports::{AsyncInvocationDelivery, AsyncInvocationQueue},
    record::{AsyncInvocationEnvelope, DeadLetterFailure, FailureSource},
};

/// Internal SQS namespace isolating `_gamja.function.*` queues from tenant queues.
pub const FUNCTION_INTERNAL_SQS_NAMESPACE: &str = SYSTEM_QUEUE_NAMESPACE;
/// 1 MiB queue message limit so a 256 KiB JSON payload + envelope overhead fits comfortably.
const ASYNC_QUEUE_MAX_MESSAGE_SIZE: &str = "1048576";
/// 24 hours retention, comfortably exceeding `MaximumEventAgeInSeconds` (6 hours).
const ASYNC_QUEUE_RETENTION_SECS: &str = "86400";
/// 14 days retention (SQS maximum) for dead-lettered function events.
const DLQ_RETENTION_SECS: &str = "1209600";
/// High SQS safety-net maxReceiveCount on `_gamja.function.async` so normal retries
/// (0..=2) route with full `failure` metadata while crash-looping poison messages still redrive.
const ASYNC_QUEUE_REDRIVE_MAX_RECEIVE_COUNT: u32 = 100;
/// Bounded cache size for lazily created per-account DLQ `(queue_url, queue_arn)` entries.
const ACCOUNT_DLQ_CACHE_CAPACITY: usize = 4_096;
/// Bounded requested-entry budget per list/drain pass (including empty peek pages).
const MAX_DLQ_SCAN_MESSAGES: usize = 1_000;
/// Bounded requested-entry budget per filtered/capped redrive pass.
const MAX_DLQ_REDRIVE_SCAN_MESSAGES: usize = 10_000;
/// Upper bound per `peek_messages` RPC batch.
const PEEK_BATCH_SIZE: u32 = 100;

/// [`AsyncInvocationQueue`] and [`DeadLetterQueue`] backed by Gamja's internal SQS engine
/// (`_gamja.function.async`, safety-net `_gamja.function.dlq`, and per-account
/// `_gamja.function.dlq.<account>`).
#[derive(Clone)]
pub struct SqsAsyncInvocationQueue {
    sqs: Arc<dyn SqsPort>,
    region: String,
    queue_url: String,
    async_queue_arn: String,
    system_dlq_url: String,
    account_dlqs: Arc<Mutex<ClockCache<String, (String, String)>>>,
}

async fn ensure_queue_with_attributes(
    sqs: &dyn SqsPort,
    queue_name: &str,
    attributes: BTreeMap<String, String>,
) -> FunctionResult<String> {
    match sqs
        .create_queue(&CreateQueueReq {
            namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
            queue_name: queue_name.into(),
            attributes: attributes.clone(),
            tags: BTreeMap::new(),
        })
        .await
    {
        Ok(resp) => Ok(resp.queue_url),
        Err(SqsError {
            code: SqsErrorCode::QueueNameExists,
            ..
        }) => {
            let url = sqs
                .get_queue_url(&GetQueueUrlReq {
                    namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
                    queue_name: queue_name.into(),
                    queue_owner_aws_account_id: None,
                })
                .await
                .map_err(service_error)?
                .queue_url;
            sqs.set_queue_attributes(&SetQueueAttributesReq {
                queue_url: url.clone(),
                attributes,
            })
            .await
            .map_err(service_error)?;
            Ok(url)
        }
        Err(err) => Err(service_error(err)),
    }
}

impl SqsAsyncInvocationQueue {
    /// Ensure `_gamja.function.dlq` and `_gamja.function.async` (with `RedrivePolicy` to
    /// `_gamja.function.dlq`) exist with the required attributes via [`SqsPort`].
    /// Upgrades pre-existing queues in place via `GetQueueUrl` + `SetQueueAttributes`.
    pub async fn ensure(sqs: Arc<dyn SqsPort>, region: impl Into<String>) -> FunctionResult<Self> {
        let region = region.into();
        let mut dlq_attrs = BTreeMap::new();
        dlq_attrs.insert(
            "MaximumMessageSize".into(),
            ASYNC_QUEUE_MAX_MESSAGE_SIZE.into(),
        );
        dlq_attrs.insert("MessageRetentionPeriod".into(), DLQ_RETENTION_SECS.into());
        let system_dlq_url =
            ensure_queue_with_attributes(sqs.as_ref(), FUNCTION_DLQ_QUEUE_NAME, dlq_attrs).await?;

        let system_dlq_arn = queue_gamja_arn(
            &region,
            FUNCTION_INTERNAL_SQS_NAMESPACE,
            FUNCTION_DLQ_QUEUE_NAME,
        );
        let redrive_policy = serde_json::json!({
            "deadLetterTargetArn": system_dlq_arn,
            "maxReceiveCount": ASYNC_QUEUE_REDRIVE_MAX_RECEIVE_COUNT,
        })
        .to_string();

        let mut attributes = BTreeMap::new();
        attributes.insert(
            "MaximumMessageSize".into(),
            ASYNC_QUEUE_MAX_MESSAGE_SIZE.into(),
        );
        attributes.insert(
            "MessageRetentionPeriod".into(),
            ASYNC_QUEUE_RETENTION_SECS.into(),
        );
        attributes.insert("RedrivePolicy".into(), redrive_policy);
        let queue_url =
            ensure_queue_with_attributes(sqs.as_ref(), FUNCTION_ASYNC_QUEUE_NAME, attributes)
                .await?;
        let async_queue_arn = queue_gamja_arn(
            &region,
            FUNCTION_INTERNAL_SQS_NAMESPACE,
            FUNCTION_ASYNC_QUEUE_NAME,
        );
        Ok(Self {
            sqs,
            region,
            queue_url,
            async_queue_arn,
            system_dlq_url,
            account_dlqs: Arc::new(Mutex::new(ClockCache::new(ACCOUNT_DLQ_CACHE_CAPACITY))),
        })
    }

    pub fn queue_url(&self) -> &str {
        &self.queue_url
    }

    pub fn system_dlq_url(&self) -> &str {
        &self.system_dlq_url
    }

    /// Lazily create (or return cached) per-account default DLQ `_gamja.function.dlq.<namespace>`.
    pub async fn ensure_account_dlq(&self, namespace: &str) -> FunctionResult<(String, String)> {
        if let Some(cached) = self.account_dlqs.lock().get(namespace).cloned() {
            return Ok(cached);
        }
        let queue_name = function_account_dlq_queue_name(namespace);
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "MaximumMessageSize".into(),
            ASYNC_QUEUE_MAX_MESSAGE_SIZE.into(),
        );
        attributes.insert("MessageRetentionPeriod".into(), DLQ_RETENTION_SECS.into());
        let queue_url =
            ensure_queue_with_attributes(self.sqs.as_ref(), &queue_name, attributes).await?;
        let arn = queue_gamja_arn(&self.region, FUNCTION_INTERNAL_SQS_NAMESPACE, &queue_name);
        let entry = (queue_url, arn);
        self.account_dlqs
            .lock()
            .insert(namespace.to_owned(), entry.clone());
        Ok(entry)
    }

    async fn restore_visibility(&self, queue_url: &str, handles: &[String]) {
        for receipt_handle in handles {
            let _ = self
                .sqs
                .change_message_visibility(&ChangeMessageVisibilityReq {
                    queue_url: queue_url.to_owned(),
                    receipt_handle: receipt_handle.clone(),
                    visibility_timeout: 0,
                })
                .await;
        }
    }

    async fn drain_safety_net_dlq_impl(&self, max_messages: usize) -> FunctionResult<u64> {
        let cap = max_messages.max(1);
        let mut drained = 0u64;
        let mut scanned = 0usize;
        while scanned < cap {
            let batch_size = (cap - scanned).clamp(1, 10) as u32;
            let resp = self
                .sqs
                .receive_message(&ReceiveMessageReq {
                    queue_url: self.system_dlq_url.clone(),
                    max_number_of_messages: Some(batch_size),
                    visibility_timeout: Some(30),
                    wait_time_seconds: Some(0),
                    attribute_names: DlqSourceReceiveMetadata::attribute_names(),
                    ..Default::default()
                })
                .await
                .map_err(service_error)?;
            if resp.messages.is_empty() {
                break;
            }
            let mut msgs = resp.messages.into_iter();
            while let Some(msg) = msgs.next() {
                scanned += 1;
                let mut envelope = match serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body)
                {
                    Ok(env) => env,
                    Err(err) => {
                        model::log::error(
                            "function",
                            "dropping malformed message from internal safety-net DLQ",
                            &[
                                model::log::Field::str("message_id", &msg.message_id),
                                model::log::Field::display("error", &err),
                            ],
                        );
                        let _ = self
                            .sqs
                            .delete_message(&DeleteMessageReq {
                                queue_url: self.system_dlq_url.clone(),
                                receipt_handle: msg.receipt_handle,
                            })
                            .await;
                        continue;
                    }
                };
                let source = DlqSourceReceiveMetadata::from_attributes(&msg.attributes);
                if envelope.failure.is_none() || source.is_some() {
                    if let Some(source) = source {
                        envelope.enqueued_at_ms = source.sent_ms;
                    }
                    let attempts =
                        source.map_or(ASYNC_QUEUE_REDRIVE_MAX_RECEIVE_COUNT, |s| s.attempts);
                    let first = source
                        .and_then(|s| s.first_ms)
                        .or(envelope.first_attempt_ms)
                        .unwrap_or(envelope.enqueued_at_ms);
                    envelope.failure = Some(DeadLetterFailure {
                        attempts,
                        last_error_type: "MaxReceiveCountExceeded".into(),
                        last_error_message: format!(
                            "Async invocation exhausted the internal queue safety-net after {attempts} receives"
                        ),
                        first_attempt_ms: first,
                        // Pre-upgrade transfers cannot recover a missing original timestamp.
                        // Never substitute the safety-net drain time for an attempt.
                        last_attempt_ms: source.and_then(|s| s.last_ms).unwrap_or(first),
                        source: FailureSource::Async,
                    });
                }
                let target_ns = envelope.namespace.clone();
                if let Err(err) = self.enqueue_dead_letter(&target_ns, envelope).await {
                    let mut restore = vec![msg.receipt_handle];
                    restore.extend(msgs.map(|m| m.receipt_handle));
                    self.restore_visibility(&self.system_dlq_url, &restore)
                        .await;
                    return Err(err);
                }
                if let Err(err) = self
                    .sqs
                    .delete_message(&DeleteMessageReq {
                        queue_url: self.system_dlq_url.clone(),
                        receipt_handle: msg.receipt_handle,
                    })
                    .await
                {
                    model::log::warn(
                        "function",
                        "failed to delete safety-net DLQ message after account DLQ enqueue",
                        &[model::log::Field::display("error", &err)],
                    );
                }
                drained += 1;
            }
        }
        Ok(drained)
    }
}

#[async_trait]
impl AsyncInvocationQueue for SqsAsyncInvocationQueue {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()> {
        let message_body = serde_json::to_string(&envelope).map_err(service_error)?;
        self.sqs
            .send_message(&SendMessageReq {
                queue_url: self.queue_url.clone(),
                message_body,
                ..Default::default()
            })
            .await
            .map_err(service_error)?;
        Ok(())
    }

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>> {
        let resp = self
            .sqs
            .receive_message(&ReceiveMessageReq {
                queue_url: self.queue_url.clone(),
                max_number_of_messages: Some(max_messages.clamp(1, 10) as u32),
                visibility_timeout: Some(visibility_timeout_secs.min(MAX_VISIBILITY_TIMEOUT_SECS)),
                wait_time_seconds: Some(wait_time_secs.min(20)),
                attribute_names: vec![
                    "ApproximateReceiveCount".into(),
                    "SentTimestamp".into(),
                    "ApproximateFirstReceiveTimestamp".into(),
                ],
                ..Default::default()
            })
            .await
            .map_err(service_error)?;

        let mut deliveries = Vec::with_capacity(resp.messages.len());
        for msg in resp.messages {
            match serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body) {
                Ok(mut envelope) => {
                    let receive_count = msg
                        .attributes
                        .get("ApproximateReceiveCount")
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(1);
                    let first_receive_ms = msg
                        .attributes
                        .get("ApproximateFirstReceiveTimestamp")
                        .and_then(|v| v.parse::<u64>().ok());
                    envelope.attempt = receive_count.saturating_sub(1);
                    if envelope.failure.is_some() {
                        // Moved back from DLQ via SQS StartMessageMoveTask: start a fresh lifecycle.
                        let sent_ms = msg
                            .attributes
                            .get("SentTimestamp")
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or_else(now_ms);
                        envelope.enqueued_at_ms = sent_ms;
                        envelope.first_attempt_ms = first_receive_ms;
                        envelope.failure = None;
                        envelope.function_instance_id = None;
                    } else if envelope.first_attempt_ms.is_none() {
                        envelope.first_attempt_ms = first_receive_ms;
                    }
                    deliveries.push(AsyncInvocationDelivery {
                        receipt_handle: msg.receipt_handle,
                        envelope,
                    });
                }
                Err(err) => {
                    model::log::error(
                        "function",
                        "dropping malformed async invocation envelope from internal SQS queue",
                        &[
                            model::log::Field::str("message_id", &msg.message_id),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    let _ = self.ack(&msg.receipt_handle).await;
                }
            }
        }
        Ok(deliveries)
    }

    async fn ack(&self, receipt_handle: &str) -> FunctionResult<()> {
        self.sqs
            .delete_message(&DeleteMessageReq {
                queue_url: self.queue_url.clone(),
                receipt_handle: receipt_handle.to_owned(),
            })
            .await
            .map_err(service_error)
    }

    async fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()> {
        self.sqs
            .change_message_visibility(&ChangeMessageVisibilityReq {
                queue_url: self.queue_url.clone(),
                receipt_handle: receipt_handle.to_owned(),
                visibility_timeout: delay_secs.min(MAX_VISIBILITY_TIMEOUT_SECS),
            })
            .await
            .map_err(service_error)
    }
}

#[async_trait]
impl DeadLetterQueue for SqsAsyncInvocationQueue {
    async fn enqueue_dead_letter(
        &self,
        namespace: &str,
        envelope: AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        let (dlq_url, _) = self.ensure_account_dlq(namespace).await?;
        let message_body = serde_json::to_string(&envelope).map_err(service_error)?;
        self.sqs
            .send_message(&SendMessageReq {
                queue_url: dlq_url,
                message_body,
                ..Default::default()
            })
            .await
            .map_err(service_error)?;
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        page: Option<&str>,
        page_size: usize,
    ) -> FunctionResult<ListDeadLettersResponse> {
        let _ = self.drain_safety_net_dlq_impl(MAX_DLQ_SCAN_MESSAGES).await;
        let limit = page_size.clamp(1, MAX_DLQ_PAGE_SIZE);
        let (dlq_url, _) = self.ensure_account_dlq(namespace).await?;

        let mut cursor = page.filter(|s| !s.is_empty()).map(str::to_owned);
        let mut dead_letters = Vec::with_capacity(limit);
        let mut scanned = 0usize;

        while scanned < MAX_DLQ_SCAN_MESSAGES && dead_letters.len() < limit {
            let batch_size = (MAX_DLQ_SCAN_MESSAGES - scanned).min(PEEK_BATCH_SIZE as usize) as u32;
            let resp = self
                .sqs
                .peek_messages(&PeekMessagesReq {
                    queue_url: dlq_url.clone(),
                    max_number_of_messages: Some(batch_size),
                    cursor: cursor.clone(),
                })
                .await
                .map_err(|err| match err.code {
                    SqsErrorCode::InvalidParameterValue => {
                        FunctionError::invalid("Invalid 'page' token")
                    }
                    _ => service_error(err),
                })?;
            let batch_len = resp.messages.len();
            let batch_has_more = resp.next_cursor.is_some();
            scanned += batch_size as usize;
            for (idx, peeked) in resp.messages.into_iter().enumerate() {
                let entry_cursor = peeked.cursor;
                let msg = peeked.message;
                let Ok(envelope) = serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body)
                else {
                    continue;
                };
                if let Some(fn_name) = function
                    && envelope.function_name != fn_name
                {
                    continue;
                }
                dead_letters.push(DeadLetterSummary {
                    message_id: msg.message_id,
                    request_id: envelope.request_id,
                    function_name: envelope.function_name,
                    qualifier: envelope.qualifier,
                    enqueued_at_ms: envelope.enqueued_at_ms,
                    failure: envelope.failure,
                });
                if dead_letters.len() >= limit {
                    return Ok(ListDeadLettersResponse {
                        dead_letters,
                        next_page: if idx + 1 < batch_len {
                            Some(entry_cursor)
                        } else {
                            resp.next_cursor
                        },
                    });
                }
            }
            cursor = resp.next_cursor;
            if !batch_has_more {
                return Ok(ListDeadLettersResponse {
                    dead_letters,
                    next_page: None,
                });
            }
        }

        // Scan budget hit with additional messages remaining in the queue: emit a resume cursor so
        // callers scanning filtered backlogs larger than `MAX_DLQ_SCAN_MESSAGES` never truncate.
        Ok(ListDeadLettersResponse {
            dead_letters,
            next_page: cursor,
        })
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
        page: Option<&str>,
    ) -> FunctionResult<RedriveDeadLettersResponse> {
        if max_messages == Some(0) {
            return Err(FunctionError::invalid("max_messages must be at least 1"));
        }
        let _ = self.drain_safety_net_dlq_impl(MAX_DLQ_SCAN_MESSAGES).await;
        let (dlq_url, dlq_arn) = self.ensure_account_dlq(namespace).await?;

        // Unfiltered and uncapped redrive delegates directly to SQS StartMessageMoveTask.
        if function.is_none() && max_messages.is_none() && page.is_none() {
            let resp = self
                .sqs
                .start_message_move_task(&StartMessageMoveTaskReq {
                    source_arn: dlq_arn,
                    destination_arn: Some(self.async_queue_arn.clone()),
                    max_number_of_messages_per_second: None,
                })
                .await
                .map_err(service_error)?;
            return Ok(RedriveDeadLettersResponse {
                task_handle: Some(resp.task_handle),
                redriven_count: None,
                next_page: None,
            });
        }

        // Filtered or capped redrive: peek for selection only, then request an exclusive
        // source-owned transfer. Both this and SQS StartMessageMoveTask share receipt claims.
        let limit = max_messages.unwrap_or(MAX_DLQ_REDRIVE_SCAN_MESSAGES);
        let mut cursor = page.filter(|s| !s.is_empty()).map(str::to_owned);
        let mut redriven_count = 0u64;
        let mut scanned = 0usize;

        while scanned < MAX_DLQ_REDRIVE_SCAN_MESSAGES && (redriven_count as usize) < limit {
            let batch_size =
                (MAX_DLQ_REDRIVE_SCAN_MESSAGES - scanned).min(PEEK_BATCH_SIZE as usize) as u32;
            let resp = self
                .sqs
                .peek_messages(&PeekMessagesReq {
                    queue_url: dlq_url.clone(),
                    max_number_of_messages: Some(batch_size),
                    cursor: cursor.clone(),
                })
                .await
                .map_err(|err| match err.code {
                    SqsErrorCode::InvalidParameterValue => {
                        FunctionError::invalid("Invalid 'page' token")
                    }
                    _ => service_error(err),
                })?;
            scanned += batch_size as usize;
            let batch_len = resp.messages.len();
            for (idx, peeked) in resp.messages.into_iter().enumerate() {
                let entry_cursor = peeked.cursor;
                let msg = peeked.message;
                let Ok(envelope) = serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body)
                else {
                    continue;
                };
                if function.is_some_and(|name| envelope.function_name != name) {
                    continue;
                }
                let moved = self
                    .sqs
                    .move_message_by_cursor(&MoveMessageByCursorReq {
                        queue_url: dlq_url.clone(),
                        destination_queue_url: self.queue_url.clone(),
                        cursor: entry_cursor.clone(),
                        message_id: msg.message_id,
                    })
                    .await
                    .map_err(service_error)?
                    .moved;
                if moved {
                    redriven_count += 1;
                    if (redriven_count as usize) == limit {
                        return Ok(RedriveDeadLettersResponse {
                            task_handle: None,
                            redriven_count: Some(redriven_count),
                            next_page: if idx + 1 < batch_len {
                                Some(entry_cursor)
                            } else {
                                resp.next_cursor
                            },
                        });
                    }
                }
            }
            cursor = resp.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        Ok(RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(redriven_count),
            next_page: cursor,
        })
    }

    async fn drain_safety_net_dlq(&self, max_messages: usize) -> FunctionResult<u64> {
        self.drain_safety_net_dlq_impl(max_messages).await
    }
}
