#![forbid(unsafe_code)]

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use contracts::sqs::{
    ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, FUNCTION_ASYNC_QUEUE_NAME,
    FUNCTION_DLQ_QUEUE_NAME, MAX_VISIBILITY_TIMEOUT_SECS, ReceiveMessageReq,
    SYSTEM_QUEUE_NAMESPACE, SendMessageReq, SqsPort, StartMessageMoveTaskReq,
    function_account_dlq_queue_name, queue_gamja_arn,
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
    record::AsyncInvocationEnvelope,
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
/// Safety upper bound on messages scanned in one `ListDeadLetters` / filtered `RedriveDeadLetters` call.
const MAX_DLQ_SCAN_MESSAGES: usize = 1_000;

/// [`AsyncInvocationQueue`] and [`DeadLetterQueue`] backed by Gamja's internal SQS engine
/// (`_gamja.function.async` and per-account `_gamja.function.dlq.<account>`).
#[derive(Clone)]
pub struct SqsAsyncInvocationQueue {
    sqs: Arc<dyn SqsPort>,
    region: String,
    queue_url: String,
    async_queue_arn: String,
    account_dlqs: Arc<Mutex<ClockCache<String, (String, String)>>>,
}

impl SqsAsyncInvocationQueue {
    /// Ensure `_gamja.function.dlq` and `_gamja.function.async` (with `RedrivePolicy` to
    /// `_gamja.function.dlq`) exist via [`SqsPort`] and return a queue handle.
    pub async fn ensure(sqs: Arc<dyn SqsPort>, region: impl Into<String>) -> FunctionResult<Self> {
        let region = region.into();
        let mut dlq_attrs = BTreeMap::new();
        dlq_attrs.insert(
            "MaximumMessageSize".into(),
            ASYNC_QUEUE_MAX_MESSAGE_SIZE.into(),
        );
        dlq_attrs.insert("MessageRetentionPeriod".into(), DLQ_RETENTION_SECS.into());
        sqs.create_queue(&CreateQueueReq {
            namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
            queue_name: FUNCTION_DLQ_QUEUE_NAME.into(),
            attributes: dlq_attrs,
            tags: BTreeMap::new(),
        })
        .await
        .map_err(service_error)?;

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
        let resp = sqs
            .create_queue(&CreateQueueReq {
                namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                attributes,
                tags: BTreeMap::new(),
            })
            .await
            .map_err(service_error)?;
        let async_queue_arn = queue_gamja_arn(
            &region,
            FUNCTION_INTERNAL_SQS_NAMESPACE,
            FUNCTION_ASYNC_QUEUE_NAME,
        );
        Ok(Self {
            sqs,
            region,
            queue_url: resp.queue_url,
            async_queue_arn,
            account_dlqs: Arc::new(Mutex::new(ClockCache::new(ACCOUNT_DLQ_CACHE_CAPACITY))),
        })
    }

    pub fn queue_url(&self) -> &str {
        &self.queue_url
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
        let resp = self
            .sqs
            .create_queue(&CreateQueueReq {
                namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
                queue_name: queue_name.clone(),
                attributes,
                tags: BTreeMap::new(),
            })
            .await
            .map_err(service_error)?;
        let arn = queue_gamja_arn(&self.region, FUNCTION_INTERNAL_SQS_NAMESPACE, &queue_name);
        let entry = (resp.queue_url, arn);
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
                attribute_names: vec!["ApproximateReceiveCount".into(), "SentTimestamp".into()],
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
                    envelope.attempt = receive_count.saturating_sub(1);
                    if envelope.failure.is_some() {
                        // Moved back from DLQ via SQS StartMessageMoveTask: start a fresh lifecycle.
                        let sent_ms = msg
                            .attributes
                            .get("SentTimestamp")
                            .and_then(|v| v.parse::<u64>().ok())
                            .unwrap_or_else(now_ms);
                        envelope.enqueued_at_ms = sent_ms;
                        envelope.first_attempt_ms = None;
                        envelope.failure = None;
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
        let offset = match page {
            None | Some("") => 0usize,
            Some(raw) => raw
                .parse::<usize>()
                .map_err(|_| FunctionError::invalid("Invalid 'page' token"))?,
        };
        let limit = page_size.clamp(1, MAX_DLQ_PAGE_SIZE);
        let (dlq_url, _) = self.ensure_account_dlq(namespace).await?;

        let mut received_handles = Vec::new();
        let mut matched = Vec::new();
        let mut scanned = 0usize;
        let needed = offset.saturating_add(limit).saturating_add(1);

        while scanned < MAX_DLQ_SCAN_MESSAGES && matched.len() < needed {
            let batch_size = (MAX_DLQ_SCAN_MESSAGES - scanned).clamp(1, 10) as u32;
            let resp = self
                .sqs
                .receive_message(&ReceiveMessageReq {
                    queue_url: dlq_url.clone(),
                    max_number_of_messages: Some(batch_size),
                    visibility_timeout: Some(30),
                    wait_time_seconds: Some(0),
                    ..Default::default()
                })
                .await;
            let resp = match resp {
                Ok(resp) => resp,
                Err(err) => {
                    self.restore_visibility(&dlq_url, &received_handles).await;
                    return Err(service_error(err));
                }
            };
            if resp.messages.is_empty() {
                break;
            }
            for msg in resp.messages {
                scanned += 1;
                received_handles.push(msg.receipt_handle);
                let Ok(envelope) = serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body)
                else {
                    continue;
                };
                if let Some(fn_name) = function
                    && envelope.function_name != fn_name
                {
                    continue;
                }
                matched.push(DeadLetterSummary {
                    message_id: msg.message_id,
                    request_id: envelope.request_id,
                    function_name: envelope.function_name,
                    qualifier: envelope.qualifier,
                    enqueued_at_ms: envelope.enqueued_at_ms,
                    failure: envelope.failure,
                });
            }
        }
        self.restore_visibility(&dlq_url, &received_handles).await;

        let has_more = matched.len() > offset.saturating_add(limit);
        let dead_letters: Vec<DeadLetterSummary> =
            matched.into_iter().skip(offset).take(limit).collect();
        let next_page = has_more.then(|| (offset + dead_letters.len()).to_string());
        Ok(ListDeadLettersResponse {
            dead_letters,
            next_page,
        })
    }

    async fn redrive_dead_letters(
        &self,
        namespace: &str,
        function: Option<&str>,
        max_messages: Option<usize>,
    ) -> FunctionResult<RedriveDeadLettersResponse> {
        if max_messages == Some(0) {
            return Err(FunctionError::invalid("max_messages must be at least 1"));
        }
        let (dlq_url, dlq_arn) = self.ensure_account_dlq(namespace).await?;

        // Unfiltered and uncapped redrive delegates directly to SQS StartMessageMoveTask.
        if function.is_none() && max_messages.is_none() {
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
            });
        }

        // Filtered or capped redrive: receive, re-enqueue matching messages, delete ONLY after re-enqueue.
        let limit = max_messages.unwrap_or(MAX_DLQ_SCAN_MESSAGES);
        let mut restore_handles = Vec::new();
        let mut redriven_count = 0u64;
        let mut scanned = 0usize;

        while scanned < MAX_DLQ_SCAN_MESSAGES && (redriven_count as usize) < limit {
            let batch_size = (MAX_DLQ_SCAN_MESSAGES - scanned).clamp(1, 10) as u32;
            let resp = self
                .sqs
                .receive_message(&ReceiveMessageReq {
                    queue_url: dlq_url.clone(),
                    max_number_of_messages: Some(batch_size),
                    visibility_timeout: Some(30),
                    wait_time_seconds: Some(0),
                    ..Default::default()
                })
                .await;
            let resp = match resp {
                Ok(resp) => resp,
                Err(err) => {
                    self.restore_visibility(&dlq_url, &restore_handles).await;
                    return Err(service_error(err));
                }
            };
            if resp.messages.is_empty() {
                break;
            }
            for msg in resp.messages {
                scanned += 1;
                if (redriven_count as usize) >= limit {
                    restore_handles.push(msg.receipt_handle);
                    continue;
                }
                let Ok(mut envelope) = serde_json::from_str::<AsyncInvocationEnvelope>(&msg.body)
                else {
                    restore_handles.push(msg.receipt_handle);
                    continue;
                };
                if let Some(fn_name) = function
                    && envelope.function_name != fn_name
                {
                    restore_handles.push(msg.receipt_handle);
                    continue;
                }
                envelope.attempt = 0;
                envelope.enqueued_at_ms = now_ms();
                envelope.first_attempt_ms = None;
                envelope.failure = None;
                if let Err(err) = self.enqueue(envelope).await {
                    restore_handles.push(msg.receipt_handle);
                    self.restore_visibility(&dlq_url, &restore_handles).await;
                    return Err(err);
                }
                if let Err(err) = self
                    .sqs
                    .delete_message(&DeleteMessageReq {
                        queue_url: dlq_url.clone(),
                        receipt_handle: msg.receipt_handle,
                    })
                    .await
                {
                    model::log::warn(
                        "function",
                        "failed to delete dead-letter message after redrive enqueue",
                        &[model::log::Field::display("error", &err)],
                    );
                }
                redriven_count += 1;
            }
        }
        self.restore_visibility(&dlq_url, &restore_handles).await;

        Ok(RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(redriven_count),
        })
    }
}
