#![forbid(unsafe_code)]

use std::{collections::BTreeMap, sync::Arc};

use async_trait::async_trait;
use contracts::sqs::{
    ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, FUNCTION_ASYNC_QUEUE_NAME,
    MAX_VISIBILITY_TIMEOUT_SECS, ReceiveMessageReq, SYSTEM_QUEUE_NAMESPACE, SendMessageReq,
    SqsPort,
};

use super::service_error;
use crate::{
    FunctionResult,
    ports::{AsyncInvocationDelivery, AsyncInvocationQueue},
    record::AsyncInvocationEnvelope,
};

/// Internal SQS namespace isolating `_gamja.function.*` queues from tenant queues.
pub const FUNCTION_INTERNAL_SQS_NAMESPACE: &str = SYSTEM_QUEUE_NAMESPACE;
/// 1 MiB queue message limit so a 256 KiB JSON payload + envelope overhead fits comfortably.
const ASYNC_QUEUE_MAX_MESSAGE_SIZE: &str = "1048576";
/// 24 hours retention, comfortably exceeding `MaximumEventAgeInSeconds` (6 hours).
const ASYNC_QUEUE_RETENTION_SECS: &str = "86400";

/// [`AsyncInvocationQueue`] backed by Gamja's internal SQS engine (`_gamja.function.async`).
#[derive(Clone)]
pub struct SqsAsyncInvocationQueue {
    sqs: Arc<dyn SqsPort>,
    queue_url: String,
}

impl SqsAsyncInvocationQueue {
    /// Ensure `_gamja.function.async` exists via [`SqsPort`] and return a queue handle.
    pub async fn ensure(sqs: Arc<dyn SqsPort>) -> FunctionResult<Self> {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "MaximumMessageSize".into(),
            ASYNC_QUEUE_MAX_MESSAGE_SIZE.into(),
        );
        attributes.insert(
            "MessageRetentionPeriod".into(),
            ASYNC_QUEUE_RETENTION_SECS.into(),
        );
        let resp = sqs
            .create_queue(&CreateQueueReq {
                namespace: FUNCTION_INTERNAL_SQS_NAMESPACE.into(),
                queue_name: FUNCTION_ASYNC_QUEUE_NAME.into(),
                attributes,
                tags: BTreeMap::new(),
            })
            .await
            .map_err(service_error)?;
        Ok(Self {
            sqs,
            queue_url: resp.queue_url,
        })
    }

    pub fn queue_url(&self) -> &str {
        &self.queue_url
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
                attribute_names: vec!["ApproximateReceiveCount".into()],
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
