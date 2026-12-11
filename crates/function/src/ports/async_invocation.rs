use async_trait::async_trait;

use crate::{FunctionError, FunctionResult, dlq::DeadLetterQueue, record::AsyncInvocationEnvelope};

/// One polled asynchronous invocation delivery from [`AsyncInvocationQueue`].
#[derive(Clone, Debug)]
pub struct AsyncInvocationDelivery {
    pub receipt_handle: String,
    pub envelope: AsyncInvocationEnvelope,
}

/// Durable internal queue backing `InvocationType=Event` asynchronous invocations.
#[async_trait]
pub trait AsyncInvocationQueue: DeadLetterQueue + Send + Sync + 'static {
    async fn enqueue(&self, envelope: AsyncInvocationEnvelope) -> FunctionResult<()>;

    /// Return success once the invocation or its existing durable marker is confirmed.
    async fn enqueue_by_id(
        &self,
        _envelope: AsyncInvocationEnvelope,
        _dedup_id: &str,
    ) -> FunctionResult<()> {
        Err(FunctionError::Service(
            "Durable async send by ID is unsupported".into(),
        ))
    }

    async fn poll(
        &self,
        max_messages: usize,
        wait_time_secs: u32,
        visibility_timeout_secs: u32,
    ) -> FunctionResult<Vec<AsyncInvocationDelivery>>;

    async fn ack(&self, receipt_handle: &str) -> FunctionResult<()>;

    async fn nack_with_delay(&self, receipt_handle: &str, delay_secs: u32) -> FunctionResult<()>;
}
