//! Bounded-concurrency background worker pool for `InvocationType=Event` async invocations
//! and AWS-formatted SQS `OnSuccess` / `OnFailure` destination dispatch.

use bytes::Bytes;
use contracts::sqs::{MAX_VISIBILITY_TIMEOUT_SECS, parse_queue_arn};
use function::{
    FunctionError, FunctionService,
    ports::{
        AsyncInvocationDelivery, CodeBundleStore, FunctionMetadataStore, InternalCallRequest,
        InternalService,
    },
    record::AsyncInvocationEnvelope,
    runtime::V8FunctionRuntime,
    service::ResolvedAsyncTarget,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, header::CONTENT_TYPE};
use model::time::{format_rfc3339_utc, now_ms};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const COMPONENT: &str = "gamja-gw-function";
const DESTINATION_TIMEOUT: Duration = Duration::from_secs(10);
const X_AMZ_TARGET: HeaderName = HeaderName::from_static("x-amz-target");
const SQS_JSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/x-amz-json-1.0");
const SQS_SEND_MESSAGE_TARGET: HeaderValue = HeaderValue::from_static("AmazonSQS.SendMessage");

/// Tuning knobs for [`AsyncWorkerPool`] (configurable for fast integration tests).
#[derive(Clone, Debug)]
pub struct AsyncWorkerConfig {
    pub worker_count: usize,
    pub poll_wait_secs: u32,
    pub visibility_timeout_secs: u32,
    /// Base retry backoff in seconds (`base * 2^attempt`: e.g. 60s -> 120s).
    pub base_backoff_secs: u32,
    pub error_backoff: Duration,
}

impl AsyncWorkerConfig {
    pub fn from_gateway(worker_count: usize, max_timeout_seconds: u64) -> Self {
        let visibility = max_timeout_seconds
            .saturating_add(30)
            .min(u64::from(MAX_VISIBILITY_TIMEOUT_SECS)) as u32;
        Self {
            worker_count: worker_count.max(1),
            poll_wait_secs: 2,
            visibility_timeout_secs: visibility.max(30),
            base_backoff_secs: 60,
            error_backoff: Duration::from_secs(1),
        }
    }
}

/// Running bounded-concurrency async invocation worker pool with clean cancellation drain.
pub struct AsyncWorkerPool {
    cancel: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl AsyncWorkerPool {
    pub fn spawn<M, C>(
        service: Arc<FunctionService<M, C, V8FunctionRuntime>>,
        cfg: AsyncWorkerConfig,
    ) -> Self
    where
        M: FunctionMetadataStore,
        C: CodeBundleStore,
    {
        let cancel = CancellationToken::new();
        let count = cfg.worker_count.max(1);
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let service = Arc::clone(&service);
            let cancel = cancel.clone();
            let cfg = cfg.clone();
            handles.push(tokio::spawn(async move {
                worker_loop(service, cfg, cancel).await;
            }));
        }
        Self { cancel, handles }
    }

    /// Stop polling immediately and wait for in-flight async invocations to drain within `timeout`.
    pub async fn shutdown(self, timeout: Duration) {
        self.cancel.cancel();
        let deadline = tokio::time::Instant::now() + timeout;
        for mut handle in self.handles {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if tokio::time::timeout(remaining, &mut handle).await.is_err() {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

async fn worker_loop<M, C>(
    service: Arc<FunctionService<M, C, V8FunctionRuntime>>,
    cfg: AsyncWorkerConfig,
    cancel: CancellationToken,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    while !cancel.is_cancelled() {
        let deliveries = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = service.async_queue().poll(1, cfg.poll_wait_secs, cfg.visibility_timeout_secs) => res,
        };
        match deliveries {
            Ok(items) => {
                for delivery in items {
                    process_delivery(&service, &cfg, delivery).await;
                }
            }
            Err(err) => {
                model::log::warn(
                    COMPONENT,
                    "async invocation queue poll failed",
                    &[model::log::Field::str("error", err.detail())],
                );
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep(cfg.error_backoff) => {}
                }
            }
        }
    }
}

async fn process_delivery<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    cfg: &AsyncWorkerConfig,
    delivery: AsyncInvocationDelivery,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let AsyncInvocationDelivery {
        receipt_handle,
        envelope,
    } = delivery;
    let queue = service.async_queue();

    let effective = match service
        .effective_event_invoke_config(
            &envelope.namespace,
            &envelope.function_name,
            envelope.qualifier.as_deref(),
        )
        .await
    {
        Ok(effective) => effective,
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to load event invoke config for async delivery",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            let _ = queue
                .nack_with_delay(&receipt_handle, cfg.base_backoff_secs)
                .await;
            return;
        }
    };

    let age_ms = now_ms().saturating_sub(envelope.enqueued_at_ms);
    let max_age_ms = u64::from(effective.maximum_event_age_in_seconds) * 1_000;
    if age_ms > max_age_ms {
        if let Some(dest) = &effective.destination_config.on_failure
            && let Ok(target) = service.resolve_async_target(&envelope).await
        {
            let record = build_destination_record(
                &envelope,
                &target,
                "EventAgeExceeded",
                envelope.attempt,
                None,
                Value::Null,
            );
            dispatch_sqs_destination(service, &envelope, &target, &dest.destination, record).await;
        }
        ack_or_log(queue.as_ref(), &receipt_handle, &envelope.request_id).await;
        return;
    }

    match service.execute_async_envelope(&envelope).await {
        Ok(exec) if exec.outcome.function_error.is_none() => {
            if let Some(dest) = &effective.destination_config.on_success {
                let response_payload =
                    serde_json::from_slice(&exec.outcome.payload).unwrap_or(Value::Null);
                let record = build_destination_record(
                    &envelope,
                    &exec.target,
                    "Success",
                    envelope.attempt + 1,
                    None,
                    response_payload,
                );
                dispatch_sqs_destination(
                    service,
                    &envelope,
                    &exec.target,
                    &dest.destination,
                    record,
                )
                .await;
            }
            ack_or_log(queue.as_ref(), &receipt_handle, &envelope.request_id).await;
        }
        Ok(exec) => {
            let error_kind = exec
                .outcome
                .function_error
                .map(|k| k.as_str())
                .unwrap_or("Unhandled");
            let response_payload =
                serde_json::from_slice(&exec.outcome.payload).unwrap_or(Value::Null);
            handle_failure(
                service,
                cfg,
                &receipt_handle,
                &envelope,
                &effective,
                FailureContext {
                    target: Some(exec.target),
                    function_error: error_kind,
                    response_payload,
                },
            )
            .await;
        }
        Err(FunctionError::ResourceNotFound(_)) => {
            ack_or_log(queue.as_ref(), &receipt_handle, &envelope.request_id).await;
        }
        Err(err) => {
            let response_payload = json!({
                "errorType": err.code(),
                "errorMessage": err.public_message(),
            });
            let target = service.resolve_async_target(&envelope).await.ok();
            handle_failure(
                service,
                cfg,
                &receipt_handle,
                &envelope,
                &effective,
                FailureContext {
                    target,
                    function_error: "Unhandled",
                    response_payload,
                },
            )
            .await;
        }
    }
}

struct FailureContext<'a> {
    target: Option<ResolvedAsyncTarget>,
    function_error: &'a str,
    response_payload: Value,
}

async fn handle_failure<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    cfg: &AsyncWorkerConfig,
    receipt_handle: &str,
    envelope: &AsyncInvocationEnvelope,
    effective: &function::service::EffectiveEventInvokeConfig,
    failure: FailureContext<'_>,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let queue = service.async_queue();
    if envelope.attempt < effective.maximum_retry_attempts {
        let shift = envelope.attempt.min(10);
        let delay = cfg
            .base_backoff_secs
            .saturating_mul(1u32 << shift)
            .min(MAX_VISIBILITY_TIMEOUT_SECS);
        if let Err(err) = queue.nack_with_delay(receipt_handle, delay).await {
            model::log::warn(
                COMPONENT,
                "failed to re-schedule async invocation retry",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
        }
        return;
    }

    if let (Some(dest), Some(target)) = (&effective.destination_config.on_failure, failure.target) {
        let record = build_destination_record(
            envelope,
            &target,
            "RetriesExhausted",
            envelope.attempt + 1,
            Some(failure.function_error),
            failure.response_payload,
        );
        dispatch_sqs_destination(service, envelope, &target, &dest.destination, record).await;
    }
    ack_or_log(queue.as_ref(), receipt_handle, &envelope.request_id).await;
}

fn build_destination_record(
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    condition: &str,
    approximate_invoke_count: u32,
    function_error: Option<&str>,
    response_payload: Value,
) -> Value {
    let ts_ms = now_ms();
    let utc = format_rfc3339_utc(ts_ms / 1_000);
    let timestamp = format!("{}.{:03}Z", utc.trim_end_matches('Z'), ts_ms % 1_000);
    let request_payload: Value = serde_json::from_str(&envelope.payload).unwrap_or(Value::Null);
    let mut response_ctx = serde_json::Map::new();
    response_ctx.insert("statusCode".into(), json!(200));
    response_ctx.insert("executedVersion".into(), json!(target.executed_version));
    if let Some(err) = function_error {
        response_ctx.insert("functionError".into(), json!(err));
    }
    json!({
        "version": "1.0",
        "timestamp": timestamp,
        "requestContext": {
            "requestId": envelope.request_id,
            "functionArn": target.function_arn,
            "condition": condition,
            "approximateInvokeCount": approximate_invoke_count,
        },
        "requestPayload": request_payload,
        "responseContext": Value::Object(response_ctx),
        "responsePayload": response_payload,
    })
}

async fn dispatch_sqs_destination<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    destination_arn: &str,
    record: Value,
) where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
{
    let Ok((_, dest_ns, dest_queue)) = parse_queue_arn(destination_arn) else {
        model::log::warn(
            COMPONENT,
            "invalid SQS destination ARN; skipping dispatch",
            &[
                model::log::Field::str("request_id", &envelope.request_id),
                model::log::Field::str("destination", destination_arn),
            ],
        );
        return;
    };
    let credentials = match service
        .runtime()
        .assume_execution_credentials(
            &envelope.namespace,
            &envelope.function_name,
            &target.role_arn,
            target.timeout_secs,
        )
        .await
    {
        Ok(creds) => creds,
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "failed to assume execution role for async destination dispatch",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("error", err.detail()),
                ],
            );
            return;
        }
    };

    let body = json!({
        "QueueUrl": format!("/{dest_ns}/{dest_queue}"),
        "MessageBody": record.to_string(),
    })
    .to_string();
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, SQS_JSON_CONTENT_TYPE);
    headers.insert(X_AMZ_TARGET, SQS_SEND_MESSAGE_TARGET);
    let req = InternalCallRequest {
        service: InternalService::Sqs,
        method: Method::POST,
        path: "/".into(),
        query: String::new(),
        headers,
        body: Bytes::from(body),
        credentials,
        timeout: DESTINATION_TIMEOUT,
    };
    match service.runtime().internal_bridge().call(req).await {
        Ok(resp) if resp.status.is_success() => {}
        Ok(resp) => {
            model::log::warn(
                COMPONENT,
                "SQS async destination dispatch rejected by gateway",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("destination", destination_arn),
                    model::log::Field::u64("status", u64::from(resp.status.as_u16())),
                ],
            );
        }
        Err(err) => {
            model::log::warn(
                COMPONENT,
                "SQS async destination dispatch failed",
                &[
                    model::log::Field::str("request_id", &envelope.request_id),
                    model::log::Field::str("destination", destination_arn),
                    model::log::Field::str("error", err.detail()),
                ],
            );
        }
    }
}

async fn ack_or_log(
    queue: &dyn function::ports::AsyncInvocationQueue,
    receipt_handle: &str,
    request_id: &str,
) {
    if let Err(err) = queue.ack(receipt_handle).await {
        model::log::warn(
            COMPONENT,
            "failed to ack async invocation delivery",
            &[
                model::log::Field::str("request_id", request_id),
                model::log::Field::str("error", err.detail()),
            ],
        );
    }
}
