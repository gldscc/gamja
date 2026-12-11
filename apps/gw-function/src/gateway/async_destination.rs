//! AWS-formatted SQS `OnSuccess` / `OnFailure` async destination payload construction and dispatch.

use bytes::Bytes;
use contracts::sqs::parse_queue_arn;
use function::{
    FunctionService,
    ports::{CodeBundleStore, FunctionMetadataStore, InternalCallRequest, InternalService},
    record::AsyncInvocationEnvelope,
    runtime::V8FunctionRuntime,
    service::ResolvedAsyncTarget,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, header::CONTENT_TYPE};
use model::time::{format_rfc3339_utc, now_ms};
use serde_json::{Value, json};
use std::time::Duration;

const COMPONENT: &str = "gamja-gw-function";
const DESTINATION_TIMEOUT: Duration = Duration::from_secs(10);
const X_AMZ_TARGET: HeaderName = HeaderName::from_static("x-amz-target");
const SQS_JSON_CONTENT_TYPE: HeaderValue = HeaderValue::from_static("application/x-amz-json-1.0");
const SQS_SEND_MESSAGE_TARGET: HeaderValue = HeaderValue::from_static("AmazonSQS.SendMessage");

pub(super) fn build_destination_record(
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

pub(super) async fn dispatch_sqs_destination<M, C>(
    service: &FunctionService<M, C, V8FunctionRuntime>,
    envelope: &AsyncInvocationEnvelope,
    target: &ResolvedAsyncTarget,
    destination_arn: &str,
    record: Value,
) -> bool
where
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
        return false;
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
            return false;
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
        Ok(resp) if resp.status.is_success() => true,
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
            false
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
            false
        }
    }
}
