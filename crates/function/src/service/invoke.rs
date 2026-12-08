//! Synchronous invocation.

use super::{COMMIT_ATTEMPTS, FunctionSnapshot, LambdaService};
use crate::{
    aws::{
        error::{LambdaError, LambdaResult},
        types::{InvocationType, LogType},
        validation::{FunctionTarget, MAX_LOG_TAIL_BYTES, function_arn},
    },
    ports::{
        CodeBundleStore, FunctionErrorKind, FunctionMetadataStore, FunctionRuntime,
        InvocationRequest,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use std::{
    fmt,
    time::{Duration, Instant},
};

/// Invocation parameters taken from the request headers and body.
pub struct InvokeInput {
    pub request_id: String,
    pub invocation_type: InvocationType,
    pub log_type: LogType,
    pub payload: Bytes,
}

pub enum InvokeOutput {
    /// `DryRun`: the request is valid and authorized, and nothing ran.
    Validated,
    Completed {
        payload: Bytes,
        executed_version: String,
        function_error: Option<FunctionErrorKind>,
        /// Base64 `X-Amz-Log-Result`.
        log_result: Option<String>,
    },
}

impl<M, C, R> LambdaService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    pub(crate) async fn invoke(
        &self,
        ns: &str,
        target: &FunctionTarget,
        input: InvokeInput,
    ) -> LambdaResult<InvokeOutput> {
        if input.invocation_type == InvocationType::Event {
            return Err(LambdaError::invalid(
                "Asynchronous invocation (InvocationType 'Event') is not enabled yet; use 'RequestResponse'",
            ));
        }
        let max_payload = self.policy.max_payload_bytes;
        if input.payload.len() > max_payload {
            return Err(LambdaError::RequestTooLarge(format!(
                "{} byte payload is too large for the RequestResponse invocation type (limit {max_payload} bytes)",
                input.payload.len()
            )));
        }
        let payload = if input.payload.is_empty() {
            Bytes::from_static(b"{}")
        } else {
            serde_json::from_slice::<serde::de::IgnoredAny>(&input.payload).map_err(|e| {
                LambdaError::invalid(format!("Could not parse request body into json: {e}"))
            })?;
            input.payload
        };
        if input.invocation_type == InvocationType::DryRun {
            self.resolve(ns, target).await?;
            return Ok(InvokeOutput::Validated);
        }

        let slot = self.runtime.acquire_slot()?;
        let (snapshot, code_bytes) = self.load_code(ns, target).await?;
        let settings = snapshot.settings;
        let qualifier = target.qualifier.as_ref().map(|q| q as &dyn fmt::Display);
        let outcome = self
            .runtime
            .invoke_with_slot(
                slot,
                InvocationRequest {
                    request_id: input.request_id,
                    namespace: ns.to_owned(),
                    function_arn: function_arn(&self.region, ns, &target.name, qualifier),
                    function_name: target.name.clone(),
                    executed_version: snapshot.version.to_string(),
                    role_arn: settings.role_arn,
                    handler: settings.handler,
                    runtime: settings.runtime,
                    memory_mb: settings.memory_mb,
                    timeout_secs: settings.timeout_secs,
                    environment: settings.environment,
                    code_bytes,
                    code_sha256: snapshot.code.sha256_base64,
                    payload,
                    log_type: input.log_type,
                    deadline: Instant::now() + Duration::from_secs(settings.timeout_secs.into()),
                },
            )
            .await?;

        let (payload, function_error) = if outcome.payload.len() > max_payload {
            let body = serde_json::json!({
                "errorType": "Function.ResponseSizeTooLarge",
                "errorMessage": format!(
                    "Response payload size exceeded maximum allowed payload size ({max_payload} bytes)."
                ),
            });
            (body.to_string().into(), Some(FunctionErrorKind::Unhandled))
        } else {
            (outcome.payload, outcome.function_error)
        };
        Ok(InvokeOutput::Completed {
            payload,
            executed_version: outcome.executed_version,
            function_error,
            log_result: outcome
                .log_tail
                .filter(|_| input.log_type == LogType::Tail)
                .map(|log| STANDARD.encode(log_tail(&log))),
        })
    }

    /// Resolve the target and read its bundle, resolving again if a concurrent update or delete
    /// removed the bundle in between.
    async fn load_code(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> LambdaResult<(FunctionSnapshot, Bytes)> {
        let mut missing = String::new();
        for _ in 0..COMMIT_ATTEMPTS {
            let snapshot = self.resolve(ns, target).await?;
            match self.bundles.get_bundle(&snapshot.code.blob_key).await {
                Ok(bundle) => return Ok((snapshot, bundle)),
                Err(LambdaError::ResourceNotFound(_)) => missing = snapshot.code.blob_key,
                Err(error) => return Err(error),
            }
        }
        Err(LambdaError::Service(format!(
            "code bundle {missing} is missing"
        )))
    }
}

/// Last [`MAX_LOG_TAIL_BYTES`] of `log`, starting on a character boundary.
fn log_tail(log: &str) -> &str {
    let mut start = log.len().saturating_sub(MAX_LOG_TAIL_BYTES);
    while !log.is_char_boundary(start) {
        start += 1;
    }
    &log[start..]
}
